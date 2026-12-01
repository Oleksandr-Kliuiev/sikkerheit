"""Bounded local VPS primitives. Import does not contact Docker, HTTP or PostgreSQL."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import time
import uuid

from integration_release_guards import GateError, IDENTIFIER, REVIEWED_ROW_CHANGES, digest, need

LEGACY_HELPER_SHA = 'd8e374ad73eceb0188671852799dabea4ca1564d942d4e5bc0c3bb0fd9cfa9c5'


def protected_file(path, maximum=1024 * 1024, *, private=False):
    path = Path(path)
    for parent in path.parents:
        need(not parent.is_symlink(), 'symlink_parent_refused')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, 'regular_bounded_file_required')
        need(info.st_mode & 0o022 == 0, 'writable_protected_file_refused')
        if private:
            need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, 'owner_only_file_required')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(maximum + 1)
        need(len(data) <= maximum, 'file_grew_beyond_bound')
        return data
    finally:
        os.close(fd)


def private_file(path, maximum=16 * 1024 * 1024):
    return protected_file(path, maximum, private=True)


def protected_sha(path):
    # Every protected runtime/config/certificate/operator file is explicitly
    # bounded before reading; image/archive hashing uses a different function.
    path = Path(path)
    for parent in path.parents:
        need(not parent.is_symlink(), 'symlink_parent_refused')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_size <= 1024 * 1024, 'regular_bounded_file_required')
        need(info.st_mode & 0o022 == 0, 'writable_protected_file_refused')
        value = hashlib.sha256(); total = 0
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            for block in iter(lambda: stream.read(65536), b''):
                total += len(block); need(total <= 1024 * 1024, 'file_grew_beyond_bound'); value.update(block)
        return value.hexdigest()
    finally:
        os.close(fd)


def write_new(path, data):
    path = Path(path)
    need(not path.is_symlink(), 'new_unlinked_output_required')
    with path.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data); stream.flush(); os.fsync(stream.fileno())


class IO:
    def __init__(self, work, *, app='sikkerheit-test-app-1', db='sikkerheit-test-db-1'):
        self.work = Path(work)
        need(self.work.is_dir() and not self.work.is_symlink() and self.work.stat().st_uid == os.getuid()
             and self.work.stat().st_mode & 0o077 == 0, 'existing_owned_private_work_required')
        helper = Path(__file__).with_name('report_delivery_release_remote.py')
        need(protected_sha(helper.resolve()) == LEGACY_HELPER_SHA, 'pinned_readonly_legacy_primitives_required')
        spec = importlib.util.spec_from_file_location('integration_legacy_primitives', helper)
        self.r = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.r)
        self.r.HERE = self.work; self.r.APP = app; self.r.DB = db
        self.r.run = self.run; self.r.rows = self.fingerprint; self.r.sha = protected_sha

    def save(self, name, value):
        need('/' not in name and '..' not in name, 'closed_receipt_name_required')
        write_new(self.work / (name + '.json'), (json.dumps(value, indent=2) + '\n').encode())

    def run(self, args, timeout=120, check=True, *, data=None, maximum=8 * 1024 * 1024, stdout_sink=None):
        need(data is None or len(data) <= 2 * 1024 * 1024, 'bounded_stdin_required')
        process = subprocess.Popen(args, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        chunks = [bytearray(), bytearray()]; selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ, 0); selector.register(process.stderr, selectors.EVENT_READ, 1)
        deadline = time.monotonic() + timeout
        offset = 0; output_bytes = 0
        if data:
            os.set_blocking(process.stdin.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE, 2)
        elif data is not None:
            process.stdin.close()
        try:
            while selector.get_map():
                need(time.monotonic() < deadline, 'owned_client_timeout_unknown_server_outcome')
                for key, _ in selector.select(min(0.2, max(0, deadline - time.monotonic()))):
                    if key.data == 2:
                        try:
                            offset += os.write(key.fd, data[offset:offset + 65536])
                        except BrokenPipeError:
                            offset = len(data)
                        if offset == len(data):
                            selector.unregister(process.stdin); process.stdin.close()
                        continue
                    block = os.read(key.fd, 65536)
                    if not block:
                        selector.unregister(key.fileobj); continue
                    output_bytes += len(block)
                    need(output_bytes <= maximum, 'owned_client_output_limit_unknown_server_outcome')
                    if key.data == 0 and stdout_sink is not None:
                        stdout_sink(block)
                    else:
                        chunks[key.data].extend(block)
            code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
        except BaseException:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    # Some local sandboxes deny a process-group signal; the exact
                    # retained child handle remains the only permitted fallback.
                    if process.poll() is None:
                        process.kill()
                process.wait(timeout=10)
            raise
        finally:
            selector.close(); process.stdout.close(); process.stderr.close()
        result = subprocess.CompletedProcess(args, code, bytes(chunks[0]), bytes(chunks[1]))
        if check and code:
            write_new(self.work / ('command-error-' + uuid.uuid4().hex + '.private'), result.stdout + result.stderr)
            raise GateError('native_command_failed_' + str(args[0]))
        return result

    def query(self, sql, database='sikkerheit'):
        need(IDENTIFIER.fullmatch(database) is not None, 'plain_database_required')
        return self.r.query(sql, database)

    def schema(self, database='sikkerheit'):
        return self.query("""select json_build_object(
 'columns',(select json_agg(x order by t,n) from (select c.relname t,a.attnum n,a.attname,
 format_type(a.atttypid,a.atttypmod) typ,a.attnotnull,pg_get_expr(d.adbin,d.adrelid) def
 from pg_class c join pg_namespace s on s.oid=c.relnamespace join pg_attribute a on a.attrelid=c.oid
 left join pg_attrdef d on d.adrelid=c.oid and d.adnum=a.attnum
 where s.nspname='public' and c.relkind='r' and a.attnum>0 and not a.attisdropped) x),
 'constraints',(select json_agg(x order by t,n) from (select c.relname t,k.conname n,pg_get_constraintdef(k.oid) def
 from pg_constraint k join pg_class c on c.oid=k.conrelid join pg_namespace s on s.oid=c.relnamespace where s.nspname='public') x),
 'indexes',(select json_agg(x order by tablename,indexname) from (select tablename,indexname,indexdef from pg_indexes where schemaname='public') x),
 'policies',(select json_agg(x order by tablename,policyname) from (select tablename,policyname,permissive,roles,cmd,qual,with_check from pg_policies where schemaname='public') x),
 'rls',(select json_agg(x order by relname) from (select relname,relrowsecurity,relforcerowsecurity from pg_class c join pg_namespace s on s.oid=c.relnamespace where s.nspname='public' and c.relkind='r') x),
 'functions',(select json_agg(x order by schema,n,args) from (select s.nspname schema,p.proname n,pg_get_function_identity_arguments(p.oid) args,pg_get_functiondef(p.oid) def
 from pg_proc p join pg_namespace s on s.oid=p.pronamespace where s.nspname in ('app','public') and p.prokind='f') x))""", database)

    def fingerprint(self, database='sikkerheit', cols=None):
        cols = cols or self.r.columns(database); out = {}
        for table, columns in sorted(cols.items()):
            need(IDENTIFIER.fullmatch(table) is not None and all(IDENTIFIER.fullmatch(c) for c in columns), 'plain_table_columns_required')
            quoted = ','.join('"' + c + '"' for c in columns)
            # Reviewed row changes of the pinned migrations are left out on both sides of the comparison.
            scope = ' where ' + REVIEWED_ROW_CHANGES[table] if table in REVIEWED_ROW_CHANGES else ''
            count = self.query('select json_build_object(\'n\',count(*))from public."' + table + '"' + scope, database)['n']
            need(count <= 1000000, 'table_row_count_exceeds_reviewed_budget')
            sql = "begin read only;set local timezone='UTC';set local statement_timeout='30s';set local work_mem='8MB';"
            sql += 'select j from (select row_to_json(t)::text j from (select ' + quoted + ' from public."' + table + '"' + scope + ') t)x order by j;rollback;'
            hashed = hashlib.sha256()
            self.run(['docker', 'exec', self.r.DB, 'psql', '-X', '-qAt', '-U', 'postgres', '-d', database,
                      '-v', 'ON_ERROR_STOP=1', '-c', sql], timeout=40, maximum=256 * 1024 * 1024, stdout_sink=hashed.update)
            out[table] = {'count': count, 'hash': hashed.hexdigest()}
        return out

    def operator(self):
        path = self.r.OPERATOR
        context = json.loads(protected_file(path / 'context.json'))
        timer = self.run(['systemctl', 'show', 'sikkerheit-company-m365-observation-end.timer',
                          '--property=ActiveState,NextElapseUSecRealtime']).stdout
        return {'controlSha256': self.r.sha(path / 'control.py'), 'contextSha256': self.r.sha(path / 'context.json'),
                'stopAt': context['stopAt'], 'timerSha256': hashlib.sha256(timer).hexdigest()}

    def snapshot(self):
        database_bytes = self.query("select json_build_object('n',pg_database_size(current_database()))")['n']
        need(database_bytes <= 512 * 1024 * 1024, 'database_exceeds_reviewed_512mib_budget')
        value = self.r.snapshot()
        value['networks'] = self.r.normalized_networks(value['networks'])
        value['operator'] = self.operator()
        value['companyPolicy'] = self.query("select json_build_object('allPolicyDigest',encode(sha256(convert_to(coalesce(string_agg(j,'' order by j),''),'UTF8')),'hex')) from (select row_to_json(p)::text j from policy_revision p) t")
        value['runningJobs'] = self.query("select json_build_object('n',count(*)) from job where state='running'")['n']
        value['databaseBytes'] = database_bytes
        return value

    def dump(self, target):
        need(not target.exists(), 'fresh_dump_required')
        with target.open('xb') as output:
            os.fchmod(output.fileno(), 0o600)
            result = subprocess.run(['docker', 'exec', self.r.DB, 'pg_dump', '-U', 'postgres', '-d', 'sikkerheit', '-Fc'],
                                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.PIPE, timeout=180)
        need(result.returncode == 0 and target.stat().st_size <= 1024 * 1024 * 1024, 'bounded_dump_failed')

    def restore(self, dump, database):
        need(IDENTIFIER.fullmatch(database) is not None and database.startswith('integration_rehearsal_'), 'own_copy_database_only')
        self.run(['docker', 'exec', self.r.DB, 'createdb', '-U', 'postgres', database])
        with dump.open('rb') as data:
            result = subprocess.run(['docker', 'exec', '-i', self.r.DB, 'pg_restore', '-U', 'postgres', '--exit-on-error', '-d', database],
                                    stdin=data, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=180)
        need(result.returncode == 0, 'restored_copy_failed')

    def apply_copy(self, database, rows, directory, app_role, owner_role):
        need(IDENTIFIER.fullmatch(app_role) and IDENTIFIER.fullmatch(owner_role), 'plain_database_roles_required')
        for row in rows:
            raw = private_file(directory / row['name'], 1024 * 1024)
            need(hashlib.sha256(raw).hexdigest() == row['sha256'], 'rehearsal_sql_pin_mismatch')
            sql = 'set role "' + owner_role + '";begin;set local lock_timeout=\'15s\';set local statement_timeout=\'60s\';'
            sql += raw.decode().replace('{{app_role}}', app_role)
            sql += "insert into schema_migrations(name,sha256)values('" + row['name'] + "','" + row['sha256'] + "');commit;"
            self.run(['docker', 'exec', '-i', self.r.DB, 'psql', '-X', '-qAt', '-U', 'postgres', '-d', database,
                      '-v', 'ON_ERROR_STOP=1'], timeout=90, data=sql.encode())

    def history(self, database='sikkerheit'):
        return self.query("select json_agg(json_build_object('name',name,'sha256',sha256)order by name)from schema_migrations", database)
