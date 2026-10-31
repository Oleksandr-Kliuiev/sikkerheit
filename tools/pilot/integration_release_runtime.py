"""Mutation-phase primitives separated from the frozen read-only capture IO."""
import http.client
import json
from pathlib import Path
import subprocess
import time

from integration_release_guards import IDENTIFIER, need
from integration_release_io import IO, private_file


class Runtime(IO):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.r.ready = self.ready

    def ready(self, wait=True):
        deadline = time.monotonic() + (60 if wait else 3)
        while time.monotonic() < deadline:
            connection = http.client.HTTPConnection('127.0.0.1', 18080, timeout=min(2, max(.1, deadline - time.monotonic())))
            try:
                connection.request('GET', '/ready', headers={'Host': 'sikkerheit.vardahei.tech'})
                reply = connection.getresponse(); body = reply.read(65537)
                need(len(body) <= 65536, 'readiness_body_bound')
                if reply.status == 200: return 200
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            if not wait: break
            time.sleep(.25)
        raise ValueError('bounded_candidate_readiness_failed')

    def restore_copy(self, dump, database, database_owner):
        need(IDENTIFIER.fullmatch(database) is not None and database.startswith('integration_rehearsal_'), 'own_copy_database_only')
        need(IDENTIFIER.fullmatch(database_owner) is not None, 'pinned_database_owner_required')
        existing = self.query("select json_build_object('n',count(*))from pg_database where datname='" + database + "'")
        need(existing['n'] == 0, 'fresh_copy_database_required')
        self.save(database + '-create-requested', {'database': database, 'unknownOutcomeDoesNotAuthorizeRetry': True})
        self.run(['docker', 'exec', self.r.DB, 'createdb', '-U', 'postgres', '--owner', database_owner, database])
        identity = self.query("select json_build_object('oid',oid,'owner',pg_get_userbyid(datdba))from pg_database where datname='" + database + "'")
        need(identity['owner'] == database_owner, 'own_copy_owner_mismatch')
        self.save(database + '-owned', {**identity, 'database': database, 'createdByThisRun': True})
        error = self.work / (database + '-restore.stderr.private')
        with Path(dump).open('rb') as data, error.open('xb') as stderr:
            result = subprocess.run(['docker', 'exec', '-i', self.r.DB, 'pg_restore', '-U', 'postgres', '--exit-on-error', '-d', database],
                                    stdin=data, stdout=subprocess.DEVNULL, stderr=stderr, timeout=180)
        need(result.returncode == 0 and error.stat().st_size <= 1024*1024, 'restored_copy_failed')

    def drop_copy(self, database):
        receipt = self.work / (database + '-owned.json')
        if not receipt.exists(): return False
        owned = json.loads(private_file(receipt, 65536))
        need(owned['createdByThisRun'] is True and owned['database'] == database, 'retained_owned_copy_receipt_required')
        current = self.query("select json_build_object('oid',oid,'owner',pg_get_userbyid(datdba))from pg_database where datname='" + database + "'")
        need(current == {'oid': owned['oid'], 'owner': owned['owner']}, 'database_identity_changed_cleanup_refused')
        self.run(['docker', 'exec', self.r.DB, 'dropdb', '-U', 'postgres', database])
        self.save(database + '-cleanup', {'removed': True, 'oid': owned['oid'], 'forced': False})
        return True
