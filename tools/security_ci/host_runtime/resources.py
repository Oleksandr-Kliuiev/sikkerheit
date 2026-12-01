"""Local-only Docker ownership, process bounds and synthetic PostgreSQL helpers."""
import importlib.util
import json
import os
from pathlib import Path
import re
import time
import uuid
from neighbors import compare

_spec = importlib.util.spec_from_file_location('runtime_bounded', Path(__file__).resolve().parents[2] / 'external_checks/containers.py')
_process = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_process)
bounded = _process.bounded
LABEL = 'sikkerheit.host-runtime.owner'


def require(condition, reason):
    if not condition: raise ValueError(reason)


class Resources:
    def __init__(self, work, host_image, pg_image):
        self.work, self.host_image, self.pg_image = Path(work), host_image, pg_image
        require(not self.work.exists(), 'new_private_work_required')
        self.work.mkdir(mode=0o700, parents=True)
        self.owner = uuid.uuid4().hex
        self.deadline, self.cleaning = time.monotonic() + 300, False
        self.prefix = 'sikkerheit-host-runtime-' + self.owner[:12]
        self.containers, self.volumes, self.network = {}, [], None
        require(self.call(['context', 'show']).decode().strip() == 'desktop-linux', 'local_docker_desktop_required')
        context = json.loads(self.call(['context', 'inspect', 'desktop-linux']))[0]
        require(context['Endpoints']['docker']['Host'].startswith('unix://'), 'local_unix_docker_endpoint_required')
        self.before = self.neighbors()
        self.save('owner.json', {'owner': self.owner, 'hostImage': host_image, 'pgImage': pg_image})
        self.persist()

    def call(self, args, *, data=None, timeout=30, maximum=1024*1024, checked=True):
        if not self.cleaning:
            remaining = self.deadline - time.monotonic()
            require(remaining > 0, 'runtime_lab_deadline')
            timeout = min(timeout, remaining)
        result = bounded(['docker', '--context', 'desktop-linux', *args], data=data, timeout=timeout, maximum=maximum)
        if checked: require(result['code'] == 0, 'docker_operation_failed_' + args[0])
        return result['stdout'] if checked else result

    def json(self, args): return json.loads(self.call(args))

    def save(self, name, value):
        path = self.work / name
        path.write_text(json.dumps(value, indent=2) + '\n'); path.chmod(0o600)

    def persist(self):
        self.save('resources.json', {'containers': self.containers, 'volumes': self.volumes, 'network': self.network})

    def neighbors(self):
        ids = self.call(['ps', '-q', '--no-trunc']).decode().split()
        if not ids: return []
        template = '{"id":{{json .Id}},"image":{{json .Image}},"restartCount":{{.RestartCount}},"startedAt":{{json .State.StartedAt}},"testcontainers":{{if eq (index .Config.Labels "org.testcontainers") "true"}}true{{else}}false{{end}}}'
        return sorted([json.loads(row) for row in self.call(['inspect', '--format', template, *ids]).splitlines()], key=lambda x: x['id'])

    def inspect(self, cid):
        require(cid in self.containers, 'recorded_container_required')
        value = self.json(['inspect', '--type', 'container', cid])[0]
        expected = self.containers[cid]
        require(value['Name'] == '/' + expected['name'] and value['Image'] == expected['imageConfig']
                and value['Config']['Image'] == expected['image']
                and value['Config']['Labels'].get(LABEL) == self.owner, 'foreign_container_refused')
        return value

    def create_network(self):
        require(self.network is None, 'one_private_network_only')
        name = self.prefix + '-net'
        identity = self.call(['network', 'create', '--internal', '--label', LABEL + '=' + self.owner, name]).decode().strip()
        self.network = {'name': name, 'id': identity}; self.persist()
        info = self.json(['network', 'inspect', identity])[0]
        require(info['Internal'] is True and info['Labels'].get(LABEL) == self.owner, 'internal_owned_network_required')
        return name

    def volume(self, role):
        name = self.prefix + '-' + role
        self.call(['volume', 'create', '--label', LABEL + '=' + self.owner, name])
        self.volumes.append(name); self.persist(); return name

    def create(self, role, image, args, command=()):
        require(image in (self.host_image, self.pg_image), 'approved_local_image_only')
        name = self.prefix + '-' + role
        cid = self.call(['create', '--pull', 'never', '--name', name, '--label', LABEL + '=' + self.owner,
                         *args, image, *command]).decode().strip()
        require(re.fullmatch('[a-f0-9]{64}', cid), 'exact_container_id_required')
        metadata = self.json(['inspect', '--type', 'container', cid])[0]
        require(metadata['Name'] == '/' + name and metadata['Config']['Image'] == image
                and metadata['Config']['Labels'].get(LABEL) == self.owner, 'new_container_identity_mismatch')
        self.containers[cid] = {'name': name, 'image': image, 'imageConfig': metadata['Image']}; self.persist()
        self.inspect(cid); return cid

    def remove(self, cid):
        self.inspect(cid); self.call(['rm', '--force', cid]); del self.containers[cid]; self.persist()

    def start(self, cid): self.inspect(cid); self.call(['start', cid])
    def stop(self, cid): self.inspect(cid); self.call(['stop', '--time', '10', cid], timeout=20)

    def logs(self, cid, name):
        self.inspect(cid)
        result = self.call(['logs', '--tail', '80', cid], checked=False)
        # Private synthetic lab diagnostics. Never print logs or environment to the caller.
        path = self.work / name; path.write_bytes(result['stdout'] + result['stderr']); path.chmod(0o600)

    def psql(self, cid, sql, *, database='sikkerheit', role='postgres', password=None):
        self.inspect(cid)
        args = ['exec', '--interactive']
        if password is not None: args += ['--env', 'PGPASSWORD=' + password]
        return self.call([*args, cid, 'psql', '--no-psqlrc', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                          '-U', role, '-d', database], data=sql.encode(), maximum=4*1024*1024).decode().strip()

    def cleanup(self):
        self.cleaning = True
        errors = []
        for cid in reversed(tuple(self.containers)):
            try: self.remove(cid)
            except Exception as error: errors.append(type(error).__name__)
        for name in self.volumes:
            try:
                info = self.json(['volume', 'inspect', name])[0]
                require(info['Name'] == name and info['Labels'].get(LABEL) == self.owner, 'foreign_volume_refused')
                self.call(['volume', 'rm', name])
            except Exception as error: errors.append(type(error).__name__)
        if self.network is not None:
            try:
                info = self.json(['network', 'inspect', self.network['id']])[0]
                require(info['Name'] == self.network['name'] and info['Labels'].get(LABEL) == self.owner
                        and not info['Containers'], 'foreign_or_busy_network_refused')
                self.call(['network', 'rm', self.network['id']])
            except Exception as error: errors.append(type(error).__name__)
        current = self.neighbors()
        receipt = {'ownedCleanupPassed': not errors, 'errors': errors, **compare(self.before, current)}
        self.save('cleanup.json', receipt)
        require(not errors and receipt['protectedNeighborsUnchanged'], 'cleanup_or_protected_neighbor_guard_failed')
        return receipt
