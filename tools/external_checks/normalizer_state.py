"""Private durable controller ownership. A restart may reap only its recorded controller and socket inode."""
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import uuid

from containers import docker
from normalizer_protocol import ProtocolFailure, IMAGE

IDENTITY = re.compile(r'[0-9a-f]{32}')
CONTAINER = re.compile(r'[0-9a-f]{64}')
SCHEMA = 'sikkerheit-normalizer-owner-v1'


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolFailure('invalid_owner_journal')
        result[key] = value
    return result


class ControllerState:
    schema = SCHEMA
    label_key = 'sikkerheit.external.controller'

    def __init__(self, directory, endpoint, instance, images):
        self.directory = Path(directory)
        self.endpoint = Path(endpoint).absolute()
        if not IDENTITY.fullmatch(instance) or not 1 <= len(images) <= 4 or any(not IMAGE.fullmatch(i) for i in images):
            raise ProtocolFailure('invalid_controller_identity')
        self.instance, self.images = instance, sorted(images)
        self.fd = None
        self.current = None
        self.temporary = None

    def __enter__(self):
        self.directory.mkdir(mode=0o700, exist_ok=True)
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ProtocolFailure('private_state_directory_required')
        try:
            self.fd = os.open(self.directory / 'controller.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            info = os.fstat(self.fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ProtocolFailure('private_owner_lock_required')
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            previous = self.read()
            if previous is not None:
                self.recover(previous)
            elif self.endpoint.exists() or self.endpoint.is_symlink():
                raise ProtocolFailure('unowned_socket_path')
            self.current = {'schemaVersion': self.schema, 'controller': self.instance, 'endpoint': str(self.endpoint),
                            'images': self.images, 'socket': None}
            self.write()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def read(self):
        path = self.directory / 'owner.json'
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 8192:
                raise ProtocolFailure('private_owner_journal_required')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                value = json.loads(stream.read(8193), object_pairs_hook=unique)
        finally:
            os.close(fd)
        if not isinstance(value, dict) or set(value) != {'schemaVersion', 'controller', 'endpoint', 'images', 'socket'} \
                or value['schemaVersion'] != self.schema or not isinstance(value['controller'], str) \
                or not IDENTITY.fullmatch(value['controller']) or value['endpoint'] != str(self.endpoint) \
                or not isinstance(value['images'], list) or not 1 <= len(value['images']) <= 4 \
                or any(not isinstance(i, str) or not IMAGE.fullmatch(i) for i in value['images']):
            raise ProtocolFailure('invalid_owner_journal')
        identity = value['socket']
        if identity is not None:
            if not isinstance(identity, dict) or set(identity) != {'temporary', 'device', 'inode'} \
                    or not isinstance(identity['temporary'], str) or Path(identity['temporary']).parent != self.endpoint.parent \
                    or not Path(identity['temporary']).name.startswith('.sk-') \
                    or any(type(identity[k]) is not int or identity[k] <= 0 for k in ('device', 'inode')):
                raise ProtocolFailure('invalid_owner_journal')
        return value

    def write(self):
        path = self.directory / ('owner-' + uuid.uuid4().hex + '.tmp')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'wb', closefd=False) as stream:
                stream.write(json.dumps(self.current, separators=(',', ':')).encode())
                stream.flush(); os.fsync(fd)
            os.replace(path, self.directory / 'owner.json')
            directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(directory)
            finally: os.close(directory)
        finally:
            os.close(fd)
            path.unlink(missing_ok=True)

    def recover(self, previous):
        # Validate all socket identities before any destructive effect. Unknown paths remain untouched.
        identity = previous['socket']
        paths = [self.endpoint] + ([Path(identity['temporary'])] if identity else [])
        owned = []
        for path in paths:
            try: info = path.lstat()
            except FileNotFoundError: continue
            if identity is None or not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() \
                    or (info.st_dev, info.st_ino) != (identity['device'], identity['inode']):
                raise ProtocolFailure('unowned_socket_path')
            owned.append((path, info.st_dev, info.st_ino))
        ids = docker(['ps', '--all', '--quiet', '--no-trunc', '--filter',
                      'label=' + self.label_key + '=' + previous['controller']], timeout=5).decode().split()
        if len(ids) > 1 or any(not CONTAINER.fullmatch(i) for i in ids):
            raise ProtocolFailure('ambiguous_controller_containers')
        for container in ids:
            item = json.loads(docker(['inspect', container], timeout=5))[0]
            config, limits = item['Config'], item['HostConfig']
            if item['Id'] != container or config.get('Labels', {}).get(self.label_key) != previous['controller'] \
                    or config['Image'] not in previous['images'] or config['User'] != '65532:65532' \
                    or limits['NetworkMode'] != 'none' or limits['Privileged'] or not limits['ReadonlyRootfs']:
                raise ProtocolFailure('unowned_controller_container')
            docker(['rm', '--force', container], timeout=5)
        for path, device, inode in owned:
            info = path.lstat()
            if (info.st_dev, info.st_ino) != (device, inode) or not stat.S_ISSOCK(info.st_mode):
                raise ProtocolFailure('socket_identity_changed')
            path.unlink()

    def bind(self, listener):
        # Journal the inode before publication. A crash before/after atomic rename is recoverable.
        parent_bytes = len(os.fsencode(self.endpoint.parent)) + 1
        length = min(32, 107 - parent_bytes - 4)
        if length < 4:
            raise ProtocolFailure('socket_path_too_long')
        self.temporary = self.endpoint.parent / ('.sk-' + self.instance[:length])
        if self.temporary.exists() or self.temporary.is_symlink() or self.endpoint.exists() or self.endpoint.is_symlink():
            raise ProtocolFailure('unowned_socket_path')
        listener.bind(str(self.temporary)); os.chmod(self.temporary, 0o660)
        info = self.temporary.lstat()
        self.current['socket'] = {'temporary': str(self.temporary), 'device': info.st_dev, 'inode': info.st_ino}
        self.write()
        os.rename(self.temporary, self.endpoint)
        return info.st_ino
