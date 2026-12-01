"""Root-only handshake for real HTTP/lease mutations while the exact parser Python child is stopped."""
import json
import os
from pathlib import Path
import time

from native_engine_probe import Engine


class RunningChild:
    def __init__(self, process):
        self.process = process
        self.done = self

    def is_set(self):
        return self.process.poll() is not None


def control(path, value):
    temporary = path.with_suffix('.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchown(fd, 60051, 60051)
        with os.fdopen(fd, 'w', closefd=False) as stream:
            json.dump(value, stream); stream.flush()
        os.rename(temporary, path)
    finally:
        os.close(fd)


def wait_for(path, process, timeout):
    until = time.monotonic() + timeout
    while not path.exists():
        if process.poll() is not None or time.monotonic() >= until:
            raise ValueError('native_parser_handshake_failed')
        time.sleep(0.01)


def exercise(process, output, instance, image):
    if os.getuid() != 0:
        raise ValueError('root_lab_controller_required')
    wait_for(output / 'arming.json', process, 30)
    engine = Engine()
    if engine.owned(instance): raise ValueError('fresh_parser_case_required')
    control(output / 'observer-ready', {'ready': True})
    identifier, worker, watchdog = engine.freeze_python(instance, image, RunningChild(process))
    started = time.monotonic()
    control(output / 'parser-stopped.json', {'pythonStopped': True})
    wait_for(output / 'worker-stopped.json', process, 12)
    while engine.inspect(identifier, instance, image) is not None:
        if time.monotonic() - started > 20:
            raise ValueError('cancelled_parser_cleanup_not_bounded')
        time.sleep(0.05)
    control(output / 'parser-cleaned.json', {'removed': True})
    return {'pythonChildStoppedViaPidfd': True, 'watchdogNotPaused': True,
            'containerRemoved': True, 'cleanupSeconds': time.monotonic() - started}
