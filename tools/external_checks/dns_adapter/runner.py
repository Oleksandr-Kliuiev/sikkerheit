"""One request per network-isolated process. The controller supplies DNS/HTTP snapshots through stdin."""
import importlib.metadata
import json
import logging
from pathlib import Path
import sys
import warnings

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
logging.disable(logging.CRITICAL)
warnings.filterwarnings('ignore')

from checks import run  # noqa: E402
from protocol import read, InvalidInput  # noqa: E402
from snapshot import SnapshotResolver  # noqa: E402


def main():
    try:
        if importlib.metadata.version('checkdmarc') != '6.0.4':
            raise RuntimeError()
        request = read(sys.stdin.buffer)
        result = run(request, SnapshotResolver(request['dns']))
        code = 0
    except (InvalidInput, ValueError, TypeError, RecursionError):
        # No exception text: it could contain public contact addresses, raw records or attacker-controlled data.
        result = {'schemaVersion': 'sikkerheit-checkdmarc-output-v1', 'state': 'error', 'reasonCode': 'invalid_input'}
        code = 2
    except Exception:
        result = {'schemaVersion': 'sikkerheit-checkdmarc-output-v1', 'state': 'error', 'reasonCode': 'tool_error'}
        code = 3
    sys.stdout.write(json.dumps(result, separators=(',', ':'), allow_nan=False) + '\n')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
