"""Same-schema caption correction. Rollback to c14 understands monthly rows and preserves them."""
import importlib.util
import json
from pathlib import Path
import sys

ENTRYPOINT = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location('monthly', ENTRYPOINT.with_name('monthly_report_release_remote.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.r.HERE = ENTRYPOINT.parent
m.r.ENTRYPOINT = ENTRYPOINT
m.ENTRYPOINT = ENTRYPOINT
m.r.RELEASE = Path('/opt/sikkerheit/releases/monthly-caption-20261027-candidate14r1')
m.r.ESCROW = m.r.ROOT / 'offline-material/monthly-caption-20261027-c14r1'
m.r.TIMER = 'sikkerheit-monthly-caption-c14r1-rollback'
m.r.OLD = 'sha256:0dba656acdf3ef197f71be46f44957cf9000c618744447bea7840a6f1bc18faa'
m.NEW_MIGRATION = False
m.REQUIRE_ZERO_MONTHLY = False

if __name__ == '__main__':
    print(json.dumps({'preflight': m.preflight, 'deploy': m.deploy, 'final': m.final, 'rollback': m.rollback}[sys.argv[1]]()))
