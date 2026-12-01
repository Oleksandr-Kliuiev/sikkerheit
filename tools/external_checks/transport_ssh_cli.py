"""Qualification instrumentation: a fixed-profile scanner must never invoke rate/stress methods."""
import sys

sys.path.insert(0, '/opt/sikkerheit-transport/ssh_audit-3.9.0-py3-none-any.whl')
from ssh_audit.dheat import DHEat


def forbidden(*args, **kwargs):
    raise RuntimeError('stress_or_rate_probe_forbidden')


DHEat.run = forbidden
DHEat.dh_rate_test = forbidden
from ssh_audit.ssh_audit import main
sys.exit(main())
