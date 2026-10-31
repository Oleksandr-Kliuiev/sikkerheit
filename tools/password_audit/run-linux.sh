#!/bin/sh
# Start in the existing user's terminal; never sudo, switch identities, or allocate a service PTY.
set -eu
if [ "$(uname -s)" != Linux ]; then
  printf '%s\n' 'password_audit_session_failed: linux_required' >&2
  exit 1
fi
umask 077
export PYTHONDONTWRITEBYTECODE=1
session_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec python3 -I "$session_dir/session.py" "$@"
