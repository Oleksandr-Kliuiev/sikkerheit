#!/bin/sh
# Preserve enrollment identity, Keychain and queued data. Purge is a separate owner decision.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run locally as root after approval'; exit 1; }
base='/Library/Application Support/Sikkerheit/Agent'
for path in "$base" "$base/bin" /Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist; do
    [ ! -L "$path" ] || exit 1
    [ ! -e "$path" ] || [ "$(/usr/bin/stat -f %u "$path")" = 0 ] || exit 1
done
if /bin/launchctl print system/no.vardahei.sikkerheit.agent >/dev/null 2>&1; then
    /bin/launchctl bootout system/no.vardahei.sikkerheit.agent
fi
# bootout can return while launchd is still draining the process. Do not remove
# its executable or report success before the job has actually disappeared.
attempt=0
while /bin/launchctl print system/no.vardahei.sikkerheit.agent >/dev/null 2>&1; do
    [ "$attempt" -lt 30 ] || { echo 'Service stop timed out; payload preserved.'; exit 1; }
    /bin/sleep 1
    attempt=$((attempt + 1))
done
/bin/rm -rf "$base/bin"
/bin/rm -f /Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist
/usr/sbin/pkgutil --forget no.vardahei.sikkerheit.agent >/dev/null 2>&1 || true
echo 'Service and payload removed; private state and Keychain preserved.'
