#!/bin/sh
# Preserve enrollment identity, Keychain and queued data. Purge is a separate owner decision.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run locally as root after approval'; exit 1; }
base='/Library/Application Support/Sikkerheit/Agent'
for path in "$base" "$base/bin" "$base/verify-now.sh" /Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist; do
    [ ! -L "$path" ] || exit 1
    [ ! -e "$path" ] || [ "$(/usr/bin/stat -f %u "$path")" = 0 ] || exit 1
done
ui='/Applications/Sikkerheit.app'
startup='/Library/LaunchAgents/no.vardahei.sikkerheit.desktop.plist'
for path in "$ui" "$startup"; do
    [ ! -L "$path" ] || exit 1
    [ ! -e "$path" ] || [ "$(/usr/bin/stat -f %u "$path")" = 0 ] || exit 1
done
if [ -e "$ui" ]; then
    [ -z "$(/usr/bin/find "$ui" -type l -print)" ] || exit 1
    [ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$ui/Contents/Info.plist")" = no.vardahei.sikkerheit.desktop ] || exit 1
fi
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
# The operator's configuration is not payload: keep it for a later reinstall (postinstall restores it).
if [ -f "$base/bin/appsettings.json" ] && [ ! -L "$base/bin/appsettings.json" ]; then
    /bin/rm -f "$base/appsettings.json.preserved"
    /bin/mv "$base/bin/appsettings.json" "$base/appsettings.json.preserved"
fi
/bin/rm -rf "$base/bin"
/bin/rm -f "$base/verify-now.sh"
/bin/rm -f /Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist
if [ -d "$ui" ]; then /bin/rm -rf "$ui"; fi
/bin/rm -f "$startup"
/usr/sbin/pkgutil --forget no.vardahei.sikkerheit.agent >/dev/null 2>&1 || true
/usr/sbin/pkgutil --forget no.vardahei.sikkerheit.desktop >/dev/null 2>&1 || true
echo 'Service and payload removed; private state, Keychain and operator configuration preserved.'
