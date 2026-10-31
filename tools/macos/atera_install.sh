#!/bin/sh
# Render the three reviewed public pins before uploading to Atera. No enrollment secrets.
set -eu
umask 077
expected_host='@HOST@'
candidate='@PACKAGE@'
expected_sha='@SHA256@'
expected_version='@VERSION@'
[ "$(/usr/bin/id -u)" = 0 ] || exit 20
[ "$(/bin/hostname)" = "$expected_host" ] || exit 21
# Atera may execute its shell under Rosetta; qualify hardware, not the parent process ISA.
[ "$(/usr/sbin/sysctl -n hw.optional.arm64)" = 1 ] || exit 22
/usr/bin/printf 'runtime_arch=%s hardware_arm64=1\n' "$(/usr/bin/uname -m)"
[ -f "$candidate" ] && [ ! -L "$candidate" ] || exit 23
parent=$(/usr/bin/dirname "$candidate")
while [ "$parent" != / ]; do
    [ -d "$parent" ] && [ ! -L "$parent" ] || exit 23
    parent=$(/usr/bin/dirname "$parent")
done
for path in '/Library/Application Support/Sikkerheit/Agent' '/Library/Application Support/Sikkerheit.Agent.Status' /Applications/Sikkerheit.app /Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist /Library/LaunchAgents/no.vardahei.sikkerheit.desktop.plist; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || exit 24
done
for label in no.vardahei.sikkerheit.agent no.vardahei.sikkerheit.desktop; do
    if /usr/sbin/pkgutil --pkg-info "$label" >/dev/null 2>&1; then exit 24; fi
done
if /bin/launchctl print system/no.vardahei.sikkerheit.agent >/dev/null 2>&1; then exit 24; fi
stage=$(/usr/bin/mktemp -d /private/var/tmp/sikkerheit-atera.XXXXXXXX)
/usr/bin/printf '%s\n' "$expected_sha" > "$stage/owner.sha256"
/bin/cp "$candidate" "$stage/candidate.pkg"
[ "$(/usr/bin/shasum -a 256 "$stage/candidate.pkg" | /usr/bin/awk '{print $1}')" = "$expected_sha" ] || exit 25
/usr/sbin/installer -pkg "$stage/candidate.pkg" -target / > "$stage/installer.log" 2>&1
for label in no.vardahei.sikkerheit.agent no.vardahei.sikkerheit.desktop; do
    [ "$(/usr/sbin/pkgutil --pkg-info "$label" | /usr/bin/awk '/^version:/ {print $2}')" = "$expected_version" ] || exit 26
done
/bin/launchctl print system/no.vardahei.sikkerheit.agent > "$stage/launchd.txt"
console_uid=$(/usr/bin/stat -f %u /dev/console)
if [ "$console_uid" -ge 500 ] && /bin/launchctl print "gui/$console_uid" >/dev/null 2>&1; then
    /bin/launchctl bootstrap "gui/$console_uid" /Library/LaunchAgents/no.vardahei.sikkerheit.desktop.plist
fi
/usr/bin/printf 'sikkerheit_installed version=%s sha256=%s console_uid=%s evidence=%s\n' "$expected_version" "$expected_sha" "$console_uid" "$stage"
