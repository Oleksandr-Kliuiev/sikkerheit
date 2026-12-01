#!/bin/sh
# Render the reviewed host/version/DLL pins before use. This does not install or change security settings.
set -eu
[ "$(/usr/bin/id -u)" = 0 ] || { echo 'root_required'; exit 20; }
[ "$(/usr/bin/uname -s)" = Darwin ] || exit 21
[ "$(/bin/hostname -s)" = '@HOST@' ] || { echo 'wrong_host'; exit 22; }
agent='/Library/Application Support/Sikkerheit/Agent/bin/Sikkerheit.Agent.dll'
status='/Library/Application Support/Sikkerheit.Agent.Status/status.json'
label='system/no.vardahei.sikkerheit.agent'
guard() {
    p="$1"
    while [ "$p" != / ]; do
        [ ! -L "$p" ] && [ -e "$p" ] || exit 23
        [ "$(/usr/bin/stat -f %u "$p")" = 0 ] || exit 23
        mode=$(/usr/bin/stat -f %Lp "$p")
        [ $((0$mode & 022)) = 0 ] || exit 23
        p=$(/usr/bin/dirname "$p")
    done
}
guard "$agent"
guard "$status"
[ "$(/usr/bin/shasum -a 256 "$agent" | /usr/bin/awk '{print $1}')" = '@DLL_SHA256@' ] || { echo 'unsupported_agent_build'; exit 24; }
read_status() { /usr/bin/plutil -extract "$1" raw -o - "$status"; }
[ "$(read_status agentVersion)" = '@VERSION@' ] || exit 24
[ "$(read_status serviceRunning)" = true ] && [ "$(read_status state)" = active ] || { echo 'agent_not_active'; exit 25; }
pid=$(read_status processId)
case "$pid" in ''|*[!0-9]*) exit 25;; esac
actual=$(/bin/launchctl print "$label" | /usr/bin/awk '$1 == "pid" && $2 == "=" { print $3; exit }')
[ "$pid" = "$actual" ] || { echo 'agent_starting_or_stale_status'; exit 25; }
old_scan=$(read_status lastScanAt 2>/dev/null || true)
old_check=$(read_status lastCheckInAt 2>/dev/null || true)
started=$(/bin/date +%s)
/bin/launchctl kill SIGUSR1 "$label"
while [ $(($( /bin/date +%s ) - started)) -lt 90 ]; do
    /bin/sleep 1
    [ "$(read_status processId)" = "$pid" ] || { echo 'agent_restarted_during_verification'; exit 26; }
    scan=$(read_status lastScanAt 2>/dev/null || true)
    check=$(read_status lastCheckInAt 2>/dev/null || true)
    if [ -n "$scan" ] && [ "$scan" != "$old_scan" ] && [ "$check" != "$old_check" ] && [ "$(read_status scanning)" = false ]; then
        elapsed=$(($( /bin/date +%s ) - started))
        /usr/bin/printf '{"localScanCompleted":true,"agentProcessId":%s,"lastCheckInAt":"%s","lastScanAt":"%s","elapsedSeconds":%s,"serverAssessment":"verify_in_Sikkerheit"}\n' "$pid" "$check" "$scan" "$elapsed"
        exit 0
    fi
done
echo 'verification_not_confirmed_within_90_seconds; check agent state and Sikkerheit'
exit 27
