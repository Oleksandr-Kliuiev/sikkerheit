#!/usr/bin/env bash
# Adds a fourth demo customer that is monitored only through PC agents (no Microsoft 365), as most real customers
# start: Windows and Mac devices with fresh, risky and stale data. Run after seed-demo.sh; local Development only.
set -euo pipefail
api="${API:-http://localhost:5080}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
jar="$(mktemp)"
work="$(mktemp -d)"
trap 'rm -rf "$jar" "$work"' EXIT
csrf="$(curl -sf -c "$jar" -H 'Content-Type: application/json' \
  -d '{"entraUserId":"00000000-0000-4000-8000-000000000001","displayName":"Dev Admin","roles":["Admin"]}' \
  "$api/auth/dev/login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrfToken"])')"
post() { curl -sf -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "$2" "$api$1"; }
name="Fjellsiden Legekontor AS"
org="$(curl -sf -b "$jar" "$api/api/v1/organizations?limit=100" | python3 -c '
import json, sys
print(next((i["organization"]["id"] for i in json.load(sys.stdin)["items"] if i["organization"]["name"] == sys.argv[1]), ""))' "$name")"
[ -n "$org" ] || org="$(post /api/v1/organizations "{\"name\":\"$name\",\"timezone\":\"Europe/Oslo\",\"reportLanguage\":\"nb\"}" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
key="$(post "/api/v1/organizations/$org/enrollment-keys" '{"label":"Demo PC-er"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["enrollmentKey"])')"
# The synthetic Windows scenarios are full schema-valid batches; split them into one file per scenario.
python3 - "$root/tools/windows-lab/synthetic/windows-scenarios.json" "$work" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
for name, batch in data['scenarios'].items():
    json.dump(batch, open(f'{sys.argv[2]}/{name}.json', 'w'))
PY
agent="$root/tools/dev/DemoAgent/bin/Release/net10.0/DemoAgent.dll"
[ -f "$agent" ] || dotnet build "$root/tools/dev/DemoAgent/DemoAgent.csproj" -c Release -v q >/dev/null
run() { dotnet "$agent" --api "$api" --key "$key" --name "$1" --platform "$2" --batch "$3" --hours-ago "$4"; }
run "RESEPSJON-01" windows "$work/healthy.json" 3
run "LEGE-KONTOR-02" windows "$work/risky.json" 4
run "LAB-PC-03" windows "$work/unknown.json" 5
run "GAMMEL-PC-04" windows "$work/healthy.json" 130
run "MacBook-Daglig-leder" macos "$root/development-package/examples/scan-batch-macos.json" 2
echo "Demo PC customer is ready: $org"
