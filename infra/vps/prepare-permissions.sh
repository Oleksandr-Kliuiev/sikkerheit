#!/usr/bin/env bash
set -euo pipefail
# Run on Linux as the owner/root after vps-init or verified extraction. Never points at an existing shared root.
root="${1:?Usage: prepare-permissions.sh /srv/sikkerheit}"
[[ "$(uname -s)" == Linux && "$EUID" == 0 && "$root" == /* && -f "$root/config/appsettings.vps.json" ]] || {
  echo 'Requires Linux root and an initialized absolute Sikkerheit directory' >&2; exit 2;
}
if find "$root" -type l -print -quit | read -r _; then
  echo 'Symbolic links are not permitted in the installation root' >&2; exit 2
fi
chmod 700 "$root"
for directory in certificates runtime-secrets config; do
  chown -R root:1654 "$root/$directory"
  find "$root/$directory" -type d -exec chmod 750 {} +
  find "$root/$directory" -type f -exec chmod 440 {} +
done
for directory in files dataprotection; do
  chown -R 1654:1654 "$root/$directory"
  find "$root/$directory" -type d -exec chmod 700 {} +
  find "$root/$directory" -type f -exec chmod 600 {} +
done
for directory in db-secrets maintenance-secrets offline-material backup-credentials backups restore-credentials; do
  [[ -d "$root/$directory" ]] || mkdir -m 700 "$root/$directory"
  chown -R root:root "$root/$directory"
  find "$root/$directory" -type d -exec chmod 700 {} +
  find "$root/$directory" -type f -exec chmod 600 {} +
done
# Only one-off maintenance containers receive these mounts.
chown -R root:1654 "$root/maintenance-secrets" "$root/restore-credentials"
find "$root/maintenance-secrets" "$root/restore-credentials" -type d -exec chmod 750 {} +
find "$root/maintenance-secrets" "$root/restore-credentials" -type f -exec chmod 440 {} +
