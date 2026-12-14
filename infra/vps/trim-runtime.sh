#!/bin/sh
# Leaves only the named Ubuntu packages in the service image. The Dockerfile runs this once, as root and without network.
# A kept package stays whole, with its licence text and its record for the vulnerability scanner. The shell, perl and dpkg
# are removed as well: the finished image can neither run a script nor install anything.
set -eu
export LC_ALL=C
info=/var/lib/dpkg/info
work=$(mktemp -d)

printf '%s\n' "$@" | sort -u >"$work/keep"
dpkg-query --show --showformat '${Package}\n' | sort -u >"$work/installed"
absent=$(comm -23 "$work/keep" "$work/installed")
if [ -n "$absent" ]; then echo "Packages to keep are not installed: $absent" >&2; exit 1; fi
comm -13 "$work/keep" "$work/installed" >"$work/drop"

# dpkg itself refuses when a kept package depends on a removed one. The four exceptions serve only the installation scripts
# of base-files, ca-certificates and tzdata, and those have already run.
xargs dpkg --simulate --purge --force-remove-essential --force-remove-protected \
    --ignore-depends=debconf,libcrypt1,mawk,openssl <"$work/drop" >/dev/null

# Package records name some files through /bin and /lib, which are links into /usr.
files_of() {
    while read -r package; do
        for list in "$info/$package.list" "$info/$package":*.list; do
            [ ! -f "$list" ] || sed -E 's#^/(bin|sbin|lib|lib64)(/|$)#/usr/\1\2#' "$list"
        done
    done | sort -u
}
# OpenSSL looks up the trusted certificates through these links, although the openssl program itself is not needed.
{
    files_of <"$work/keep"
    printf '%s\n' /etc/ssl/openssl.cnf /usr/lib/ssl /usr/lib/ssl/cert.pem /usr/lib/ssl/certs /usr/lib/ssl/openssl.cnf
} | sort -u >"$work/kept-files"
files_of <"$work/drop" | comm -23 - "$work/kept-files" >"$work/extra"
while read -r path; do
    if [ -d "$path" ] && [ ! -L "$path" ]; then echo "$path"; fi
done <"$work/extra" >"$work/extra-directories"

# The inventory must name exactly what is left.
xargs dpkg-query --status <"$work/keep" >"$work/status"
while read -r package; do rm -f "$info/$package".* "$info/$package":*; done <"$work/drop"
cp "$work/status" /var/lib/dpkg/status
rm -f /var/lib/dpkg/status-old

comm -23 "$work/extra" "$work/extra-directories" | xargs -d '\n' rm -f --
sort -r "$work/extra-directories" | xargs -d '\n' rmdir --ignore-fail-on-non-empty --
find /etc /usr -xdev -xtype l -delete
find /usr -xdev -type f -perm /6000 -exec chmod a-s {} +
rm -rf "$work"

# Everything left must find its libraries. The LTTng tracing add-on of .NET is optional and never had its library here.
find /usr -xdev -type f ! -name libcoreclrtraceptprovider.so \( -perm /111 -o -name '*.so*' \) | while read -r file; do
    case $(/lib64/ld-linux-x86-64.so.2 --list "$file" 2>&1 || true) in
        *'cannot open shared object file'* | *'not found'*) echo "A library is missing for $file" >&2; exit 1 ;;
    esac
done
