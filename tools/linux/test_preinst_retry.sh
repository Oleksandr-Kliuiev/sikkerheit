#!/bin/sh
# Run only in a disposable Linux container with scripts in /tmp.
set -eu
[ -f /.dockerenv ] && [ "$(id -u)" = 0 ] || exit 1
mkdir -p /tmp/fakebin /usr/lib/systemd/system /opt/sikkerheit/agent /var/lib/sikkerheit-agent
chmod 700 /var/lib/sikkerheit-agent
printf '%s\n' no.vardahei.sikkerheit.linux-agent > /var/lib/sikkerheit-agent/.package-owned
printf '%s\n' '{"Agent":{"Proxy":"http://proxy.invalid"}}' > /opt/sikkerheit/agent/appsettings.json
cat > /tmp/fakebin/dpkg <<'EOF'
#!/bin/sh
printf '%s\n' amd64
EOF
cat > /tmp/fakebin/systemctl <<'EOF'
#!/bin/sh
case "$1" in
 is-active) [ ! -e /tmp/status-error ] || exit 1
            [ -e /tmp/running ] || exit 3 ;;
 stop) [ ! -e /tmp/fail-stop ] || exit 1
       [ -e /tmp/noop-stop ] || rm -f /tmp/running ;;
 *) exit 1 ;;
esac
EOF
chmod 755 /tmp/fakebin/*
export PATH=/tmp/fakebin:/usr/sbin:/usr/bin:/sbin:/bin
sed 's/@ARCH@/amd64/g; s/@INCLUDE_UI@/0/g' /tmp/preinst > /tmp/test-preinst
touch /tmp/running /tmp/fail-stop
if sh /tmp/test-preinst upgrade; then exit 10; fi
[ "$(cat /var/lib/sikkerheit-agent/.upgrade-running)" = 1 ]
[ -e /tmp/running ] && [ -e /var/lib/sikkerheit-agent/.operator-config-pending ]
rm /tmp/fail-stop
sh /tmp/test-preinst upgrade
[ ! -e /tmp/running ] && [ "$(cat /var/lib/sikkerheit-agent/.upgrade-running)" = 1 ]
printf '%s\n' 'failed stop is retried, original running state preserved'
touch /tmp/running /tmp/noop-stop
if sh /tmp/test-preinst upgrade; then exit 11; fi
[ -e /tmp/running ] && [ "$(cat /var/lib/sikkerheit-agent/.upgrade-running)" = 1 ]
printf '%s\n' 'stop reporting success without stopping is refused'
rm /tmp/noop-stop /tmp/running /var/lib/sikkerheit-agent/.upgrade-running
sh /tmp/test-preinst upgrade
[ "$(cat /var/lib/sikkerheit-agent/.upgrade-running)" = 0 ]
touch /tmp/running
sh /tmp/test-preinst upgrade
[ ! -e /tmp/running ] && [ "$(cat /var/lib/sikkerheit-agent/.upgrade-running)" = 0 ]
printf '%s\n' 'service started between retries is stopped; original stopped state preserved'
rm /var/lib/sikkerheit-agent/.upgrade-running
ln -s /tmp/foreign /var/lib/sikkerheit-agent/.upgrade-running
if sh /tmp/test-preinst upgrade; then exit 12; fi
rm /var/lib/sikkerheit-agent/.upgrade-running
printf '%s\n' invalid > /var/lib/sikkerheit-agent/.upgrade-running
chmod 600 /var/lib/sikkerheit-agent/.upgrade-running
if sh /tmp/test-preinst upgrade; then exit 13; fi
printf '%s\n' 'symlink and invalid marker are refused'
rm /var/lib/sikkerheit-agent/.upgrade-running
touch /tmp/status-error
if sh /tmp/test-preinst upgrade; then exit 14; fi
[ ! -e /var/lib/sikkerheit-agent/.upgrade-running ]
printf '%s\n' 'systemctl error is not mistaken for an inactive service'
rm /tmp/status-error
touch /tmp/running /tmp/fail-stop
if sh /tmp/prerm upgrade; then exit 15; fi
[ "$(cat /var/lib/sikkerheit-agent/.upgrade-running)" = 1 ]
# Model a stop that took effect even though the command returned an error.
rm /tmp/running /tmp/fail-stop
sh /tmp/prerm upgrade
[ "$(cat /var/lib/sikkerheit-agent/.upgrade-running)" = 1 ]
sh /tmp/test-preinst upgrade
[ "$(cat /var/lib/sikkerheit-agent/.upgrade-running)" = 1 ]
printf '%s\n' 'prerm retry and preinst preserve the original running state'
rm /var/lib/sikkerheit-agent/.upgrade-running
touch /tmp/status-error
if sh /tmp/prerm upgrade; then exit 16; fi
[ ! -e /var/lib/sikkerheit-agent/.upgrade-running ]
printf '%s\n' 'prerm refuses unknown systemctl state'
