#!/usr/bin/env python3
"""Pin the VM host key after comparing its fingerprint with the Windows console.

No credentials are read/printed. Run only after the owner enables the lab channel.
This does not log in or accept an unverified key.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess


def verified_host_key(output: str, address: str, fingerprint: str) -> str:
    """Treat keyscan as untrusted input and require the out-of-band fingerprint."""
    if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint):
        raise ValueError("Expected the SHA256 fingerprint displayed in Windows")
    records = {line.strip() for line in output.splitlines() if line.strip() and not line.startswith("#")}
    if len(records) != 1:
        raise ValueError("Expected exactly one Ed25519 host key")
    record = records.pop()
    fields = record.split()
    if len(fields) != 3 or fields[:2] != [f"[{address}]:2222", "ssh-ed25519"]:
        raise ValueError("Unexpected SSH host key record")
    blob = base64.b64decode(fields[2], validate=True)
    if len(blob) != 51 or blob[:19] != b"\0\0\0\x0bssh-ed25519\0\0\0\x20":
        raise ValueError("Invalid Ed25519 host key")
    actual = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    if actual != fingerprint:
        raise ValueError("HOST KEY MISMATCH: no trust files written; check the Windows console")
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guest_address")
    parser.add_argument("fingerprint", help="SHA256 fingerprint from the trusted Windows console")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    access = root / ".dev/fusion-lab/access"
    settings = json.loads((access / "disc/lab-access.json").read_text())
    host = ipaddress.IPv4Address(settings["hostAddress"])
    guest = ipaddress.IPv4Address(args.guest_address)
    if str(guest) != args.guest_address or not host.is_private or host.packed[-1] != 1:
        raise ValueError("Expected a canonical Fusion NAT IPv4 address")
    if guest not in ipaddress.IPv4Network(f"{host}/24", strict=False) or guest.packed[-1] not in range(3, 255):
        raise ValueError("Guest address is outside the expected Fusion NAT subnet")
    identity = access / "id_ed25519"
    if access.is_symlink() or identity.is_symlink() or (identity.stat().st_mode & 0o777) != 0o600:
        raise ValueError("Lab private key must be a regular local 0600 file")
    if (access.stat().st_mode & 0o777) != 0o700:
        raise ValueError("Lab access directory must be 0700")
    scan = subprocess.run(
        ["/usr/bin/ssh-keyscan", "-T", "5", "-t", "ed25519", "-p", "2222", str(guest)],
        capture_output=True, text=True, timeout=15, check=True,
    )
    record = verified_host_key(scan.stdout, str(guest), args.fingerprint)
    known_hosts = access / "known_hosts"
    config_file = access / "ssh_config"
    for path in (known_hosts, config_file):
        if path.is_symlink():
            raise ValueError("Refusing a symlink for a lab trust file")
    if known_hosts.exists() and known_hosts.read_text().strip() != record:
        raise ValueError("An existing lab host pin differs; it was not replaced")
    def quoted(path: Path) -> str:
        return '"' + str(path).replace('\\', '\\\\').replace('"', '\\"') + '"'
    config = f"""Host sikkerheit-lab
    HostName {guest}
    User sikkerheitlab
    Port 2222
    BindAddress {host}
    IdentityFile {quoted(identity)}
    IdentityAgent none
    IdentitiesOnly yes
    BatchMode yes
    PreferredAuthentications publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    StrictHostKeyChecking yes
    UserKnownHostsFile {quoted(known_hosts)}
    GlobalKnownHostsFile /dev/null
    HostKeyAlgorithms ssh-ed25519
    RequestTTY no
    ForwardAgent no
    ClearAllForwardings yes
    ConnectTimeout 8
    ConnectionAttempts 1
    ServerAliveInterval 15
    ServerAliveCountMax 2
"""
    for path, value in ((known_hosts, record + "\n"), (config_file, config)):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(value)
    print("Windows host fingerprint matched. Local lab SSH configuration saved; login not yet tested.")


if __name__ == "__main__":
    main()
