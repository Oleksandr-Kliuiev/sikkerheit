#!/usr/bin/env python3
"""Create short-lived certificates for an isolated Fusion lab, never for deployment."""
import argparse
import os
import subprocess
from pathlib import Path


def prepare(root, days=2):
    if not 1 <= days <= 14:
        raise ValueError("Lab certificate lifetime must be 1..14 days")
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    tls = root / 'tls'
    tls.mkdir(mode=0o700)

    def openssl(*args):
        subprocess.run(['openssl', *map(str, args)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', tls / 'ca.key',
                '-out', tls / 'ca.pem', '-days', str(days), '-subj', '/CN=Sikkerheit isolated ARM64 lab CA',
                '-addext', 'basicConstraints=critical,CA:TRUE',
                '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
        for kind, san in [('server', 'IP:192.168.32.1,DNS:agent.arm64.lab.invalid'),
                          ('inspection', 'IP:192.168.32.1'), ('wrong', 'DNS:wrong.arm64.lab.invalid'),
                          ('expired', 'IP:192.168.32.1')]:
            openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', tls / f'{kind}.key',
                    '-out', tls / f'{kind}.csr', '-subj', f'/CN={kind}.arm64.lab.invalid')
            extension = tls / f'{kind}.ext'
            extension.write_text(f'subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\n'
                                 'keyUsage=critical,digitalSignature,keyEncipherment\n'
                                 'extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid,issuer\n'
                                 'subjectKeyIdentifier=hash\n')
            if kind != 'expired':
                openssl('x509', '-req', '-in', tls / f'{kind}.csr', '-CA', tls / 'ca.pem',
                        '-CAkey', tls / 'ca.key', '-CAcreateserial', '-out', tls / f'{kind}.pem',
                        '-days', str(days), '-sha256', '-extfile', extension)
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', tls / 'untrusted.key',
                '-out', tls / 'untrusted.pem', '-days', str(days), '-subj', '/CN=untrusted.arm64.lab.invalid',
                '-addext', 'subjectAltName=IP:192.168.32.1')
        (tls / 'index.txt').touch()
        (tls / 'serial.txt').write_text('1000\n')
        (tls / 'newcerts').mkdir()
        (tls / 'ca.conf').write_text(f'''[ca]
default_ca=lab
[lab]
database={tls}/index.txt
new_certs_dir={tls}/newcerts
serial={tls}/serial.txt
certificate={tls}/ca.pem
private_key={tls}/ca.key
default_md=sha256
policy=names
x509_extensions=server
[names]
commonName=supplied
[server]
subjectAltName=IP:192.168.32.1
basicConstraints=critical,CA:FALSE
extendedKeyUsage=serverAuth
authorityKeyIdentifier=keyid,issuer
subjectKeyIdentifier=hash
''')
        # The negative fixture must already be expired, without changing the guest clock.
        openssl('ca', '-batch', '-config', tls / 'ca.conf', '-startdate', '200101000000Z',
                '-enddate', '210101000000Z', '-in', tls / 'expired.csr',
                '-out', tls / 'expired.pem', '-notext')
        openssl('x509', '-in', tls / 'ca.pem', '-outform', 'DER', '-out', tls / 'lab-ca.cer')
    finally:
        for key in tls.glob('*.key'):
            os.chmod(key, 0o600)
    print('Lab TLS certificates ready. Copy only lab-ca.cer to the guest; retain private keys on Mac.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--days', type=int, default=2)
    args = parser.parse_args()
    prepare(args.root.resolve(), args.days)
