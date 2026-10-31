"""Own loopback TLS/SMTP/IMAP fixtures, private disposable CA and no OS trust-store changes."""
from datetime import datetime, timezone
from pathlib import Path
import socket
import ssl
import subprocess
import threading
import warnings
import re

HOST = 'tls-lab.example'


class TlsFixture:
    def __init__(self, directory, mode='modern', service='tls'):
        if mode not in ('modern', 'weak', 'mismatch', 'expired', 'untrusted') \
                or service not in ('tls', 'https', 'smtp_starttls', 'imap_starttls'):
            raise ValueError('closed_tls_fixture_required')
        self.directory = Path(directory)
        self.mode, self.service = mode, service
        self.stopped = threading.Event()
        self.children = []
        self.connections = 0
        self.handshakes = []
        self.server_names = []
        self.listener = None
        self.thread = None

    def command(self, *args):
        return subprocess.run(['openssl', *args], check=True, capture_output=True, timeout=15)

    def __enter__(self):
        self.directory.mkdir(mode=0o700, parents=False, exist_ok=False)
        self.ca = self.directory / 'ca.pem'
        try:
            self.command('req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '7',
                         '-subj', '/CN=Sikkerheit disposable fixture root', '-keyout', str(self.directory / 'ca.key'),
                         '-out', str(self.ca), '-addext', 'basicConstraints=critical,CA:TRUE',
                         '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
            (self.directory / 'index.txt').write_text('')
            (self.directory / 'serial').write_text('01\n')
            cert_host = 'wrong-name.example' if self.mode == 'mismatch' else HOST
            self.context = self.certificate('leaf', cert_host, self.mode == 'expired')
            self.fallback = self.certificate('no-sni', 'wrong-name.example', False)
            def sni(connection, server_name, _context):
                self.server_names.append(server_name)
                connection.context = self.context if server_name == HOST else self.fallback
            self.fallback.set_servername_callback(sni)
            self.listener = socket.socket(); self.listener.bind(('127.0.0.1', 0)); self.listener.listen(16)
            self.port = self.listener.getsockname()[1]; self.listener.settimeout(0.05)
            self.thread = threading.Thread(target=self.serve, daemon=True); self.thread.start()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def certificate(self, name, host, expired):
        key = self.directory / (name + '.key'); cert = self.directory / (name + '.pem')
        csr = self.directory / (name + '.csr'); config = self.directory / (name + '.cnf')
        self.command('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + host,
                     '-keyout', str(key), '-out', str(csr))
        config.write_text(f'''[ca]
default_ca=fixture
[fixture]
dir={self.directory}
database=$dir/index.txt
serial=$dir/serial
certificate=$dir/ca.pem
private_key=$dir/ca.key
default_md=sha256
default_days=7
policy=names
x509_extensions=server
unique_subject=no
[names]
commonName=supplied
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:{host}
''')
        arguments = ['ca', '-batch', '-notext', '-config', str(config), '-in', str(csr), '-out', str(cert),
                     '-outdir', str(self.directory)]
        if expired: arguments += ['-startdate', '20200101000000Z', '-enddate', '20210101000000Z']
        self.command(*arguments)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1 if self.mode == 'weak' else ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2 if self.mode == 'weak' else ssl.TLSVersion.TLSv1_3
        context.set_ciphers('ALL:@SECLEVEL=0' if self.mode == 'weak' else
                            'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:@SECLEVEL=2')
        context.load_cert_chain(cert, key)
        return context

    def serve(self):
        while not self.stopped.is_set():
            try: client, _ = self.listener.accept()
            except socket.timeout: continue
            except OSError: return
            self.connections += 1
            child = threading.Thread(target=self.client, args=(client,), daemon=True)
            self.children.append(child); child.start()

    def line(self, client):
        result = bytearray()
        while len(result) < 4096:
            byte = client.recv(1)
            if not byte: return None
            result.extend(byte)
            if byte == b'\n': return bytes(result)
        raise ValueError('fixture_line_limit')

    def starttls(self, client):
        client.sendall(b'220 tls-lab.example ESMTP\r\n' if self.service == 'smtp_starttls' else b'* OK IMAP fixture\r\n')
        for _ in range(8):
            line = self.line(client)
            if line is None: return False
            fields = line.strip().split()
            if self.service == 'smtp_starttls':
                if fields and fields[0].upper() in (b'EHLO', b'HELO'):
                    client.sendall(b'250-tls-lab.example\r\n250-STARTTLS\r\n250 SIZE 1024\r\n')
                elif fields and fields[0].upper() == b'STARTTLS':
                    client.sendall(b'220 Begin TLS\r\n'); return True
                else: client.sendall(b'500 unsupported\r\n')
            else:
                if len(fields) < 2 or len(fields[0]) > 32: return False
                tag = fields[0]
                if fields[1].upper() == b'CAPABILITY':
                    client.sendall(b'* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\n' + tag + b' OK capability\r\n')
                elif fields[1].upper() == b'STARTTLS':
                    client.sendall(tag + b' OK Begin TLS\r\n'); return True
                else: client.sendall(tag + b' BAD unsupported\r\n')
        return False

    def client(self, client):
        try:
            with client:
                client.settimeout(3)
                if self.service not in ('tls', 'https') and not self.starttls(client): return
                with self.fallback.wrap_socket(client, server_side=True) as secure:
                    self.handshakes.append(secure.version())
                    data = secure.recv(8192)
                    if data.startswith((b'GET ', b'HEAD ')):
                        secure.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                    elif self.service == 'smtp_starttls' and data: secure.sendall(b'250 TLS active\r\n')
                    elif self.service == 'imap_starttls' and data:
                        fields = data.split()
                        if not fields: return
                        tag = fields[0][:32]
                        secure.sendall(b'* CAPABILITY IMAP4rev1 LOGINDISABLED\r\n' + tag + b' OK capability\r\n')
        except (OSError, ValueError):
            pass

    def expectation(self):
        # Independent certificate read; compare UTC expiry without certificate subject/raw fields in final facts.
        raw = self.command('x509', '-in', str(self.directory / 'leaf.pem'), '-noout', '-enddate').stdout.decode().strip()
        expiry = datetime.strptime(raw.partition('=')[2], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
        leaf = str(self.directory / 'leaf.pem')
        trust = str(self.ca) if self.mode != 'untrusted' else '/etc/ssl/certs/ca-certificates.crt'
        chain = subprocess.run(['openssl', 'verify', '-purpose', 'sslserver', '-CAfile', trust, leaf],
                               capture_output=True, timeout=3).returncode == 0
        hostname = subprocess.run(['openssl', 'verify', '-no_check_time', '-CAfile', str(self.ca),
                                   '-verify_hostname', HOST, leaf], capture_output=True, timeout=3).returncode == 0
        protocols = {}
        for field, flag, token in [('tls10', '-tls1', 'TLSv1'), ('tls11', '-tls1_1', 'TLSv1.1'),
                                   ('tls12', '-tls1_2', 'TLSv1.2'), ('tls13', '-tls1_3', 'TLSv1.3')]:
            argv = ['openssl', 's_client', '-brief', flag, '-connect', '127.0.0.1:' + str(self.port),
                    '-servername', HOST, '-CAfile', str(self.ca), '-cipher', 'ALL:@SECLEVEL=0']
            if self.service not in ('tls', 'https'): argv += ['-starttls', 'smtp' if self.service == 'smtp_starttls' else 'imap']
            result = subprocess.run(argv, input=b'\n', capture_output=True, timeout=6)
            text = result.stderr.decode('utf-8', errors='replace')
            matched = re.search(r'Protocol version: (TLSv1(?:\.[0-3])?)', text)
            protocols[field] = 'CONNECTION ESTABLISHED' in text and matched is not None and matched[1] == token
        configured = {'tls10': self.mode == 'weak', 'tls11': self.mode == 'weak',
                      'tls12': True, 'tls13': self.mode != 'weak'}
        if protocols != configured or hostname != (self.mode != 'mismatch') \
                or chain != (self.mode not in ('expired', 'untrusted')):
            raise ValueError('independent_fixture_reference_did_not_match_configuration')
        return {'hostnameMatches': hostname, 'chainTrusted': chain,
                'notAfter': expiry.strftime('%Y-%m-%dT%H:%M:%SZ'), 'protocols': protocols,
                'independentCertificateAndProtocolCommands': True}

    def __exit__(self, *_):
        self.stopped.set()
        if self.listener is not None: self.listener.close()
        if self.thread is not None: self.thread.join(timeout=1)
        for child in self.children: child.join(timeout=4)
        # Delete only our known generated private keys. Public certs/configs are reproducible lab evidence.
        for name in ('ca.key', 'leaf.key', 'no-sni.key'):
            (self.directory / name).unlink(missing_ok=True)
