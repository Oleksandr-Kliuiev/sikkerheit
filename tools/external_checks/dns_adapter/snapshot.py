"""A dnspython resolver backed only by validated DNS wire snapshots; it never opens a socket."""
import base64
import binascii
import re

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

from protocol import InvalidInput, TYPES, name


class SnapshotResolver:
    lifetime = 0.1

    def __init__(self, rows):
        self.rows = {}
        self.missing = set()
        self.failures = set()
        self.calls = 0
        for row in rows:
            key = (row['name'], row['type'])
            if row['state'] != 'answer':
                self.rows[key] = row['state']
                continue
            try:
                wire = base64.b64decode(row['wire'], validate=True)
                if len(wire) > 65535:
                    raise InvalidInput()
                message = dns.message.from_wire(wire, ignore_trailing=False)
                q = message.question
                if len(q) != 1 or q[0].name.to_text().rstrip('.').lower() != key[0] or q[0].rdtype != dns.rdatatype.from_text(key[1]) \
                        or q[0].rdclass != dns.rdataclass.IN or not message.flags & dns.flags.QR \
                        or message.flags & dns.flags.TC or message.opcode() != dns.opcode.QUERY:
                    raise InvalidInput()
                if sum(len(section) for section in (message.answer, message.authority, message.additional)) > 128:
                    raise InvalidInput()
                self.rows[key] = message
            except (binascii.Error, dns.exception.DNSException, ValueError):
                raise InvalidInput() from None

    def reset_failures(self):
        self.failures.clear()

    def resolve(self, qname, rdtype, **_):
        self.calls += 1
        if self.calls > 512:
            self.failures.add('tool_error')
            raise dns.exception.Timeout(timeout=0.1)
        host = name(str(qname).rstrip('.').lower())
        kind = dns.rdatatype.to_text(rdtype) if isinstance(rdtype, int) else str(rdtype).upper()
        if kind not in TYPES:
            raise InvalidInput()
        key = (host, kind)
        value = self.rows.get(key)
        if value is None:
            self.missing.add(key)
            raise dns.exception.Timeout(timeout=0.1)
        if isinstance(value, str):
            self.failures.add(value)
            raise dns.exception.Timeout(timeout=0.1)
        if value.rcode() == dns.rcode.NXDOMAIN:
            raise dns.resolver.NXDOMAIN(qnames=[dns.name.from_text(host)], responses={dns.name.from_text(host): value})
        if value.rcode() != dns.rcode.NOERROR:
            self.failures.add('network_error')
            raise dns.exception.Timeout(timeout=0.1)
        return dns.resolver.Answer(dns.name.from_text(host), dns.rdatatype.from_text(kind), dns.rdataclass.IN, value)

    def has_record(self, host, prefix):
        response = self.rows.get((host, 'TXT'))
        if not isinstance(response, dns.message.Message):
            return False
        try:
            records = dns.resolver.Answer(dns.name.from_text(host), dns.rdatatype.TXT, dns.rdataclass.IN, response)
        except dns.exception.DNSException:
            return False
        for record in records:
            text = b''.join(record.strings).decode('utf-8', errors='replace')
            if re.match(re.escape(prefix) + r'(?:[ ;]|$)', text, re.IGNORECASE):
                return True
        return False

    def nxdomain(self, host):
        value = self.rows.get((host, 'TXT'))
        return isinstance(value, dns.message.Message) and value.rcode() == dns.rcode.NXDOMAIN \
            and not any(rrset.name.to_text().rstrip('.').lower() == host for rrset in value.answer)


class DmarcDiscoveryResolver:
    """Do not let 6.0.4's courtesy apex query abort the RFC 9989 tree walk.

    The original snapshot and NXDOMAIN stay intact. Only this parser call sees a generic DNS exception for that
    courtesy query, which the public API explicitly skips; policy selection still uses the original NXDOMAIN.
    """
    lifetime = 0.1

    def __init__(self, domain, source):
        self.domain = domain
        self.source = source

    def resolve(self, qname, rdtype, **kwargs):
        try:
            return self.source.resolve(qname, rdtype, **kwargs)
        except dns.resolver.NXDOMAIN:
            kind = dns.rdatatype.to_text(rdtype) if isinstance(rdtype, int) else str(rdtype).upper()
            if str(qname).rstrip('.').lower() == self.domain and kind == 'TXT':
                raise dns.exception.DNSException() from None
            raise
