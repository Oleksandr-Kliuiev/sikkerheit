"""Read-only Atera Bearer API inventory. No installation, updates, tickets or deletes.

Default is an offline plan. --fetch reads all Customers/Agents pages and stores
only a small field allowlist locally. Never follows redirects or arbitrary URLs.
"""
import argparse
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import ssl
import stat
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ROOT / '.dev/atera'
HOST = 'app.atera.com'
MAX_PAGES = 100


class ReadFailure(Exception):
    pass


def private_key(path=None):
    credential_directory = os.environ.get('CREDENTIALS_DIRECTORY') if path is not None else None
    path = (path or PRIVATE / 'api-key').absolute()
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ReadFailure('symlink_key')
    info = path.stat()
    systemd_credential = (credential_directory is not None and path.parent == Path(credential_directory)
                          and path.parent.parent == Path('/run/credentials') and info.st_uid == 0)
    private_mode = 0o037 if systemd_credential else 0o077  # systemd can grant group read via ACL
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & private_mode or info.st_size > 8192
            or not (info.st_uid == os.getuid() or systemd_credential)):
        raise ReadFailure('unsafe_key_file')
    key = path.read_text(encoding='ascii')
    if len(key.split('.')) != 3 or any(ord(c) < 33 or ord(c) > 126 for c in key):
        raise ReadFailure('expected_bearer_token')
    return key


def request(endpoint, page, key):
    path = endpoint + '?' + urlencode({'page': page, 'itemsInPage': 20})
    connection = http.client.HTTPSConnection(HOST, context=ssl.create_default_context(), timeout=20)
    try:
        connection.request('GET', path, headers={'Authorization': 'Bearer ' + key,
            'Accept': 'application/json', 'User-Agent': 'Sikkerheit-readonly-inventory/0.3.3'})
        response = connection.getresponse()
        if response.status != 200:
            # A 429 stops the whole collection; there is no automatic retry loop.
            raise ReadFailure('http_' + str(response.status))
        body = response.read(2 * 1024 * 1024 + 1)
        if len(body) > 2 * 1024 * 1024:
            raise ReadFailure('response_too_large')
        return json.loads(body)
    finally:
        connection.close()


def integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


def next_page(link, endpoint, expected):
    if not isinstance(link, str):
        raise ReadFailure('invalid_next_link')
    url = urlsplit(link)
    if url.scheme not in ('', 'https') or url.netloc not in ('', HOST, HOST + ':443') \
            or url.path != endpoint or url.fragment or url.username or url.password:
        raise ReadFailure('untrusted_next_link')
    query = parse_qs(url.query, keep_blank_values=True, strict_parsing=True)
    if query != {'page': [str(expected)], 'itemsInPage': ['20']}:
        raise ReadFailure('unexpected_pagination')


def pages(endpoint, id_field, key):
    output, seen, expected_count, expected_pages = [], set(), None, None
    for number in range(1, MAX_PAGES + 1):
        data = request(endpoint, number, key)
        if not isinstance(data, dict) or data.get('page') != number:
            raise ReadFailure('wrong_page')
        count, total, size, items = (data.get(k) for k in ('totalItemCount', 'totalPages', 'itemsInPage', 'items'))
        if not all(integer(v) for v in (count, total, size)) or not 0 <= count <= 2000 \
                or not 0 <= total <= MAX_PAGES or size != 20 or not isinstance(items, list) or len(items) > 20:
            raise ReadFailure('invalid_page_metadata')
        if number == 1:
            expected_count, expected_pages = count, total
        if (count, total) != (expected_count, expected_pages) or total != (count + 19) // 20:
            raise ReadFailure('inventory_changed_or_inconsistent')
        for item in items:
            if not isinstance(item, dict) or not integer(item.get(id_field)) or item[id_field] <= 0 \
                    or item[id_field] in seen:
                raise ReadFailure('invalid_or_duplicate_identity')
            seen.add(item[id_field])
            output.append(item)
        link = data.get('nextLink')
        if number >= total:
            if link or len(output) != count:
                raise ReadFailure('incomplete_inventory')
            return output
        if len(items) != 20:
            raise ReadFailure('short_nonfinal_page')
        next_page(link, endpoint, number + 1)
        time.sleep(1)  # deliberately slow bounded reads; no retry on 429
    raise ReadFailure('page_limit')


def text(value, maximum=512):
    return value if isinstance(value, str) and len(value) <= maximum else None


def normalize(customers, agents):
    return {'customers': [{'customerId': str(c['CustomerID']), 'name': text(c.get('CustomerName'))} for c in customers],
        'agents': [{'agentId': str(a['AgentID']),
                    'customerId': str(a['CustomerID']) if integer(a.get('CustomerID')) and a['CustomerID'] > 0 else None,
                    'name': text(a.get('AgentName')), 'operatingSystem': text(a.get('OS')),
                    'online': a.get('Online') if isinstance(a.get('Online'), bool) else None,
                    'lastSeen': text(a.get('LastSeen'), 100)} for a in agents]}


def scoped_inventory(customer_ids, key):
    customers, agents, seen = [], [], set()
    for customer_id in customer_ids:
        customer = request(f'/api/v3/customers/{customer_id}', 1, key)
        if not isinstance(customer, dict) or not integer(customer.get('CustomerID')) or customer['CustomerID'] != customer_id:
            raise ReadFailure('customer_identity_mismatch')
        rows = pages(f'/api/v3/agents/customer/{customer_id}', 'AgentID', key)
        for row in rows:
            if not integer(row.get('CustomerID')) or row['CustomerID'] != customer_id or row['AgentID'] in seen:
                raise ReadFailure('agent_customer_mismatch')
            seen.add(row['AgentID'])
        customers.append(customer)
        agents.extend(rows)
    return customers, agents


def publish_snapshot(destination, content, replace):
    if not replace:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
        return
    fd, temporary = tempfile.mkstemp(prefix='.inventory-', dir=destination.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--output', type=Path, help='Private snapshot path. By default, existing files are never overwritten.')
    parser.add_argument('--customer-id', action='append', type=int, default=[], help='Fetch only this customer. Repeat for each approved customer.')
    parser.add_argument('--key-file', type=Path, help='Existing private Atera key for a scoped export.')
    parser.add_argument('--replace', action='store_true', help='Atomically replace a scoped snapshot after a complete read.')
    args = parser.parse_args()
    phase = 'plan'
    try:
        if not args.fetch:
            print(json.dumps({'host': HOST, 'methods': ['GET'], 'domains': ['Customers', 'Agents'],
                              'defaultMode': 'offline_plan', 'maximumPagesPerDomain': MAX_PAGES}))
            return 0
        customer_ids = args.customer_id
        if (len(customer_ids) > 100 or len(set(customer_ids)) != len(customer_ids)
                or any(not 0 < value < 10**20 for value in customer_ids)
                or ((args.replace or args.key_file) and not (customer_ids and args.output))):
            raise ReadFailure('invalid_customer_scope')
        key = private_key(args.key_file)
        if args.key_file is None and (PRIVATE.stat().st_mode & 0o077 or PRIVATE.stat().st_uid != os.getuid()):
            raise ReadFailure('directory_not_private')
        destination = args.output if args.output is not None else PRIVATE / 'inventory-20261019.json'
        destination = destination.absolute()
        parent = destination.parent
        if parent.is_symlink() or not parent.is_dir() or parent.stat().st_uid != os.getuid() or parent.stat().st_mode & 0o077:
            raise ReadFailure('output_directory_not_private')
        if destination.is_symlink() or (destination.exists() and (not args.replace or not destination.is_file())):
            raise ReadFailure('output_exists')
        started = datetime.now(timezone.utc).isoformat()
        if customer_ids:
            phase = 'scoped_inventory'
            customers, agents = scoped_inventory(customer_ids, key)
        else:
            phase = 'customers'
            customers = pages('/api/v3/customers', 'CustomerID', key)
            time.sleep(1)
            phase = 'agents'
            agents = pages('/api/v3/agents', 'AgentID', key)
        result = {'schemaVersion': 'atera-readonly-inventory-v1', 'startedAt': started,
                  'capturedAt': datetime.now(timezone.utc).isoformat(), 'complete': True,
                  'credentialScopeVerified': False, 'sikkerheitMappingsConfirmed': False,
                  **normalize(customers, agents)}
        content = json.dumps(result, ensure_ascii=False, indent=2)
        if key in content:
            raise ReadFailure('secret_reflection')
        publish_snapshot(destination, content, args.replace)
        print(json.dumps({'complete': True, 'customers': len(customers), 'agents': len(agents),
                          'online': sum(a['online'] is True for a in result['agents']),
                          'readOnly': True, 'mappingsConfirmed': False, 'credentialScopeVerified': False}))
        return 0
    except Exception as error:
        print(json.dumps({'failed': True, 'phase': phase, 'complete': False, 'automaticRetryAllowed': False,
                          'errorCode': str(error) if isinstance(error, ReadFailure) else 'transport_or_validation'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
