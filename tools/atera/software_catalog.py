"""Build a reviewed policy catalog from official vendor versions and the NVD 2.0 API.

Offline validation is the default. --fetch makes bounded public GET requests;
the output is a draft, never a policy update. No CPE is guessed from a display name.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import time
from urllib.parse import urlencode

VENDORS = {
    'chrome': ('versionhistory.googleapis.com', '/v1/chrome/platforms/win64/channels/stable/versions?pageSize=1'),
    'edge': ('edgeupdates.microsoft.com', '/api/products?view=enterprise'),
    'firefox': ('product-details.mozilla.org', '/1.0/firefox_versions.json'),
}
VERSION = re.compile(r'^[0-9]+(?:\.[0-9]+){0,7}$')
VENDOR_CPE = {'chrome': ('google', 'chrome'), 'edge': ('microsoft', 'edge'), 'firefox': ('mozilla', 'firefox')}
CVE = re.compile(r'^CVE-[0-9]{4}-[0-9]{4,}$')


class CatalogFailure(Exception):
    pass


def read_json(host, path):
    if host not in {h for h, _ in VENDORS.values()} | {'services.nvd.nist.gov'}:
        raise CatalogFailure('untrusted_host')
    connection = http.client.HTTPSConnection(host, context=ssl.create_default_context(), timeout=30)
    try:
        connection.request('GET', path, headers={'Accept': 'application/json', 'User-Agent': 'Sikkerheit-catalog/0.3.3'})
        response = connection.getresponse()
        if response.status != 200:
            raise CatalogFailure('http_' + str(response.status))
        body = response.read(8 * 1024 * 1024 + 1)
        if len(body) > 8 * 1024 * 1024:
            raise CatalogFailure('response_too_large')
        return json.loads(body)
    finally:
        connection.close()


def mappings(document):
    if not isinstance(document, list) or not 1 <= len(document) <= 100:
        raise CatalogFailure('expected_1_to_100_mappings')
    result = []
    seen = set()
    for row in document:
        if not isinstance(row, dict) or set(row) != {'name', 'publisher', 'architecture', 'vendor', 'cpe'}:
            raise CatalogFailure('invalid_mapping_fields')
        if any(not isinstance(row[k], str) or not 1 <= len(row[k]) <= 160 or any(ord(c) < 32 for c in row[k])
               for k in ('name', 'publisher')):
            raise CatalogFailure('invalid_product_identity')
        if row['architecture'] not in ('any', 'x64', 'x86', 'arm64') or row['vendor'] not in VENDORS:
            raise CatalogFailure('invalid_product_source')
        cpe = row['cpe']
        if not isinstance(cpe, str) or not re.fullmatch(r'cpe:2\.3:a:[a-z0-9_.-]+:[a-z0-9_.-]+(?::\*){8}', cpe):
            raise CatalogFailure('expected_explicit_cpe_product_with_wildcard_attributes')
        if tuple(cpe.split(':')[3:5]) != VENDOR_CPE[row['vendor']]:
            raise CatalogFailure('vendor_cpe_mismatch')
        key = tuple(row[k].casefold() for k in ('name', 'publisher', 'architecture'))
        if key in seen:
            raise CatalogFailure('duplicate_mapping')
        seen.add(key)
        result.append(dict(row))
    return result


def latest_version(vendor, body):
    if vendor == 'chrome':
        values = [r.get('version') for r in body.get('versions', []) if isinstance(r, dict)] if isinstance(body, dict) else []
    elif vendor == 'firefox':
        values = [body.get('LATEST_FIREFOX_VERSION')] if isinstance(body, dict) else []
    else:
        values = [r.get('ProductVersion') for product in body if isinstance(product, dict) and product.get('Product') == 'Stable'
                  for r in product.get('Releases', []) if isinstance(r, dict) and r.get('Platform') == 'Windows'
                  and r.get('Architecture') == 'x64'] if isinstance(body, list) else []
    values = [v for v in values if isinstance(v, str) and VERSION.fullmatch(v)]
    return max(values, key=lambda v: tuple(int(x) for x in v.split('.'))) if values else None


def advisory(cve, product_cpe):
    """Flatten only OR-only, unconditional product ranges. Conditional applicability remains unknown."""
    identifier = cve.get('id')
    if not isinstance(identifier, str) or not CVE.fullmatch(identifier):
        return [], False
    configurations = cve.get('configurations')
    if not isinstance(configurations, list) or not configurations:
        return [], False
    rows = []
    complete = True
    relevant = False
    target = product_cpe.split(':')[2:5]

    def visit(node):
        nonlocal complete, relevant
        if not isinstance(node, dict) or node.get('negate', False) or node.get('operator', 'OR') != 'OR':
            complete = False
            return
        nodes, nested = node.get('nodes', []), node.get('children', [])
        matches = node.get('cpeMatch', [])
        if not isinstance(nodes, list) or not isinstance(nested, list) or not isinstance(matches, list):
            complete = False
            return
        for child in nodes + nested:
            visit(child)
        for match in matches:
            if not isinstance(match, dict) or match.get('vulnerable') is not True:
                complete = False
                continue
            criteria = match.get('criteria', '')
            parts = criteria.split(':') if isinstance(criteria, str) else []
            if len(parts) != 13 or '\\' in criteria:
                complete = False
                continue
            if parts[2:5] != target:
                continue
            relevant = True
            # OS/edition/architecture/ESR qualifiers require explicit additional applicability, never a guess.
            if any(v not in ('*', '-') for v in parts[6:10] + parts[11:]) or parts[10] not in ('*', '-', 'windows'):
                complete = False
                continue
            row = {'id': identifier, 'exactVersion': None, 'startIncluding': None, 'startExcluding': None,
                   'endIncluding': None, 'endExcluding': None}
            if parts[5] != '*':
                if not VERSION.fullmatch(parts[5]):
                    complete = False
                    continue
                row['exactVersion'] = parts[5]
            valid = True
            for source, dest in [('versionStartIncluding', 'startIncluding'), ('versionStartExcluding', 'startExcluding'),
                                 ('versionEndIncluding', 'endIncluding'), ('versionEndExcluding', 'endExcluding')]:
                if source in match:
                    value = match[source]
                    if not isinstance(value, str) or not VERSION.fullmatch(value):
                        valid = False
                    else:
                        row[dest] = value
            if not valid or not valid_range(row):
                complete = False
                continue
            rows.append(row)
    for configuration in configurations:
        visit(configuration)
    return rows, complete and relevant


def valid_range(row):
    def number(text):
        parts = tuple(int(p) for p in text.split('.'))
        return parts + (0,) * (8 - len(parts))
    bounds = [row[k] for k in ('startIncluding', 'startExcluding', 'endIncluding', 'endExcluding')]
    if any(v is not None and any(p > 2**64 - 1 for p in number(v)) for v in [row['exactVersion']] + bounds):
        return False
    if row['exactVersion'] is not None:
        return not any(bounds)
    si, se, ei, ee = bounds
    if si and se or ei and ee:
        return False
    start, end = si or se, ei or ee
    return not (start and end and (number(start) > number(end) or number(start) == number(end) and (se or ee)))


def nvd_product(cpe, fetch=read_json, pause=time.sleep):
    result = []
    complete = True
    start = 0
    for _ in range(10):
        query = urlencode({'virtualMatchString': cpe, 'startIndex': start, 'resultsPerPage': 2000})
        body = fetch('services.nvd.nist.gov', '/rest/json/cves/2.0?' + query)
        if not isinstance(body, dict) or body.get('startIndex') != start or type(body.get('totalResults')) is not int \
                or body['totalResults'] < start or not isinstance(body.get('vulnerabilities'), list):
            raise CatalogFailure('invalid_nvd_page')
        values = body['vulnerabilities']
        for wrapper in values:
            if not isinstance(wrapper, dict) or not isinstance(wrapper.get('cve'), dict):
                complete = False
                continue
            cve = wrapper['cve']
            if cve.get('vulnStatus') == 'Rejected':
                continue
            rows, known = advisory(cve, cpe)
            complete &= known
            result.extend(rows)
        start += len(values)
        if start >= body['totalResults']:
            return result[:500], complete and len(result) <= 500
        if not values:
            break
        pause(6.5)
    return result[:500], False


def build(rows, fetch=read_json, pause=time.sleep, now=None):
    products = []
    vendor_cache = {}
    for row in mappings(rows):
        vendor = row['vendor']
        if vendor not in vendor_cache:
            host, path = VENDORS[vendor]
            vendor_cache[vendor] = latest_version(vendor, fetch(host, path))
        advisories, complete = nvd_product(row['cpe'], fetch, pause)
        products.append({k: row[k] for k in ('name', 'publisher', 'architecture', 'cpe')} | {
            'latestVersion': vendor_cache[vendor], 'advisories': advisories, 'advisoriesComplete': complete})
        pause(6.5)
    published = (now or datetime.now(timezone.utc)).isoformat(timespec='seconds').replace('+00:00', 'Z')
    canonical = json.dumps({'publishedAt': published, 'products': products}, sort_keys=True, separators=(',', ':'))
    return {'revision': hashlib.sha256(canonical.encode()).hexdigest(), 'publishedAt': published, 'products': products}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mapping', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--fetch', action='store_true')
    args = parser.parse_args()
    rows = mappings(json.loads(args.mapping.read_text(encoding='utf-8')))
    if not args.fetch:
        print(json.dumps({'mode': 'offline_plan', 'products': len(rows), 'hosts': sorted({h for h, _ in VENDORS.values()} |
            {'services.nvd.nist.gov'}), 'publishesPolicy': False}))
        return
    if args.output is None:
        parser.error('--fetch requires --output (a local draft, not a policy update)')
    catalog = build(rows)
    if args.output.exists():
        raise CatalogFailure('output_exists_use_a_new_draft_path')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as handle:
        json.dump(catalog, handle, indent=2)
        handle.write('\n')
    print(json.dumps({'mode': 'draft_saved', 'products': len(catalog['products']),
        'completeProducts': sum(p['advisoriesComplete'] and p['latestVersion'] is not None for p in catalog['products'])}))


if __name__ == '__main__':
    try:
        main()
    except (CatalogFailure, OSError, ValueError, http.client.HTTPException) as error:
        raise SystemExit('catalog_failed: ' + type(error).__name__ + (': ' + str(error) if isinstance(error, CatalogFailure) else ''))
