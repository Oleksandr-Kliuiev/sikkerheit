"""No arbitrary target, flag, template, callback, header or scanner configuration input."""
import ipaddress
import re
from nuclei_adapter.registry import InvalidNucleiInput, closed
from transport_tunnel.broker import Endpoint
from transport_tunnel.stream import TunnelFailure

HOST = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')


def validate_target(value):
    closed(value, ('host', 'service', 'port'))
    if not isinstance(value['host'], str) or value['service'] not in ('http', 'https') or type(value['port']) is not int \
            or not 1 <= value['port'] <= 65535: raise InvalidNucleiInput('invalid_nuclei_target')
    try: address = ipaddress.ip_address(value['host'])
    except ValueError: address = None
    if address is not None:
        try: Endpoint(value['host'], value['port'])
        except (ValueError, TunnelFailure): raise InvalidNucleiInput('invalid_nuclei_target') from None
    elif not HOST.fullmatch(value['host']) or value['host'].split('.')[-1].isdigit():
        raise InvalidNucleiInput('invalid_nuclei_target')
    return value


def validate_request(value, registry):
    closed(value, ('schemaVersion', 'target', 'checks'))
    if value['schemaVersion'] != 'sikkerheit-nuclei-request-v1': raise InvalidNucleiInput()
    validate_target(value['target'])
    checks = value['checks']
    if not isinstance(checks, list) or not 1 <= len(checks) <= 3 \
            or any(not isinstance(check, str) for check in checks) or len(set(checks)) != len(checks) \
            or not set(checks) <= {entry['id'] for entry in registry['templates']}:
        raise InvalidNucleiInput('unreviewed_nuclei_template')
    return value


def argv(registry, check, target, relay_port):
    validate_target(target)
    if type(relay_port) is not int or not 1 <= relay_port <= 65535:
        raise InvalidNucleiInput('invalid_nuclei_relay')
    entries = [entry for entry in registry['templates'] if entry['id'] == check]
    if len(entries) != 1: raise InvalidNucleiInput('unreviewed_nuclei_template')
    host = target['host']
    host_header = '[' + host + ']' if ':' in host else host
    authority = host_header if (target['service'], target['port']) in (('http', 80), ('https', 443)) \
        else host_header + ':' + str(target['port'])
    # Numeric URL prevents scanner DNS. The mounted relay is the only destination capability.
    # Host and SNI preserve the approved virtual service, independently of the loopback port.
    args = ['/opt/nuclei', '-target', f"{target['service']}://127.0.0.1:{relay_port}",
            '-header', 'Host: ' + authority, '-sni', host,
            '-templates', '/opt/sikkerheit/nuclei_adapter/templates/' + entries[0]['file'],
            '-config', '/opt/sikkerheit/nuclei_adapter/empty-config.yaml', '-type', 'http',
            '-disable-update-check', '-no-interactsh', '-disable-redirects', '-no-httpx',
            '-no-stdin', '-disable-clustering', '-jsonl', '-omit-raw', '-omit-template',
            '-no-color', '-silent', '-matcher-status', '-timeout', '3', '-retries', '0', '-concurrency', '1',
            '-bulk-size', '1', '-rate-limit', '1', '-max-host-error', '1',
            '-response-size-read', '65536', '-response-size-save', '0']
    return args


def environment():
    # Nothing inherited: no PD cloud keys, secrets, template paths, proxies or resolvers.
    return {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp', 'TMPDIR': '/tmp',
            'XDG_CONFIG_HOME': '/tmp/config', 'XDG_CACHE_HOME': '/tmp/cache',
            'DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD': 'true',
            'DISABLE_NUCLEI_TEMPLATES_GITHUB_DOWNLOAD': 'true',
            'DISABLE_NUCLEI_TEMPLATES_GITLAB_DOWNLOAD': 'true',
            'DISABLE_NUCLEI_TEMPLATES_AWS_DOWNLOAD': 'true',
            'DISABLE_NUCLEI_TEMPLATES_AZURE_DOWNLOAD': 'true'}
