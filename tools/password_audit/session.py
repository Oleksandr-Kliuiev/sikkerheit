"""Interactive local export assistant. Never asks for passwords or accesses a browser vault."""
import argparse
from dataclasses import dataclass
import getpass
import json
import os
from pathlib import Path
import sys
from uuid import uuid4
import warnings

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.batch import CATALOG, UUID_PATTERN
from password_audit.local import load_batch_exports
from password_audit.private_output import PrivateOutputs
from password_audit.readers import AuditInputError, hostname, scope_document
from password_audit.session_request import load_session_request

MESSAGES = json.loads(Path(__file__).with_name('session-messages.json').read_text(encoding='utf-8'))
APPLICATIONS = [key for key, row in CATALOG.items() if row['format']] + [key for key, row in CATALOG.items() if not row['format']]


def application_name(console, application):
    return console.text(application) if application in ('other_browser', 'other_manager') else CATALOG[application]['name']


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise AuditInputError('invalid_arguments')


class Terminal:
    def __init__(self, language):
        self.messages = MESSAGES[language]

    def text(self, key, **values):
        return self.messages[key].format(**values)

    def say(self, key, **values):
        print(self.text(key, **values), flush=True)

    def read(self, key, **values):
        # A warning must abort before getpass falls back to echoing stdin.
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            try:
                return getpass.getpass(self.text(key, **values) + ' ', stream=sys.stderr)
            except getpass.GetPassWarning:
                raise AuditInputError('private_terminal_required') from None


@dataclass(repr=False)
class SessionPlan:
    scope: dict
    exports: dict
    result_path: Path
    scope_path: Path | None
    minimum_length: int
    blocklist_path: Path | None
    corpus_path: Path | None


def require_user_terminal():
    if os.name == 'nt' and sys.platform == 'win32':
        from password_audit.windows_session import require_windows_terminal
        require_windows_terminal()
        return
    if os.name != 'posix' or sys.platform not in ('darwin', 'linux'):
        raise AuditInputError('platform_file_privacy_not_qualified')
    if os.getuid() == 0 or os.geteuid() == 0:
        raise AuditInputError('interactive_user_required')
    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        raise AuditInputError('private_terminal_required')
    if sys.platform == 'linux':
        from password_audit.linux_session import require_linux_user_session
        require_linux_user_session()


def _clean(value, maximum):
    return isinstance(value, str) and 0 < len(value) <= maximum and value == value.strip() \
        and not any(ord(char) < 32 or ord(char) == 127 for char in value)


def _list(console, key, maximum, services=False):
    values = []
    while True:
        value = console.read(key, number=len(values) + 1)
        if not value:
            if values:
                return values
            console.say('required')
            continue
        valid = _clean(value, maximum)
        if valid and services:
            try:
                valid = hostname(value, bare=True) == value
            except AuditInputError:
                valid = False
        if not valid or value in values:
            console.say('invalid_entry')
            continue
        if len(values) == 1000:
            raise AuditInputError('session_selection_limit')
        values.append(value)
        console.say('item_selected', count=len(values))


def _path(console, key, required=False):
    while True:
        value = console.read(key)
        if not value and not required:
            return None
        if _clean(value, 4096) and Path(value).is_absolute():
            return Path(value)
        console.say('invalid_path')


def _more(console):
    while True:
        value = console.read('more').lower()
        if value in ('', 'n', 'no', 'nei'):
            return False
        if value in ('y', 'yes', 'j', 'ja'):
            return True
        console.say('invalid_choice')


def collect_plan(console, organization_id, minimum_length=None):
    if not isinstance(organization_id, str) or not UUID_PATTERN.fullmatch(organization_id):
        raise AuditInputError('invalid_scope_binding')
    if minimum_length is not None and (type(minimum_length) is not int or not 8 <= minimum_length <= 128):
        raise AuditInputError('invalid_session_request')
    console.say('intro')
    console.say('accounts_help')
    accounts = _list(console, 'account', 320)
    console.say('services_help')
    services = _list(console, 'service', 253, services=True)
    console.say('sources_help')
    for number, application in enumerate(APPLICATIONS, 1):
        console.say('application', number=number, name=application_name(console, application),
            status=console.text('format_available' if CATALOG[application]['format'] else 'unsupported'))
    sources, exports = [], {}
    while True:
        value = console.read('application_choice', number=len(sources) + 1)
        if len(value) > 2 or not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= len(APPLICATIONS):
            console.say('invalid_choice')
            continue
        application = APPLICATIONS[int(value) - 1]
        source_id = 'source-' + str(len(sources) + 1)
        path = _path(console, 'export_path') if CATALOG[application]['format'] else None
        if path and path in exports.values():
            console.say('duplicate_export')
            continue
        sources.append({'sourceId': source_id, 'application': application})
        if path:
            exports[source_id] = path
        if not _more(console):
            break
        if len(sources) == 32:
            raise AuditInputError('session_selection_limit')
    if minimum_length is None:
        while True:
            value = console.read('minimum') or '15'
            if len(value) <= 3 and value.isascii() and value.isdecimal() and 8 <= int(value) <= 128:
                minimum_length = int(value)
                break
            console.say('invalid_minimum')
    blocklist_path = _path(console, 'blocklist_path')
    corpus_path = _path(console, 'corpus_path')
    result_path = _path(console, 'result_path', required=True)
    scope_path = _path(console, 'scope_path')
    if scope_path == result_path:
        raise AuditInputError('distinct_output_paths_required')
    scope = scope_document(json.dumps({'schemaVersion': 'password-audit-scope-v2', 'organizationId': organization_id,
        'scopeId': str(uuid4()), 'accounts': accounts, 'services': services, 'sources': sources}))
    if len(json.dumps(scope, ensure_ascii=True).encode('utf-8')) > 64 * 1024:
        raise AuditInputError('session_selection_limit')
    return SessionPlan(scope, exports, result_path, scope_path, minimum_length, blocklist_path, corpus_path)


def preview(console, plan):
    console.say('preview', organization=plan.scope['organizationId'], accounts=len(plan.scope['accounts']),
        services=len(plan.scope['services']), sources=len(plan.scope['sources']), files=len(plan.exports), minimum=plan.minimum_length)
    for source in plan.scope['sources']:
        console.say('source_preview', number=source['sourceId'][7:], name=application_name(console, source['application']),
            status=console.text('provided' if source['sourceId'] in plan.exports else
                'missing' if CATALOG[source['application']]['format'] else 'unsupported'))
    console.say('optional_checks', blocklist=console.text('yes' if plan.blocklist_path else 'no'),
        corpus=console.text('yes' if plan.corpus_path else 'no'))
    console.say('scope_save' if plan.scope_path else 'scope_not_saved')
    console.say('file_boundary')
    console.say('limits')


def execute_plan(plan):
    destinations = {'result': plan.result_path}
    if plan.scope_path:
        destinations['scope'] = plan.scope_path
    # No export is opened unless every destination was reserved with the privacy guards.
    with PrivateOutputs(destinations) as outputs:
        result = load_batch_exports(plan.scope, plan.exports, plan.minimum_length, plan.blocklist_path, plan.corpus_path)
        outputs.write('result', result)
        if plan.scope_path:
            outputs.write('scope', plan.scope)
    return result


def main(argv=None):
    parser = Parser(description=__doc__)
    binding = parser.add_mutually_exclusive_group(required=True)
    binding.add_argument('--organization-id')
    binding.add_argument('--session-request', type=Path)
    parser.add_argument('--language', choices=sorted(MESSAGES))
    args = parser.parse_args(argv)
    console = Terminal(args.language or 'nb')
    try:
        require_user_terminal()
        if args.session_request:
            if args.language is not None:
                raise AuditInputError('invalid_session_request')
            request = load_session_request(args.session_request)
            console = Terminal(request['language'])
            console.say('request_loaded', request=request['requestId'], organization=request['organizationId'],
                language=request['language'], minimum=request['minimumLength'])
            plan = collect_plan(console, request['organizationId'], request['minimumLength'])
        else:
            plan = collect_plan(console, args.organization_id)
        preview(console, plan)
        if console.read('confirm') != 'RUN':
            console.say('cancelled')
            return 2
        # Recheck immediately before opening data: job control/descriptor state may change during selection.
        require_user_terminal()
        result = execute_plan(plan)
        console.say('summary', selected=result['scope']['selectedEntries'], checked=result['scope']['checkedEntries'],
            flagged=result['summary']['policyFlaggedEntries'], reused=result['summary']['reusedEntries'],
            exposed=result['summary']['exposedEntries'] if result['summary']['exposedEntries'] is not None else console.text('not_checked'))
        console.say('saved')
        return 0
    except (KeyboardInterrupt, EOFError):
        console.say('cancelled')
        return 2
    except AuditInputError as error:
        code = str(error)
        key = 'error.' + code if 'error.' + code in console.messages else 'error.local_processing_failed'
        console.say(key)
        return 1
    except Exception:
        console.say('error.local_processing_failed')
        return 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except AuditInputError:
        print('password_audit_session_failed: invalid_arguments', file=sys.stderr)
        raise SystemExit(1) from None
