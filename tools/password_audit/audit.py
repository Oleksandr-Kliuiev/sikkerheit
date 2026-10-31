"""Local, explicitly scoped password-export prototype. No network requests or Sikkerheit upload."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.engine import screen
from password_audit.batch import CATALOG, batch_demo
from password_audit.local import load_batch_exports
from password_audit.private_output import write_private_json
from password_audit.readers import AuditInputError, FORMATS, private_text, read_export, scope_document


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise AuditInputError('invalid_arguments')


def demo():
    # Deliberately synthetic; neither a real vault nor any user credential is accessed.
    scope = scope_document(json.dumps({'schemaVersion': 'password-audit-scope-v1',
        'accounts': ['worker@example.test'], 'services': ['app.example.test', 'mail.example.test']}))
    password = 'Synthetic-Reused-Password-Only'
    text = 'name,url,username,password\n' + '\n'.join([
        f'Example,https://app.example.test/login,worker@example.test,{password}',
        f'Mail,https://mail.example.test/,worker@example.test,{password}',
        'Other,https://personal.example.test/,personal@example.test,excluded-demo-secret',
        'Short,https://app.example.test/profile,worker@example.test,weak-demo',
        'Unavailable,https://app.example.test/,worker@example.test,',
    ])
    logins, coverage = read_export(text, 'chromium', scope)
    corpus = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest() + ':1'
    result = screen(logins, coverage, 'chromium', corpus=corpus)
    result['mode'] = 'synthetic_demo'
    return result


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument('--demo', action='store_true')
    parser.add_argument('--input', type=Path)
    parser.add_argument('--scope', type=Path)
    parser.add_argument('--format', choices=sorted(FORMATS))
    parser.add_argument('--export', action='append', default=[], metavar='SOURCE_ID=PATH')
    parser.add_argument('--organization-id', help='Binds synthetic demo output to an organization; never reads exports.')
    parser.add_argument('--list-sources', action='store_true')
    parser.add_argument('--minimum-length', type=int, default=15)
    parser.add_argument('--blocklist', type=Path)
    parser.add_argument('--pwned-corpus', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    if args.list_sources:
        if any((args.demo, args.input, args.scope, args.format, args.export, args.organization_id, args.blocklist, args.pwned_corpus)):
            raise AuditInputError('invalid_arguments')
        result = {'qualification': 'synthetic_formats_only_no_native_browser_qualification', 'applications': CATALOG}
    elif args.demo:
        if any((args.input, args.scope, args.format, args.export, args.blocklist, args.pwned_corpus)) or args.minimum_length != 15:
            raise AuditInputError('demo_cannot_read_inputs')
        result = batch_demo(args.organization_id) if args.organization_id else demo()
    else:
        if not args.scope or args.organization_id:
            raise AuditInputError('export_scope_and_format_required')
        scope = scope_document(private_text(args.scope, 64 * 1024))
        if scope['schemaVersion'] == 'password-audit-scope-v2':
            if args.input or args.format:
                raise AuditInputError('bound_scope_requires_declared_exports')
            exports = {}
            declared = {row['sourceId'] for row in scope['sources']}
            for value in args.export:
                source_id, separator, path = value.partition('=')
                if not separator or not path or source_id in exports or source_id not in declared:
                    raise AuditInputError('invalid_export_argument')
                exports[source_id] = Path(path)
            result = load_batch_exports(scope, exports, args.minimum_length, args.blocklist, args.pwned_corpus)
        else:
            if not args.input or not args.format or args.export:
                raise AuditInputError('export_scope_and_format_required')
            blocklist = set(private_text(args.blocklist, 1024 * 1024).splitlines()) if args.blocklist else None
            corpus = private_text(args.pwned_corpus, 16 * 1024 * 1024) if args.pwned_corpus else None
            logins, coverage = read_export(private_text(args.input, 4 * 1024 * 1024), args.format, scope)
            result = screen(logins, coverage, args.format, args.minimum_length, blocklist, corpus)
    payload = json.dumps(result, ensure_ascii=True, indent=2) + '\n'
    if args.output:
        write_private_json(args.output, result)
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except AuditInputError as error:
        print('password_audit_failed: ' + str(error), file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, ValueError, TypeError, OverflowError):
        print('password_audit_failed: local_processing_failed', file=sys.stderr)
        raise SystemExit(1) from None
