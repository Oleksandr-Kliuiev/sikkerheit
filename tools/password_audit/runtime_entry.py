"""Verified Windows x64 candidate entry. No export is opened by validation or qualification."""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from password_audit.runtime_manifest import LOCAL_TRUST, RuntimeInputError, verify_tree

TRUST_MESSAGES = {
    'nb': 'Lokalt, usignert operatørresultat. CSV-opprinnelse, eksportdato og MFA er ikke verifisert. Ingen opplasting.',
    'nn': 'Lokalt, usignert operatørresultat. CSV-opphav, eksportdato og MFA er ikkje stadfesta. Inga opplasting.',
    'en': 'Local, unsigned operator-provided result. CSV authenticity, export freshness and MFA remain unverified. No upload.',
}
SOURCE_MESSAGES = {'nb': 'Kvalifiserte kilder i denne utgaven: ', 'nn': 'Kvalifiserte kjelder i denne utgåva: ',
    'en': 'Qualified sources in this release: '}


def require_exact_process(root, manifest):
    expected = tuple(int(v) for v in manifest['runtime']['version'].split('.'))
    if os.name != 'nt' or sys.platform != 'win32' or sys.implementation.name != 'cpython' \
            or sys.version_info[:3] != expected or ctypes.sizeof(ctypes.c_void_p) != 8 \
            or Path(sys.executable).resolve() != (root / 'runtime/python.exe').resolve() \
            or not all((sys.flags.isolated, sys.flags.no_user_site, sys.flags.no_site, sys.flags.dont_write_bytecode)):
        raise RuntimeInputError('runtime_exact_windows_x64_process_required')
    # Native AMD64 only. AMD64 emulation on ARM64 is a separate, unqualified target.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    query = kernel.IsWow64Process2
    query.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(ctypes.c_ushort)]
    query.restype = ctypes.c_int
    process_machine, native_machine = ctypes.c_ushort(), ctypes.c_ushort()
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    if not query(kernel.GetCurrentProcess(), ctypes.byref(process_machine), ctypes.byref(native_machine)) \
            or process_machine.value != 0 or native_machine.value != 0x8664:
        raise RuntimeInputError('runtime_native_amd64_required')


def qualify(root, manifest, manifest_sha):
    """Run the existing ten native tests on new synthetic files in this ordinary console."""
    from password_audit.session import require_user_terminal
    require_user_terminal()
    previous = os.environ.get('SIKKERHEIT_WINDOWS_NATIVE')
    os.environ['SIKKERHEIT_WINDOWS_NATIVE'] = '1'
    try:
        spec = importlib.util.spec_from_file_location('password_runtime_native_qualification',
            root / 'app/password_audit/tests/test_windows_native.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        suite = unittest.defaultTestLoader.loadTestsFromModule(module)
        result = unittest.TestResult()
        suite.run(result)
        # Never serialize exception text, test locals, traceback, file paths or raw console buffers.
        passed = result.testsRun == 10 and not (result.failures or result.errors or result.skipped)
        return {'schemaVersion': 'password-runtime-qualification-v1', 'syntheticOnly': True,
            'manifestSha256': manifest_sha, 'sourceDigest': manifest['sourceDigest'],
            'runtimeArchiveSha256': manifest['runtime']['archiveSha256'], 'runtimeVersion': manifest['runtime']['version'],
            'testsRun': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
            'skipped': len(result.skipped), 'passed': passed, 'realExportsQualified': False,
            'interactiveWizardLanguagesQualified': False, 'resultTrust': LOCAL_TRUST.copy()}
    finally:
        if previous is None:
            os.environ.pop('SIKKERHEIT_WINDOWS_NATIVE', None)
        else:
            os.environ['SIKKERHEIT_WINDOWS_NATIVE'] = previous


def run_local_session(manifest, organization_id, language, engagement_approved, session_request=None):
    if not engagement_approved:
        raise RuntimeInputError('runtime_engagement_approval_required')
    from password_audit import session
    session.require_user_terminal()
    applications = manifest['releaseReview']['qualifiedApplications']
    if any(app not in session.CATALOG or not session.CATALOG[app]['format'] for app in applications):
        raise RuntimeInputError('runtime_unqualified_application')
    # Request language is validated by the wizard, without opening any export. The
    # release/engagement/ordinary-console guards have already run at this boundary.
    if session_request:
        from password_audit.session_request import load_session_request
        language = load_session_request(session_request)['language']
    print(TRUST_MESSAGES[language], flush=True)
    print(SOURCE_MESSAGES[language] + ', '.join(session.CATALOG[app]['name'] for app in applications), flush=True)
    # The result v2 remains unchanged. Unsupported declared sources still have visible coverage;
    # other supported parsers are withheld until their application/version has been qualified.
    original = session.APPLICATIONS
    session.APPLICATIONS = [app for app in original if app in applications or session.CATALOG[app]['format'] is None]
    try:
        args = ['--session-request', str(session_request)] if session_request else \
            ['--organization-id', organization_id, '--language', language]
        return session.main(args)
    finally:
        session.APPLICATIONS = original


def main(argv=None):
    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise RuntimeInputError('runtime_invalid_arguments')
    parser = Parser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--verify-only', action='store_true')
    mode.add_argument('--qualify-console', action='store_true')
    mode.add_argument('--run', action='store_true')
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--organization-id')
    parser.add_argument('--session-request', type=Path)
    parser.add_argument('--language', choices=('nb', 'nn', 'en'))
    parser.add_argument('--engagement-approved', action='store_true')
    args = parser.parse_args(argv)
    if (args.organization_id or args.session_request or args.language or args.engagement_approved) and not args.run \
            or args.session_request and (args.organization_id or args.language):
        raise RuntimeInputError('runtime_invalid_arguments')
    root = Path(__file__).resolve().parents[2]
    manifest = verify_tree(root, args.manifest_sha256)
    require_exact_process(root, manifest)
    if args.verify_only:
        print(json.dumps({'verified': True, 'schemaVersion': manifest['schemaVersion'],
            'runtimeVersion': manifest['runtime']['version'], 'sourceDigest': manifest['sourceDigest'],
            'fileCount': len(manifest['files']), 'readyForRealExports': manifest['readyForRealExports'],
            'gates': manifest['gates'], 'resultTrust': LOCAL_TRUST.copy(), 'serverAuthenticityProved': False}, sort_keys=True))
        return 0
    if args.qualify_console:
        result = qualify(root, manifest, args.manifest_sha256)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['passed'] else 1
    if not manifest['readyForRealExports']:
        raise RuntimeInputError('runtime_release_gates_open')
    if not (args.organization_id or args.session_request):
        raise RuntimeInputError('runtime_organization_required')
    return run_local_session(manifest, args.organization_id, args.language or 'nb',
        args.engagement_approved, args.session_request)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except RuntimeInputError as error:
        print('password_runtime_failed: ' + str(error), file=sys.stderr)
        raise SystemExit(1) from None
    except (KeyboardInterrupt, EOFError):
        print('password_runtime_cancelled', file=sys.stderr)
        raise SystemExit(2) from None
    except (OSError, ValueError, TypeError, AttributeError):
        print('password_runtime_failed: runtime_verification_failed', file=sys.stderr)
        raise SystemExit(1) from None
