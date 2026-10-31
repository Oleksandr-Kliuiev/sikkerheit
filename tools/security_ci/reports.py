"""Minimized CI facts. Never forward source lines, secret values, descriptions, authors, emails or raw scanner output."""
import hashlib
import json
from pathlib import PurePosixPath
import re
import unicodedata

from prepare import InvalidTool, require

MAX_REPORT = 16 * 1024 * 1024
SEVERITIES = {'UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'}


def decode(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_REPORT, 'report_size')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'duplicate_json_property'); result[key] = value
        return result
    def nonfinite(_): raise InvalidTool('nonfinite_report_number')
    try: return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique, parse_constant=nonfinite)
    except (UnicodeError, json.JSONDecodeError, RecursionError): raise InvalidTool('invalid_report_json') from None


def text(value, maximum=512):
    require(isinstance(value, str) and 0 < len(value) <= maximum
        and not any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs') for c in value), 'invalid_fact_text')
    return value


def path(value):
    value = text(value, 1024)
    if value.startswith('/input/repository/'): value = value[len('/input/repository/'):]
    require(not PurePosixPath(value).is_absolute() and '..' not in PurePosixPath(value).parts
        and '\\' not in value and not re.match(r'^[A-Za-z]:', value), 'foreign_report_path')
    return value


def number(value, minimum=0):
    require(type(value) is int and minimum <= value <= 2**31 - 1, 'invalid_fact_number')
    return value


def base(scanner, mode, version, findings, coverage, complete, limitations):
    return {'schemaVersion': 'sikkerheit-security-ci-facts-v1', 'scanner': scanner, 'version': version, 'mode': mode,
        'status': 'issues_detected' if findings else 'no_patterns_detected' if complete else 'incomplete',
        'coverageComplete': complete, 'coverage': coverage, 'findings': findings, 'limitations': limitations,
        'clientAssessmentApplied': False, 'containsSourceLinesOrSecretValues': False}


def gitleaks(raw, exit_code, mode, version, *, commits=None, files=None):
    require(mode in ('git-history', 'worktree') and exit_code in (0, 23), 'secret_scanner_execution_failed')
    require(commits is None or isinstance(commits, (set, frozenset)), 'invalid_commit_scope')
    require(files is None or isinstance(files, (set, frozenset)), 'invalid_file_scope')
    rows = decode(raw); require(isinstance(rows, list) and len(rows) <= 20000, 'invalid_secret_report')
    require((exit_code == 23) == bool(rows), 'secret_exit_report_mismatch')
    findings = []; seen = set()
    for row in rows:
        require(isinstance(row, dict), 'invalid_secret_finding')
        rule = text(row.get('RuleID'), 128); require(re.fullmatch('[a-z0-9][a-z0-9-]*', rule), 'invalid_secret_rule')
        file = path(row.get('File')); start = number(row.get('StartLine'), 1); end = number(row.get('EndLine'), start)
        commit = row.get('Commit', '')
        require(isinstance(commit, str) and (re.fullmatch('[a-f0-9]{40}|[a-f0-9]{64}', commit)
            if mode == 'git-history' else commit == ''), 'invalid_secret_commit')
        if mode == 'git-history' and commits is not None: require(commit in commits, 'foreign_secret_commit')
        if mode == 'worktree' and files is not None: require(file in files, 'foreign_secret_file')
        location = {'ruleId': rule, 'path': file, 'startLine': start, 'endLine': end, 'commit': commit or None}
        fingerprint = hashlib.sha256(json.dumps(location, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if fingerprint in seen: continue
        seen.add(fingerprint)
        findings.append(location | {'kind': 'potential_secret', 'severity': 'high', 'locationFingerprint': fingerprint,
            'credentialValidated': False})
    bound = bool(commits) if mode == 'git-history' else bool(files)
    return base('gitleaks', mode, version, findings, {'reportedRecords': len(rows), 'uniqueLocations': len(findings),
        'inputScopeBound': bound}, bound,
        ['pattern_detection_only', 'no_credential_validation', 'no_archive_expansion', 'reachable_history_or_staged_files_only'])


def envelope(raw, exit_code, version):
    require(exit_code == 0, 'trivy_execution_failed')
    document = decode(raw)
    require(isinstance(document, dict) and type(document.get('SchemaVersion')) is int and document['SchemaVersion'] == 2
        and isinstance(document.get('Trivy'), dict) and document['Trivy'].get('Version') == version
        and isinstance(document.get('Results', []), list) and len(document.get('Results', [])) <= 10000, 'invalid_trivy_envelope')
    return document.get('Results', [])


def severity(value):
    require(isinstance(value, str) and value in SEVERITIES, 'unknown_severity'); return value.lower()


def config(raw, exit_code, version, *, expected_targets=None):
    targets = envelope(raw, exit_code, version); findings = []; successes = failures = exceptions = 0
    require(expected_targets is None or isinstance(expected_targets, (set, frozenset)), 'invalid_configuration_scope')
    complete = bool(targets) and bool(expected_targets); detected = set()
    for target in targets:
        require(isinstance(target, dict) and target.get('Class') == 'config', 'invalid_config_target')
        file = path(target.get('Target')); detected.add(file); rows = target.get('Misconfigurations', [])
        require(isinstance(rows, list) and len(rows) <= 10000, 'config_result_bound')
        summary = target.get('MisconfSummary', {}); counts = {'PASS': 0, 'FAIL': 0, 'EXCEPTION': 0}
        for row in rows:
            require(isinstance(row, dict), 'invalid_config_fact')
            identifier = text(row.get('ID'), 96)
            require(re.fullmatch('[A-Z][A-Z0-9]{1,15}-[A-Z0-9-]{2,80}', identifier), 'invalid_config_rule')
            status = row.get('Status'); require(isinstance(status, str) and status in counts, 'unknown_config_status'); counts[status] += 1
            if status == 'FAIL': findings.append({'kind': 'misconfiguration', 'id': identifier, 'severity': severity(row.get('Severity')), 'path': file})
        require(isinstance(summary, dict), 'invalid_config_summary')
        for status, key in [('PASS', 'Successes'), ('FAIL', 'Failures'), ('EXCEPTION', 'Exceptions')]:
            if number(summary.get(key, 0)) != counts[status]: complete = False
        successes += counts['PASS']; failures += counts['FAIL']; exceptions += counts['EXCEPTION']
        if not rows or counts['EXCEPTION']: complete = False
    missing = set(expected_targets or ()) - detected
    unexpected = detected - set(expected_targets or ())
    if missing or unexpected: complete = False
    return base('trivy', 'config', version, findings, {'targets': len(targets), 'successes': successes,
        'failures': failures, 'exceptions': exceptions, 'missingExpectedTargets': len(missing),
        'unexpectedTargets': len(unexpected)}, complete,
        ['pinned_embedded_checks', 'supported_configuration_formats_only', 'not_a_bicep_or_application_logic_audit'])


def vulnerability_id(value):
    value = text(value, 128)
    require(re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|'
        r'GO-[0-9]{4}-[0-9]+|PYSEC-[0-9]{4}-[0-9]+|RUSTSEC-[0-9]{4}-[0-9]+|'
        r'[A-Z]{2,10}(?:[0-9]{4})?-[0-9]{4}[-:][0-9]+', value), 'unknown_vulnerability_id')
    return value


def vulnerabilities(raw, exit_code, version, mode, *, expected_purls=None):
    require(mode in ('sbom', 'image'), 'invalid_vulnerability_mode')
    require(expected_purls is None or isinstance(expected_purls, (set, frozenset)), 'invalid_package_scope')
    targets = envelope(raw, exit_code, version); findings = []; detected = set(); packages = 0; seen = set(); complete = bool(targets)
    if mode == 'sbom' and not expected_purls: complete = False
    for target in targets:
        require(isinstance(target, dict) and target.get('Class') in ('lang-pkgs', 'os-pkgs'), 'invalid_vulnerability_target')
        rows = target.get('Packages', []); require(isinstance(rows, list) and len(rows) <= 50000, 'package_bound')
        local = set()
        for package in rows:
            require(isinstance(package, dict), 'invalid_detected_package')
            identifier = package.get('Identifier', {}); require(isinstance(identifier, dict), 'invalid_package_identifier')
            purl = identifier.get('PURL')
            if not isinstance(purl, str) or not purl.startswith('pkg:'): complete = False; continue
            text(purl, 2048); detected.add(purl); local.add(purl); packages += 1
        values = target.get('Vulnerabilities', []); require(isinstance(values, list) and len(values) <= 50000, 'vulnerability_bound')
        for row in values:
            require(isinstance(row, dict), 'invalid_vulnerability_fact')
            identifier = row.get('PkgIdentifier', {}); require(isinstance(identifier, dict), 'invalid_vulnerability_package')
            purl = identifier.get('PURL'); scoped = isinstance(purl, str) and purl in local
            if not scoped: complete = False
            if expected_purls is not None and (not isinstance(purl, str) or purl not in expected_purls): complete = False
            finding = {'kind': 'reported_vulnerability', 'id': vulnerability_id(row.get('VulnerabilityID')),
                'severity': severity(row.get('Severity')), 'package': text(row.get('PkgName')),
                'installedVersion': text(row.get('InstalledVersion'), 160), 'fixedVersion': row.get('FixedVersion') or None,
                'purl': text(purl, 2048) if isinstance(purl, str) else None, 'packageBound': scoped}
            if finding['fixedVersion'] is not None: text(finding['fixedVersion'], 512)
            fingerprint = json.dumps(finding, sort_keys=True)
            if fingerprint not in seen: findings.append(finding); seen.add(fingerprint)
        if not rows: complete = False
    missing = set(expected_purls or ()) - detected
    if missing or not packages: complete = False
    if expected_purls is not None and detected - expected_purls: complete = False
    limitations = ['known_database_patterns_only', 'no_exploit_execution', 'unsupported_or_undetected_components_are_not_proven_safe']
    if mode == 'image':
        document = decode(raw); operating_system = document.get('Metadata', {}).get('OS', {})
        if (not isinstance(operating_system, dict) or not operating_system.get('Family') or operating_system.get('EOSL') is True
                or not any(target.get('Class') == 'os-pkgs' and target.get('Packages') for target in targets)):
            complete = False; limitations.append('os_inventory_missing_or_unsupported')
    return base('trivy', mode, version, findings, {'targets': len(targets), 'packageRecords': packages,
        'uniquePurls': len(detected), 'expectedPurls': len(expected_purls) if expected_purls is not None else None,
        'missingExpectedPurls': len(missing)}, complete,
        limitations)
