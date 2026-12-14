"""Classify only known scanner diagnostics; freeform stderr is never published."""
import re

from prepare import require


def inspect(raw, mode):
    require(isinstance(raw, bytes) and len(raw) <= 256*1024, 'diagnostic_bound')
    try: lines = raw.decode('utf-8').splitlines()
    except UnicodeError: return {'complete': False, 'codes': ['non_utf8_scanner_diagnostics']}
    if mode in ('git-history', 'worktree'):
        return {'complete': not any(lines), 'codes': [] if not any(lines) else ['unexpected_secret_scanner_diagnostics']}
    known = [r'\[vuln\] Vulnerability scanning is enabled', r'Detected SBOM format\tformat="cyclonedx-json"',
        r'Number of language-specific files\tnum=\d+', r'\[(?:node-pkg|nuget|dotnet-core|gobinary)\] Detecting vulnerabilities\.\.\.',
        r'Detected OS\tfamily="(?:ubuntu|debian|alpine)" version="[0-9.]+"',
        r'\[(?:debian|ubuntu|alpine)\] Detecting vulnerabilities\.\.\.\tos_version="[0-9.]+"(?: repository="[0-9.]+")? pkg_num=\d+',
        r'\[misconfig\] Misconfiguration scanning is enabled', r'Detected config files\tnum=\d+',
        r'\[checks-client\] No downloadable checks were loaded as --skip-check-update is enabled, loading from existing cache\.\.\.']
    accepted_warnings = {'Third-party SBOM may lead to inaccurate vulnerability detection': 'third_party_sbom_recognition_bound',
        'Recommend using Trivy to generate SBOMs': 'third_party_sbom_recognition_bound'}
    other_severity = (r'Using severities from other vendors for some vulnerabilities\. Read '
        r'https://trivy\.dev/docs/v[0-9.]+/guide/scanner/vulnerability#severity-selection for details\.')
    codes = set(); unexpected = False; fallback = False
    for line in lines:
        if not line: continue
        if line == '\terr="failed to check cache: cache does not exist at \\"/tmp/trivy-cache/policy/content\\""' and fallback: continue
        match = re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\t(INFO|WARN|ERROR|FATAL)\t(.+)', line)
        if not match: unexpected = True; continue
        level, message = match.groups()
        if level == 'INFO' and any(re.fullmatch(pattern, message) for pattern in known): continue
        fallback_message = '[misconfig] Falling back to embedded checks'
        fallback_detail = '\terr="failed to check cache: cache does not exist at \\"/tmp/trivy-cache/policy/content\\""'
        if mode == 'config' and level == 'ERROR' and message in (fallback_message, fallback_message + fallback_detail):
            fallback = True; codes.add('pinned_embedded_configuration_checks'); continue
        if mode == 'sbom' and level == 'WARN' and message in accepted_warnings:
            codes.add(accepted_warnings[message]); continue
        if mode == 'image' and level == 'WARN' and re.fullmatch(other_severity, message):
            codes.add('severity_of_another_vendor'); continue
        unexpected = True
    if unexpected: codes.add('unexpected_scanner_diagnostics')
    return {'complete': not unexpected, 'codes': sorted(codes)}
