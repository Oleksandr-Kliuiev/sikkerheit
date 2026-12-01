"""Selected monthly report source over exact deployed c13; explicit owner-authorized test-VPS release."""
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('delivery', ROOT / 'tools/pilot/report_delivery_release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
release.WORK = ROOT / '.dev/monthly-report-deploy-20261027'
release.PREVIOUS = ROOT / '.dev/mfa-presentation-deploy-20261027'
release.BASE = 'sikkerheit-vps:mfa-presentation-20261027-candidate13'
release.BASE_ID = 'sha256:411870c7e315bbc383c06a9c4307818f23c2b08a07c237c38158ba17e0453eb4'
release.TAG = 'sikkerheit-vps:monthly-report-20261027-candidate14'
release.TARGET = '/srv/sikkerheit-test-artifacts/monthly-report-20261027-c14'
release.MIGRATION = '0011_monthly_report.sql'
release.OVERLAY = tuple('src/Sikkerheit.Host/' + p for p in (
    'Reports/ReportEndpoints.cs', 'Reports/ReportPeriod.cs', 'Reports/TeamsDigest.cs',
    'Reports/ReportBuilder.cs', 'Reports/PortfolioEndpoints.cs', 'Reports/ReportCsv.cs',
    'Reports/ReportHtml.cs', 'Reports/ReportService.cs', 'Reports/MonthlyReport.cs',
    'Reports/MonthlyDeviceCoverage.cs', 'Reports/MonthlyReportHtml.cs', 'Reports/MonthlyReportHtml.Trend.cs',
    'Reports/Monthly/MonthlyReport.css', 'Reports/Monthly/MonthlyReportTexts.json',
    'Agents/MonthlyDeviceReads.cs', 'Agents/MonthlyScanReads.cs', 'Assessment/MonthlyFindingReads.cs',
    'Data/Entities.cs', 'Data/Migrations/0011_monthly_report.sql', 'Operations/RestoreReplay.cs',
    'Sikkerheit.Host.csproj')) + (
    'src/Sikkerheit.Contracts/Catalog.g.cs', 'development-package/specs/openapi.json',
    'development-package/specs/invariants.json', 'src/Portal/src/api/schema.d.ts',
    'src/Portal/src/lib/months.ts', 'src/Portal/src/pages/WeeklyReports.tsx',
    'src/Portal/src/pages/organization/ReportsTab.tsx', 'src/Portal/src/styles/workflows.css',
    'src/Portal/src/i18n/nb.json', 'src/Portal/src/i18n/nn.json', 'src/Portal/src/i18n/en.json',
    'src/Portal/src/lib/weekly.test.ts', 'src/Portal/src/pages/WeeklyReports.test.tsx',
    'src/Portal/src/lib/months.test.ts', 'src/Portal/src/pages/organization/ReportsTab.test.tsx',
    'tools/pilot/monthly_report_release.py', 'tools/pilot/monthly_report_release_remote.py')


def source():
    previous = json.loads((release.PREVIOUS / 'identity.json').read_text())
    archive = release.PREVIOUS / 'source-candidate.tar.gz'
    assert previous['imageId'] == release.BASE_ID and release.sha(archive) == previous['artifacts'][archive.name]
    with tarfile.open(archive) as old:
        payload = {m.name: (old.extractfile(m).read(), m.mode) for m in old.getmembers() if m.isfile()}
    manifest = json.loads(payload.pop('source-manifest.json')[0])
    for row in manifest['files']:
        assert release.hashlib.sha256(payload[row['path']][0]).hexdigest() == row['sha256']
    for name in release.OVERLAY:
        path = ROOT / name
        assert path.is_file() and not path.is_symlink()
        payload[name] = (path.read_bytes(), 0o644)
    # Entra/MFA evaluation, defaults and dependencies stay at c13, regardless of unrelated dirty local work.
    document = {'kind': 'selected-monthly-report-overlay', 'isCommittedRelease': False, 'containsSecrets': False,
        'previousArchiveSha256': release.sha(archive), 'overlay': list(release.OVERLAY),
        'files': [{'path': n, 'bytes': len(v[0]), 'sha256': release.hashlib.sha256(v[0]).hexdigest()}
                  for n, v in sorted(payload.items())]}
    metadata = (json.dumps(document, sort_keys=True, indent=2) + '\n').encode()
    with (release.WORK / 'source-candidate.tar.gz').open('xb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode='w') as out:
            for name, (data, mode) in [*sorted(payload.items()), ('source-manifest.json', (metadata, 0o644))]:
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), mode, 0
                out.addfile(info, io.BytesIO(data))
    release.save('source', {'files': len(payload), 'sourceManifestSha256': release.hashlib.sha256(metadata).hexdigest(),
        'sourceArchiveSha256': release.sha(release.WORK / 'source-candidate.tar.gz'), 'selectedOverlay': list(release.OVERLAY)})
    print(json.dumps({'frozenFiles': len(payload), 'selectedSourceFiles': len(release.OVERLAY)}))


def freeze():
    previous = json.loads((release.PREVIOUS / 'identity.json').read_text())
    assert previous['imageId'] == release.BASE_ID
    trees = {}
    for name, archive in [('source', release.WORK / 'source-candidate.tar.gz'),
                          ('previous-source', release.PREVIOUS / 'source-candidate.tar.gz')]:
        tree = release.WORK / name
        tree.mkdir()
        with tarfile.open(archive) as a:
            a.extractall(tree, filter='data')
        manifest = json.loads((tree / 'source-manifest.json').read_text())
        for item in manifest['files']:
            assert release.sha(tree / item['path']) == item['sha256']
        trees[name] = {item['path']: item['sha256'] for item in manifest['files']}
    new, old = trees['source'], trees['previous-source']
    changed = {p for p in new.keys() & old.keys() if new[p] != old[p]}
    added, removed = new.keys() - old.keys(), old.keys() - new.keys()
    assert not (changed | added) - set(release.OVERLAY) and not removed
    assert not any(p.endswith(('packages.lock.json', 'package-lock.json')) for p in changed | added)
    old_api = json.loads((release.WORK / 'previous-source/development-package/specs/openapi.json').read_text())
    new_api = json.loads((release.WORK / 'source/development-package/specs/openapi.json').read_text())
    assert old_api['paths'].keys() == new_api['paths'].keys()
    assert {k for k in old_api['paths'] if old_api['paths'][k] != new_api['paths'][k]} == {'/api/v1/organizations/{organizationId}/reports'}
    assert old_api['components']['schemas'].keys() == new_api['components']['schemas'].keys()
    assert {k for k in old_api['components']['schemas'] if old_api['components']['schemas'][k] != new_api['components']['schemas'][k]} == {'Report', 'ReportCreate'}
    migrations = {p for p in new if '/Data/Migrations/' in p}
    assert len(migrations) == 11 and migrations - old.keys() == {'src/Sikkerheit.Host/Data/Migrations/' + release.MIGRATION}
    assert release.sha(release.WORK / 'previous-source/source-manifest.json') == previous['sourceManifestSha256']
    (release.WORK / 'source/NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    release.save('freeze', {'changed': sorted(changed), 'added': sorted(added), 'removed': [],
        'migration': release.MIGRATION, 'dependenciesUnchanged': True, 'm365SourcesUnchanged': True})
    print(json.dumps({'changed': len(changed), 'added': len(added), 'migration': release.MIGRATION}))


def upload():
    release.run([*release.SSH, 'umask 077; mkdir ' + release.TARGET], 'create-target')
    files = [release.WORK / 'deployment.tar', ROOT / 'tools/pilot/report_delivery_release_remote.py',
             ROOT / 'tools/pilot/monthly_report_release_remote.py']
    release.run(['scp', '-q', *map(str, files), 'vardahei-vps:' + release.TARGET + '/'], 'upload', timeout=300)
    digest = release.run([*release.SSH, 'sha256sum ' + release.TARGET + '/deployment.tar'], 'upload-check').decode().split()[0]
    assert digest == json.loads((release.WORK / 'bundle.json').read_text())['sha256']
    print('Verified artifacts uploaded; application unchanged.')


def remote(mode):
    value = json.loads(release.run([*release.SSH, 'python3 -I ' + release.TARGET + '/monthly_report_release_remote.py ' + mode],
                                  mode, timeout=600))
    release.save(mode, value)
    print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    release.WORK.mkdir(parents=True, exist_ok=True)
    mode = sys.argv[1]
    actions = {'source': source, 'freeze': freeze, 'build': release.build, 'export': release.export, 'upload': upload}
    if mode in actions:
        actions[mode]()
    elif mode in ('preflight', 'deploy', 'final', 'rollback'):
        remote(mode)
    else:
        raise ValueError('Unknown mode')
