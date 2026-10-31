"""Date-caption correction over c14. No new migration, policy or portal change."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('monthly', ROOT / 'tools/pilot/monthly_report_release.py')
monthly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monthly)
r = monthly.release
r.WORK = ROOT / '.dev/monthly-caption-deploy-20261027'
r.PREVIOUS = ROOT / '.dev/monthly-report-deploy-20261027'
r.BASE = 'sikkerheit-vps:monthly-report-20261027-candidate14'
r.BASE_ID = 'sha256:0dba656acdf3ef197f71be46f44957cf9000c618744447bea7840a6f1bc18faa'
r.TAG = 'sikkerheit-vps:monthly-report-20261027-candidate14r1'
r.TARGET = '/srv/sikkerheit-test-artifacts/monthly-caption-20261027-c14r1'
r.OVERLAY = ('src/Sikkerheit.Host/Reports/MonthlyReportHtml.cs',
    'src/Sikkerheit.Host/Reports/MonthlyReportHtml.Trend.cs',
    'src/Sikkerheit.Host/Reports/Monthly/MonthlyReportTexts.json',
    'tools/pilot/monthly_report_release_remote.py', 'tools/pilot/monthly_caption_release.py',
    'tools/pilot/monthly_caption_release_remote.py')


def freeze():
    trees = {}
    previous = json.loads((r.PREVIOUS / 'identity.json').read_text())
    assert previous['imageId'] == r.BASE_ID
    for name, archive in [('source', r.WORK / 'source-candidate.tar.gz'),
                          ('previous-source', r.PREVIOUS / 'source-candidate.tar.gz')]:
        tree = r.WORK / name
        tree.mkdir()
        with tarfile.open(archive) as a:
            a.extractall(tree, filter='data')
        manifest = json.loads((tree / 'source-manifest.json').read_text())
        for item in manifest['files']:
            assert r.sha(tree / item['path']) == item['sha256']
        trees[name] = {item['path']: item['sha256'] for item in manifest['files']}
    a, b = trees['previous-source'], trees['source']
    changes = {k for k in a.keys() & b.keys() if a[k] != b[k]} | (b.keys() - a.keys())
    assert changes <= set(r.OVERLAY) and not a.keys() - b.keys()
    assert {k: v for k, v in a.items() if '/Data/Migrations/' in k} == {k: v for k, v in b.items() if '/Data/Migrations/' in k}
    assert r.sha(r.WORK / 'previous-source/source-manifest.json') == previous['sourceManifestSha256']
    (r.WORK / 'source/NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    r.save('freeze', {'changed': sorted(changes), 'newMigration': None, 'schemaAndPolicyUnchanged': True})
    print(json.dumps({'selectedChanges': len(changes), 'newMigration': None}))


def build():
    r.build()
    assert json.loads((r.WORK / 'image.json').read_text())['portalFiles'] == json.loads((r.PREVIOUS / 'identity.json').read_text())['portalFiles']


def upload():
    r.run([*r.SSH, 'umask 077; mkdir ' + r.TARGET], 'create-target')
    files = [r.WORK / 'deployment.tar', ROOT / 'tools/pilot/report_delivery_release_remote.py',
             ROOT / 'tools/pilot/monthly_report_release_remote.py', ROOT / 'tools/pilot/monthly_caption_release_remote.py']
    r.run(['scp', '-q', *map(str, files), 'vardahei-vps:' + r.TARGET + '/'], 'upload', timeout=300)
    assert r.run([*r.SSH, 'sha256sum ' + r.TARGET + '/deployment.tar'], 'upload-check').decode().split()[0] == json.loads((r.WORK / 'bundle.json').read_text())['sha256']
    print('Verified caption correction uploaded.')


def remote(mode):
    value = json.loads(r.run([*r.SSH, 'python3 -I ' + r.TARGET + '/monthly_caption_release_remote.py ' + mode], mode, timeout=600))
    r.save(mode, value)
    print(json.dumps(value))


if __name__ == '__main__':
    os.umask(0o077)
    r.WORK.mkdir(parents=True, exist_ok=True)
    mode = sys.argv[1]
    actions = {'source': monthly.source, 'freeze': freeze, 'build': build, 'export': r.export, 'upload': upload}
    actions[mode]() if mode in actions else remote(mode)
