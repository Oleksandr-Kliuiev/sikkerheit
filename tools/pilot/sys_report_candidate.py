"""Build a local SYS-report and MFA-copy candidate over frozen candidate17; no remote actions."""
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
r.WORK = ROOT / '.dev/sys-report-candidate-20261028'
r.PREVIOUS = ROOT / '.dev/device-review-deploy-20261028-r1'
r.BASE = 'sikkerheit-vps:device-review-20261028-candidate17'
r.BASE_ID = 'sha256:dbf91ed614b82af3f8f428951ee23fd81bc66761fe2569da2eef1dd56547317c'
r.TAG = 'sikkerheit-vps:sys-report-20261028-candidate19'
r.MIGRATION = '0013_finding_atera_link.sql'
r.OVERLAY = tuple('src/Sikkerheit.Host/' + p for p in (
    'Assessment/MfaExpansionTexts.cs', 'Assessment/AssessmentReportInformation.cs', 'Reports/ReportHtml.cs', 'Reports/ReportTexts.cs'))


def freeze():
    trees = {}
    for name, archive in [('source', r.WORK / 'source-candidate.tar.gz'),
                          ('previous-source', r.PREVIOUS / 'source-candidate.tar.gz')]:
        tree = r.WORK / name
        tree.mkdir()
        with tarfile.open(archive) as source:
            source.extractall(tree, filter='data')
        manifest = json.loads((tree / 'source-manifest.json').read_text())
        for item in manifest['files']:
            assert r.sha(tree / item['path']) == item['sha256']
        trees[name] = {item['path']: item['sha256'] for item in manifest['files']}
    new, old = trees['source'], trees['previous-source']
    assert new.keys() == old.keys()
    changed = {p for p in new if new[p] != old[p]}
    assert changed == set(r.OVERLAY)
    assert r.sha(r.WORK / 'previous-source/source-manifest.json') == json.loads(
        (r.PREVIOUS / 'identity.json').read_text())['sourceManifestSha256']
    (r.WORK / 'source/NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    r.save('freeze', {'changed': sorted(changed), 'otherFilesUnchanged': len(new) - len(changed),
                      'newMigrations': 0, 'baseImage': r.BASE_ID})
    print(json.dumps({'changed': sorted(changed), 'otherFilesUnchanged': len(new) - len(changed)}))


def build():
    r.build()
    old = json.loads((r.PREVIOUS / 'identity.json').read_text())
    new = json.loads((r.WORK / 'image.json').read_text())
    assert old['portalFiles'] == new['portalFiles']


if __name__ == '__main__':
    os.umask(0o077)
    r.WORK.mkdir(parents=True, exist_ok=True)
    {'source': monthly.source, 'freeze': freeze, 'build': build}[sys.argv[1]]()
