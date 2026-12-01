"""Owner-authorized manual Atera finding reference overlay over exact candidate15."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('monthly', ROOT / 'tools/pilot/monthly_report_release.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
r = m.release
r.WORK = ROOT / '.dev/atera-link-deploy-20261028'
r.PREVIOUS = ROOT / '.dev/atera-import-deploy-20261027'
r.BASE = 'sikkerheit-vps:atera-import-20261027-candidate15'
r.BASE_ID = 'sha256:1e7e185e274c7f213c1c0bb2a76180c0f9dd969d8bb6064295abae4affeaa884'
r.TAG = 'sikkerheit-vps:atera-link-20261028-candidate16'
r.TARGET = '/srv/sikkerheit-test-artifacts/atera-link-20261028-c16'
r.MIGRATION = '0013_finding_atera_link.sql'
r.OVERLAY = tuple('src/Sikkerheit.Host/' + p for p in (
    'Assessment/FindingAteraLink.cs', 'Assessment/FindingEndpoints.cs', 'Assessment/AteraDeliveryStore.cs',
    'Data/Entities.cs', 'Data/Migrations/0013_finding_atera_link.sql')) + (
    'development-package/specs/openapi.json', 'src/Portal/src/api/schema.d.ts',
    'src/Portal/src/components/FindingAteraLink.tsx', 'src/Portal/src/components/FindingDrawer.tsx',
    'src/Portal/src/styles/workflows.css', 'src/Portal/src/i18n/en.json', 'src/Portal/src/i18n/nb.json',
    'src/Portal/src/i18n/nn.json')


def freeze():
    trees = {}
    for name, archive in [('source', r.WORK / 'source-candidate.tar.gz'), ('previous-source', r.PREVIOUS / 'source-candidate.tar.gz')]:
        tree = r.WORK / name
        tree.mkdir()
        with tarfile.open(archive) as a: a.extractall(tree, filter='data')
        manifest = json.loads((tree / 'source-manifest.json').read_text())
        for row in manifest['files']: assert r.sha(tree / row['path']) == row['sha256']
        trees[name] = {row['path']: row['sha256'] for row in manifest['files']}
    old, new = trees['previous-source'], trees['source']
    changes = {k for k in old.keys() & new.keys() if old[k] != new[k]} | (new.keys() - old.keys())
    assert changes <= set(r.OVERLAY) and not old.keys() - new.keys()
    permitted = {'FindingEndpoints.cs', 'AteraDeliveryStore.cs'}
    protected = [k for k in old if '/Reports/' in k or '/M365/' in k
                 or ('/Assessment/' in k and Path(k).name not in permitted)]
    assert all(old[k] == new[k] for k in protected)
    assert all(old[k] == new[k] for k in old if k.endswith(('packages.lock.json', 'package-lock.json', '.csproj')))
    assert [k for k in new if '/Data/Migrations/' in k and k not in old] == ['src/Sikkerheit.Host/Data/Migrations/' + r.MIGRATION]
    a = json.loads((r.WORK / 'previous-source/development-package/specs/openapi.json').read_text())
    b = json.loads((r.WORK / 'source/development-package/specs/openapi.json').read_text())
    assert all(a['paths'][k] == b['paths'][k] for k in a['paths'])
    assert b['paths'].keys() - a['paths'].keys() == {'/api/v1/organizations/{organizationId}/findings/{findingId}/atera-link'}
    sa, sb = a['components']['schemas'], b['components']['schemas']
    assert {k for k in sa if sa[k] != sb[k]} == {'Finding'}
    assert sb.keys() - sa.keys() == {'AteraFindingLink', 'AteraFindingLinkChange'}
    finding = json.loads(json.dumps(sb['Finding'])); del finding['properties']['ateraTicket']
    assert finding == sa['Finding']
    for lang in ('en', 'nb', 'nn'):
        path = f'src/Portal/src/i18n/{lang}.json'
        x = json.loads((r.WORK / 'previous-source' / path).read_text())
        y = json.loads((r.WORK / 'source' / path).read_text())
        assert all(y[k] == x[k] for k in x)
        assert len(y.keys() - x.keys()) == 13 and all(k.startswith('ateraLink.') for k in y.keys() - x.keys())
    (r.WORK / 'source/NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    r.save('freeze', {'changed': sorted(changes), 'protectedFilesUnchanged': len(protected),
        'reportM365RulesDependenciesUnchanged': True, 'migration': r.MIGRATION})
    print(json.dumps({'selectedChanges': len(changes), 'protectedUnchanged': len(protected)}))


def upload():
    r.run([*r.SSH, 'umask 077; mkdir ' + r.TARGET], 'create-target')
    files = [r.WORK / 'deployment.tar', ROOT / 'tools/pilot/report_delivery_release_remote.py',
             ROOT / 'tools/pilot/monthly_report_release_remote.py', ROOT / 'tools/pilot/atera_link_release_remote.py']
    r.run(['scp', '-q', *map(str, files), 'vardahei-vps:' + r.TARGET + '/'], 'upload', timeout=300)
    assert r.run([*r.SSH, 'sha256sum ' + r.TARGET + '/deployment.tar'], 'upload-check').decode().split()[0] == json.loads((r.WORK / 'bundle.json').read_text())['sha256']
    print('Verified manual-link candidate uploaded.')


if __name__ == '__main__':
    os.umask(0o077)
    r.WORK.mkdir(parents=True, exist_ok=True)
    {'source': m.source, 'freeze': freeze, 'build': r.build, 'export': r.export, 'upload': upload}[sys.argv[1]]()
