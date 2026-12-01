"""Selected informational device review over exact candidate16; no policy, report, Entra or agent deployment."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('monthly', ROOT / 'tools/pilot/monthly_report_release.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
r = m.release
r.WORK = ROOT / '.dev/device-review-deploy-20261028-r1'
r.PREVIOUS = ROOT / '.dev/atera-link-deploy-20261028'
r.BASE = 'sikkerheit-vps:atera-link-20261028-candidate16'
r.BASE_ID = 'sha256:f157f9ee0294d05ce39add176679a5735e9570d8ba7bb447b53d5da2a1a243df'
r.TAG = 'sikkerheit-vps:device-review-20261028-candidate17'
r.TARGET = '/srv/sikkerheit-test-artifacts/device-review-20261028-c17'
r.MIGRATION = '0013_finding_atera_link.sql'  # Existing, unchanged. This candidate adds no migration.
r.OVERLAY = tuple('src/Sikkerheit.Host/' + p for p in (
    'Assessment/BrowserVersionCatalog.cs', 'Assessment/DeviceCheckReview.cs', 'Assessment/DeviceCheckReviewEndpoints.cs',
    'Assessment/SoftwareProductMatching.cs',
    'Agents/AteraSecurityHistory.cs', 'Agents/AteraInventoryModels.cs', 'Agents/AteraInventoryClient.cs',
    'Agents/Devices.cs', 'Agents/DeviceEndpoints.cs', 'Program.cs')) + (
    'src/Sikkerheit.Contracts/Catalog.g.cs', 'development-package/specs/openapi.json',
    'development-package/specs/observation.schema.json', 'development-package/specs/check-catalog.json',
    'src/Portal/src/api/schema.d.ts', 'src/Portal/src/pages/organization/DeviceCheckReview.tsx',
    'src/Portal/src/pages/organization/DevicesTab.tsx', 'src/Portal/src/styles/workflows.css',
    'src/Portal/src/i18n/en.json', 'src/Portal/src/i18n/nb.json', 'src/Portal/src/i18n/nn.json')


def freeze():
    trees = {}
    for name, archive in [('source', r.WORK / 'source-candidate.tar.gz'), ('previous-source', r.PREVIOUS / 'source-candidate.tar.gz')]:
        tree = r.WORK / name; tree.mkdir()
        with tarfile.open(archive) as a: a.extractall(tree, filter='data')
        manifest = json.loads((tree / 'source-manifest.json').read_text())
        for row in manifest['files']: assert r.sha(tree / row['path']) == row['sha256']
        trees[name] = {row['path']: row['sha256'] for row in manifest['files']}
    old, new = trees['previous-source'], trees['source']
    changes = {k for k in old.keys() & new.keys() if old[k] != new[k]} | (new.keys() - old.keys())
    assert changes <= set(r.OVERLAY) and not old.keys() - new.keys()
    protected = [k for k in old if '/Reports/' in k or '/M365/' in k or '/Assessment/' in k
                 or '/Data/Migrations/' in k or k.endswith(('packages.lock.json', 'package-lock.json', '.csproj'))]
    assert all(old[k] == new[k] for k in protected)
    a = json.loads((r.WORK / 'previous-source/development-package/specs/openapi.json').read_text())
    b = json.loads((r.WORK / 'source/development-package/specs/openapi.json').read_text())
    assert all(a['paths'][k] == b['paths'][k] for k in a['paths'])
    assert b['paths'].keys() - a['paths'].keys() == {'/api/v1/organizations/{organizationId}/devices/{deviceId}/check-review'}
    assert not {k for k in new.keys() - old.keys() if '/Data/Migrations/' in k}
    (r.WORK / 'source/NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    r.save('freeze', {'changed': sorted(changes), 'protectedFilesUnchanged': len(protected),
        'existingReportM365AssessmentSourcesUnchanged': True, 'newMigrations': [], 'agentInstallationIncluded': False})
    print(json.dumps({'selectedChanges': len(changes), 'protectedUnchanged': len(protected), 'newMigrations': 0}))


if __name__ == '__main__':
    os.umask(0o077); r.WORK.mkdir(parents=True, exist_ok=True)
    {'source': m.source, 'freeze': freeze, 'build': r.build, 'export': r.export}[sys.argv[1]]()
