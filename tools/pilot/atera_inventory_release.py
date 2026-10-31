"""Scoped Atera pilot overlay over the exact deployed monthly-report image; no report/M365 edits."""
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
r.WORK = ROOT / '.dev/atera-import-deploy-20261027'
r.PREVIOUS = ROOT / '.dev/monthly-caption-deploy-20261027'
r.BASE = 'sikkerheit-vps:monthly-report-20261027-candidate14r1'
r.BASE_ID = 'sha256:5bd9d103e78e0979beb83011aa96aa68459ee2b50da1db45304eb283de0674b6'
r.TAG = 'sikkerheit-vps:atera-import-20261027-candidate15'
r.TARGET = '/srv/sikkerheit-test-artifacts/atera-import-20261027-c15'
r.MIGRATION = '0012_atera_inventory.sql'
r.OVERLAY = tuple('src/Sikkerheit.Host/' + p for p in (
    'Agents/AteraInventoryModels.cs', 'Agents/AteraInventoryClient.cs', 'Agents/AteraInventoryStore.cs',
    'Agents/AteraInventoryWorker.cs', 'Agents/Devices.cs', 'Agents/DeviceEndpoints.cs', 'Agents/AgentData.cs',
    'Jobs/DataLifecycleJobs.cs', 'Program.cs', 'Data/Migrations/0012_atera_inventory.sql')) + (
    'src/Sikkerheit.Contracts/Catalog.g.cs', 'development-package/specs/openapi.json',
    'development-package/specs/invariants.json', 'src/Portal/src/api/schema.d.ts',
    'src/Portal/src/pages/organization/DevicesTab.tsx', 'src/Portal/src/pages/organization/AteraInventory.tsx',
    'src/Portal/src/i18n/en.json', 'src/Portal/src/i18n/nb.json', 'src/Portal/src/i18n/nn.json')


def freeze():
    previous = json.loads((r.PREVIOUS / 'identity.json').read_text())
    assert previous['imageId'] == r.BASE_ID
    trees = {}
    for name, archive in [('source', r.WORK / 'source-candidate.tar.gz'), ('previous-source', r.PREVIOUS / 'source-candidate.tar.gz')]:
        tree = r.WORK / name
        tree.mkdir(exist_ok=True)
        with tarfile.open(archive) as a: a.extractall(tree, filter='data')
        manifest = json.loads((tree / 'source-manifest.json').read_text())
        for row in manifest['files']: assert r.sha(tree / row['path']) == row['sha256']
        trees[name] = {row['path']: row['sha256'] for row in manifest['files']}
    old, new = trees['previous-source'], trees['source']
    changes = {k for k in old.keys() & new.keys() if old[k] != new[k]} | (new.keys() - old.keys())
    assert changes <= set(r.OVERLAY) and not old.keys() - new.keys()
    assert all(old[k] == new[k] for k in old if '/Reports/' in k or '/M365/' in k or '/Assessment/' in k)
    assert [k for k in new if '/Data/Migrations/' in k and k not in old] == ['src/Sikkerheit.Host/Data/Migrations/' + r.MIGRATION]
    old_api = json.loads((r.WORK / 'previous-source/development-package/specs/openapi.json').read_text())
    new_api = json.loads((r.WORK / 'source/development-package/specs/openapi.json').read_text())
    assert old_api['paths'] == new_api['paths']
    a, b = old_api['components']['schemas'], new_api['components']['schemas']
    assert {k for k in a if a[k] != b[k]} == {'Device', 'RetentionPurgeAuditDetails'}
    assert set(b) - set(a) == {'AteraPatch', 'AteraPatchInventory', 'AteraInventoryDevice'}
    (r.WORK / 'source/NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    r.save('freeze', {'changed': sorted(changes), 'reportM365AssessmentUnchanged': True, 'newMigration': r.MIGRATION})
    print(json.dumps({'selectedChanges': len(changes), 'migration': r.MIGRATION}))


def upload():
    r.run([*r.SSH, 'umask 077; mkdir ' + r.TARGET], 'create-target')
    files = [r.WORK / 'deployment.tar', ROOT / 'tools/pilot/report_delivery_release_remote.py',
             ROOT / 'tools/pilot/monthly_report_release_remote.py', ROOT / 'tools/pilot/atera_inventory_release_remote.py']
    r.run(['scp', '-q', *map(str, files), 'vardahei-vps:' + r.TARGET + '/'], 'upload', timeout=300)
    assert r.run([*r.SSH, 'sha256sum ' + r.TARGET + '/deployment.tar'], 'upload-check').decode().split()[0] == json.loads((r.WORK / 'bundle.json').read_text())['sha256']
    print('Verified Atera pilot candidate uploaded.')


if __name__ == '__main__':
    os.umask(0o077)
    r.WORK.mkdir(parents=True, exist_ok=True)
    {'source': m.source, 'freeze': freeze, 'build': r.build, 'export': r.export, 'upload': upload}[sys.argv[1]]()
