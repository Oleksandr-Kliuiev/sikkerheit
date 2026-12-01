"""Prepare a local SYS-003 overlay over the exact candidate16 source. No deployment or network access."""
import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / '.dev/atera-link-deploy-20261028/source'
WORK = ROOT / '.dev/patch-qualification-candidate-20261028'
TARGET = WORK / 'source'
manifest = json.loads((BASE / 'source-manifest.json').read_text())
for row in manifest['files']:
    assert hashlib.sha256((BASE / row['path']).read_bytes()).hexdigest() == row['sha256'], row['path']
assert not WORK.exists()
WORK.mkdir(mode=0o700)
TARGET.mkdir(mode=0o700)
for row in manifest['files']:
    source = BASE / row['path']
    dest = TARGET / row['path']
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)
selected = [
 'src/Sikkerheit.Host/Assessment/AssessmentData.cs', 'src/Sikkerheit.Host/Assessment/PolicyImpact.cs',
 'src/Sikkerheit.Host/Assessment/ReleaseCatalogStore.cs', 'src/Sikkerheit.Host/Assessment/Rules.cs',
 'src/Sikkerheit.Host/Assessment/ServerChecks.cs', 'src/Sikkerheit.Host/Assessment/ServerRules.cs',
 'src/Sikkerheit.Host/Assessment/WindowsTexts.cs', 'src/Sikkerheit.Host/Assessment/PatchCoverage.cs',
 'src/Sikkerheit.Host/Assessment/PatchQualificationEndpoints.cs', 'src/Sikkerheit.Host/Assessment/PatchQualificationStore.cs',
 'src/Sikkerheit.Host/Data/Migrations/0014_patch_qualification.sql', 'src/Sikkerheit.Host/Jobs/Scheduler.cs',
 'src/Sikkerheit.Host/Operations/AnalysisEndpoints.cs', 'src/Sikkerheit.Host/Operations/RestoreReplay.cs',
 'src/Sikkerheit.Contracts/Catalog.g.cs', 'src/Portal/src/components/PatchAttestations.tsx',
]
for name in selected:
    source, dest = ROOT / name, TARGET / name
    assert source.is_file() and not source.is_symlink()
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)

def replace(name, old, new):
    path = TARGET / name
    text = path.read_text()
    assert text.count(old) == 1, name
    path.write_text(text.replace(old, new))

replace('src/Sikkerheit.Host/Program.cs', 'ReleaseCatalog.Map(app);', 'ReleaseCatalog.Map(app);\nPatchQualificationEndpoints.Map(app);')
replace('src/Portal/src/pages/WindowsReleases.tsx', "import { useI18n } from '../i18n/i18n';",
        "import { useI18n } from '../i18n/i18n';\nimport { BranchAttestations } from '../components/PatchAttestations';")
replace('src/Portal/src/pages/WindowsReleases.tsx', '{isAdmin && <MonthCard />}',
        '{isAdmin && <MonthCard />}\n        {isAdmin && <Section title={t(\'patchProof.section\')} id="patch-qualification-title"><BranchAttestations /></Section>}')
replace('src/Portal/src/pages/organization/DevicesTab.tsx', "import { AteraInventory } from './AteraInventory';",
        "import { AteraInventory } from './AteraInventory';\nimport { DeviceEsuEvidence } from '../../components/PatchAttestations';")
replace('src/Portal/src/pages/organization/DevicesTab.tsx', '      <AteraInventory data={device.atera} />',
        "      {isAdmin && active && organization.status === 'active' && device.platform === 'windows' && <DeviceEsuEvidence organizationId={id} deviceId={device.id} />}\n      <AteraInventory data={device.atera} />")
css = (ROOT / 'src/Portal/src/styles/workflows.css').read_text()
assert css.count('.patch-proofs {') == 1
with (TARGET / 'src/Portal/src/styles/workflows.css').open('a') as stream:
    stream.write('\n' + css[css.index('.patch-proofs {'):])
for lang in ('en', 'nb', 'nn'):
    name = 'src/Portal/src/i18n/' + lang + '.json'
    old = json.loads((TARGET / name).read_text())
    current = json.loads((ROOT / name).read_text())
    additions = {k: v for k, v in current.items() if k.startswith('patchProof.')}
    assert len(additions) == 28 and not old.keys() & additions.keys()
    (TARGET / name).write_text(json.dumps({**old, **additions}, ensure_ascii=False, indent=2) + '\n')
old_path = TARGET / 'development-package/specs/openapi.json'
old_api = json.loads(old_path.read_text())
new_api = json.loads((ROOT / 'development-package/specs/openapi.json').read_text())
paths = [p for p in new_api['paths'] if '/esu-evidence' in p or '/windows-releases/attestations' in p]
assert len(paths) == 4 and all(p not in old_api['paths'] for p in paths)
old_api['paths'].update({p: new_api['paths'][p] for p in paths})
schemas = [k for k in new_api['components']['schemas'] if k.startswith(('PatchProof', 'PatchBranchAttestation', 'PatchEsuEvidence'))]
assert len(schemas) == 7 and all(k not in old_api['components']['schemas'] for k in schemas)
old_api['components']['schemas'].update({k: new_api['components']['schemas'][k] for k in schemas})
old_path.write_text(json.dumps(old_api, ensure_ascii=False, indent=2) + '\n')
(TARGET / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
# Manifest describes every regular source file, with no user data or credentials.
files = []
for f in sorted(TARGET.rglob('*')):
    if f.is_file() and f.name != 'source-manifest.json':
        data = f.read_bytes(); files.append({'path': f.relative_to(TARGET).as_posix(), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
(TARGET / 'source-manifest.json').write_text(json.dumps({'kind': 'patch-qualification-overlay', 'files': files}, indent=2) + '\n')
print(json.dumps({'sourceFiles': len(files), 'baseImage': json.loads((ROOT / '.dev/atera-link-deploy-20261028/identity.json').read_text())['imageId'],
                  'newPaths': paths, 'newSchemas': schemas, 'selected': len(selected)}))
