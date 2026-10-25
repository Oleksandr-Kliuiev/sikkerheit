"""Freeze only the portal/report changes over candidate03 and repeat acceptance in a disposable local copy."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / '.dev/company-portal-presentation-20261022'
BASE = 'sha256:9555a75e8370d81e20b90a8a69d2a2ea7856aff2b868f0e5f9a1ef7b91d3e4ed'
TAG = 'sikkerheit-portal-acceptance:20261022-presentation-fix'
BASE_TAG = 'sikkerheit-vps:company-m365-pilot-20261022-candidate03'
BUILD_LABEL = ''
CHANGED = [
    'src/Sikkerheit.Host/Access/AccessEndpoints.cs',
    'src/Sikkerheit.Host/Assessment/AssessmentReads.cs',
    'src/Sikkerheit.Host/Assessment/AssessmentReportInformation.cs',
    'src/Sikkerheit.Host/Reports/ReportBuilder.cs', 'src/Sikkerheit.Host/Reports/ReportHtml.cs',
    'src/Sikkerheit.Host/Reports/ReportTexts.cs', 'src/Sikkerheit.Host/Reports/InformationalReportData.cs',
    'src/Portal/src/components/M365AssessmentNotice.tsx', 'src/Portal/src/pages/Organizations.tsx',
    'src/Portal/src/pages/organization/OrganizationLayout.tsx', 'src/Portal/src/pages/organization/ReportsTab.tsx',
    'src/Portal/src/api/schema.d.ts', 'development-package/specs/openapi.json',
    *['src/Portal/src/i18n/' + lang + '.json' for lang in ['nb', 'nn', 'en']],
]


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def identity_file():
    return next(path for path in [WORK / 'image-v3.json', WORK / 'image-v2.json', WORK / 'image.json'] if path.exists())


def save(name, value):
    with (WORK / (name + '.json')).open('x') as output: json.dump(value, output, indent=2)


def command(args, phase, cwd=None, timeout=240):
    phase += BUILD_LABEL
    result = subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout)
    for suffix, data in [('stdout', result.stdout), ('stderr', result.stderr)]:
        with (WORK / (phase + '.' + suffix + '.private')).open('xb') as output: output.write(data)
    if result.returncode: raise ValueError('phase_failed_' + phase)
    return result


def freeze():
    WORK.mkdir(mode=0o700)
    source = WORK / 'source'
    shutil.copytree(ROOT / '.dev/company-full-restore-20261022/fixed-source', source,
        ignore=shutil.ignore_patterns('bin', 'obj', 'node_modules', 'wwwroot', 'NuGet.Config'))
    changes = []
    for name in CHANGED:
        original, revised = source / name, ROOT / name
        before = sha(original) if original.exists() else None
        original.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(revised, original)
        changes.append({'path': name, 'before': before, 'after': sha(original)})
    # Frontend regression tests are build inputs too; no production dependencies change.
    for name in ['src/Portal/src/pages/organization/PortalPresentation.test.tsx']:
        shutil.copyfile(ROOT / name, source / name)
    (source / 'NuGet.Config').write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    (source / 'src/Portal/node_modules').symlink_to(ROOT / 'src/Portal/node_modules', target_is_directory=True)
    save('source-diff', {'baseImage': BASE, 'changedInputs': changes, 'dependenciesAdded': False,
                         'unrelatedWorkingTreeFilesIncluded': False})


def build():
    source = WORK / 'source'
    command(['/Users/oleksandr/.local/opt/node24/bin/node', str(source / 'src/Portal/node_modules/typescript/bin/tsc'), '--noEmit'],
        'frontend-typecheck', source / 'src/Portal')
    command(['/Users/oleksandr/.local/opt/node24/bin/node', str(source / 'src/Portal/node_modules/vite/bin/vite.js'), 'build'],
        'frontend-build', source / 'src/Portal')
    dotnet = '/Users/oleksandr/.dotnet/dotnet'
    project = source / 'src/Sikkerheit.Host/Sikkerheit.Host.csproj'
    command([dotnet, 'restore', str(project), '--locked-mode', '--configfile', str(source / 'NuGet.Config'),
        '--disable-build-servers', '-m:1'], 'offline-restore')
    command([dotnet, 'publish', str(project), '--no-restore', '-c', 'Release', '-p:UseAppHost=false',
        '--disable-build-servers', '-m:1', '-o', str(WORK / 'publish'), '-v:q'], 'publish')
    context = WORK / ('image' + BUILD_LABEL); context.mkdir()
    for name in ['Sikkerheit.Host.dll', 'Sikkerheit.Contracts.dll']:
        shutil.copyfile(WORK / 'publish' / name, context / name)
    shutil.copytree(source / 'src/Sikkerheit.Host/wwwroot', context / 'wwwroot')
    original = json.loads(command(['docker', 'image', 'inspect', BASE_TAG], 'base-image-inspect').stdout)[0]
    if original['Id'] != BASE: raise ValueError('base_image_tag_changed')
    (context / 'Dockerfile').write_text('FROM ' + BASE_TAG + '\nUSER 0\nRUN rm -rf /app/wwwroot\n'
        'COPY --chmod=0444 *.dll /app/\nCOPY --chmod=0555 wwwroot /app/wwwroot/\nUSER 1654:1654\n')
    # Overlay resources, with the same locked dependencies and original base OS/runtime.
    command(['docker', 'build', '--network=none', '--pull=false', '--platform=linux/amd64', '-t', TAG, str(context)], 'image-build')
    image = json.loads(command(['docker', 'image', 'inspect', TAG], 'image-inspect').stdout)[0]
    save('image' + BUILD_LABEL, {'imageId': image['Id'], 'baseImage': BASE, 'productionDeployed': False,
        'hostAssemblySha256': sha(context / 'Sikkerheit.Host.dll'), 'contractsAssemblySha256': sha(context / 'Sikkerheit.Contracts.dll')})


def lab():
    import portal_acceptance_lab as p
    p.WORK, p.LAB = WORK, WORK / 'lab'
    p.dr.WORK, p.dr.PROJECT = p.LAB, 'sikkerheit-portal-presentation-20261022'
    return p


if __name__ == '__main__':
    os.umask(0o077)
    mode = sys.argv[1]
    BUILD_LABEL = sys.argv[2] if len(sys.argv) > 2 else ''
    if mode in ['freeze', 'build']: {'freeze': freeze, 'build': build}[mode]()
    else:
        p = lab()
        if mode == 'init': p.init()
        elif mode == 'offline': p.dr.offline()
        elif mode == 'restore': p.dr.restore()
        elif mode == 'configure': p.configure()
        else:
            m, r, v, h = p.context()
            actions = {'copy': lambda: r.copy_material('copy-initial-material'), 'db': r.start_database,
                'import': r.import_database, 'safe-config': p.safe_config,
                'sync': lambda: r.copy_material('copy-local-safe-config', ['config','runtime-secrets','restore-credentials']),
                'prepare': v.prepare, 'replay-first': lambda: v.replay('first'), 'replay-second': lambda: v.replay('second'),
                'activate': v.activate_local, 'http-bridge': v.http_bridge}
            actions[mode]()
