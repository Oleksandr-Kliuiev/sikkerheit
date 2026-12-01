"""Build a local-only fix from the frozen deployed source; overlay exactly one managed assembly."""
import json
import os
import shutil

from archive import sha256
from full_restore_material import ROOT, WORK, IMAGE, DOCKER, command, save
from full_restore_runtime import compose, docker, COMPOSE


def build():
    source = WORK / 'fixed-source'
    frozen = ROOT / '.dev/company-m365-ui-fix-20261022/source'
    shutil.copytree(frozen, source)
    relative = 'src/Sikkerheit.Host/Organizations/OrganizationLifecycle.cs'
    original = (frozen / relative).read_text()
    revised = (ROOT / relative).read_text()
    # Freeze the smallest fix: both deadline calculations and the precision helper, with no other source drift.
    helper = revised[revised.index('    private static DateTimeOffset EarliestRestoredDeletion'):]
    helper = helper[:helper.index('\n    /// <summary>')]
    expected = original.replace('var earliest = now + RestoreDeletionGrace;', 'var earliest = EarliestRestoredDeletion(now);')
    insertion = expected.index('\n    /// <summary>\n    /// Moves the next policy')
    expected = expected[:insertion] + '\n' + helper + expected[insertion:]
    if expected != revised:
        raise ValueError('unrelated_source_drift_refused')
    (source / relative).write_text(revised)
    config = source / 'NuGet.Config'
    config.write_text('<configuration><packageSources><clear /></packageSources></configuration>')
    dotnet = '/Users/oleksandr/.dotnet/dotnet'
    project = source / 'src/Sikkerheit.Host/Sikkerheit.Host.csproj'
    command([dotnet, 'restore', str(project), '--locked-mode', '--configfile', str(config)], 'fix-offline-restore', timeout=180)
    publish = WORK / 'fixed-publish'
    command([dotnet, 'publish', str(project), '--no-restore', '-c', 'Release', '-p:UseAppHost=false',
             '-o', str(publish), '-v:q'], 'fix-publish', timeout=180)
    context = WORK / 'fixed-image'
    context.mkdir(mode=0o700)
    shutil.copyfile(publish / 'Sikkerheit.Host.dll', context / 'Sikkerheit.Host.dll')
    tag = 'sikkerheit-vps:company-m365-pilot-20261022-candidate02'
    if json.loads(docker('image', 'inspect', tag, phase='fix-base-image').stdout)[0]['Id'] != IMAGE:
        raise ValueError('base_image_changed')
    (context / 'Dockerfile').write_text('FROM ' + tag + '\nCOPY --chmod=0444 Sikkerheit.Host.dll /app/Sikkerheit.Host.dll\n')
    fixed_tag = 'sikkerheit-restore-lab:20261022-precision-fix'
    docker('build', '--network=none', '--pull=false', '--platform=linux/amd64', '-t', fixed_tag, str(context),
           phase='fix-build-local-image', timeout=180)
    image = json.loads(docker('image', 'inspect', fixed_tag, phase='fix-image-inspect').stdout)[0]
    save('fixed-image', {'imageId': image['Id'], 'baseImageId': IMAGE, 'deployedToVps': False,
         'changedSource': relative, 'originalSourceSha256': sha256(frozen / relative),
         'fixedSourceSha256': sha256(source / relative), 'overlayOnly': 'Sikkerheit.Host.dll',
         'hostAssemblySha256': sha256(context / 'Sikkerheit.Host.dll'), 'dependenciesAdded': False})
    print(json.dumps({'localFixedImageBuilt': True, 'productionDeployed': False, 'imageId': image['Id']}))


def select_probe():
    config = json.loads(COMPOSE.read_text())
    identity_file = WORK / ('fixed-image-final.json' if (WORK / 'fixed-image-final.json').exists() else 'fixed-image.json')
    identity = json.loads(identity_file.read_text())['imageId']
    # The primary restored app remains on the exact deployed binary for its separate baseline acceptance.
    config['services']['probe']['image'] = identity
    COMPOSE.write_text(json.dumps(config, indent=2))
    save('fixed-probe-selection-' + identity[-12:], {'onlyLocalProbeUsesFixedHost': True, 'originalAppImagePreserved': True})


if __name__ == '__main__':
    import sys
    os.umask(0o077)
    {'build': build, 'select': select_probe}[sys.argv[1]]()
