"""Acceptance drivers scoped to the new presentation-only lab, never the live tenant."""
import json
import os
import runpy
import sys

from portal_presentation_fix import WORK, lab, identity_file


def main(mode):
    p = lab()
    m, r, _, _ = p.context()
    import portal_acceptance_probe as probe
    import portal_acceptance_api as api
    identity_path = identity_file()
    label = identity_path.stem.removeprefix('image')
    if mode == 'select':
        image = json.loads(identity_path.read_text())['imageId']
        config = json.loads(r.COMPOSE.read_text())
        for name in ['app', 'probe']: config['services'][name]['image'] = image
        r.COMPOSE.write_text(json.dumps(config, indent=2))
        r.compose('up', '--detach', '--no-deps', 'app', phase='select-fixed-app' + label)
    elif mode == 'probe':
        identity = json.loads(identity_path.read_text())
        probe.build(label=label, libraries=WORK / 'publish', expected_host_sha=identity['hostAssemblySha256'])
        probe.attach()
        probe.run('sessions', [], label)
    elif mode == 'api':
        api.roles()
        saved = json.loads((WORK / 'api-roles.json').read_text())
        for report in saved['reports'].values(): probe.run('generate', [report])
        api.reports(generate=False)
        for role in ['Admin', 'Technician', 'Reader']:
            me = json.loads((WORK / ('api-' + role + '-me.private')).read_text())
            if me['reportAutomation'] != {'processingEnabled': False, 'scheduledReportsEnabled': False}:
                raise ValueError('effective_runtime_status_wrong')
        print('Effective report processing and schedule are disabled for all three roles.')
    elif mode == 'preview': probe.run('preview', [], label)
    elif mode == 'gateway': runpy.run_module('portal_acceptance_gateway', run_name='__main__')
    else: raise ValueError('unknown_mode')


if __name__ == '__main__':
    os.umask(0o077)
    main(sys.argv[1])
