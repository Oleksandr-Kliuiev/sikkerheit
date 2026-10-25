"""A SYSTEM task alone cannot prove a remotely accessible reboot recovery."""
from datetime import datetime


def verify(before, after, old_material, new_material, external):
    def require(value, reason):
        if not value:
            raise ValueError(reason)
    require(external == {'sshConnected': True, 'tailscaleOnline': True}, 'Independent remote recovery required')
    require(datetime.fromisoformat(after['boot'].replace('Z', '+00:00')) > datetime.fromisoformat(before['boot'].replace('Z', '+00:00')), 'New OS boot required')
    require(after['serviceState'] == 'Running' and after['serviceAccount'] == 'LocalSystem', 'Installed SYSTEM agent must run')
    require(int(after['state']['serviceStarts']) > int(before['state']['serviceStarts']), 'A new agent start required')
    for key in ('installationId', 'dpapiSha256'):
        require(before[key] == after[key] and after[key], 'Protected identity changed: ' + key)
    require(after['dpapiDecrypts'] is True and new_material['cngSigns'] is True, 'Real DPAPI decrypt and CNG signature required')
    for key in ('keyThumbprint', 'keyProtection', 'lastAssignedSequence', 'batches'):
        require(old_material[key] == new_material[key], 'Queued/protected material changed: ' + key)
    require(len(new_material['batches']) == 2 and new_material['lastAssignedSequence'] == 2, 'Two distinct queued bodies required')
    require([b['Sequence'] for b in new_material['batches']] == [1, 2]
            and len({b['ScanId'] for b in new_material['batches']}) == 2, 'Distinct scans in FIFO order required')
    return {'passed': True, 'syntheticBatches': 2, 'backendEnrollment': False, 'externalRecoveryVerified': True}
