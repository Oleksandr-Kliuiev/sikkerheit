#!/usr/bin/env python3
"""Exercise real Restic CLI/restore with a LOCAL repository. No B2 traffic or real credentials."""
import argparse
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import b2_restic_probe as probe

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, required=True)
parser.add_argument('--restic', required=True)
args = parser.parse_args()
root = args.root.resolve()
root.mkdir(mode=0o700)
credential = root / 'dummy-credentials.json'
with credential.open('x') as output:
    os.chmod(credential, 0o600)
    json.dump({'keyId': 'local-fixture-only', 'applicationKey': 'local-fixture-only', 'bucket': probe.setup.BUCKET,
               'prefix': probe.lab.PREFIX, 'endpoint': 'https://s3.eu-central-003.backblazeb2.com'}, output)
auth = {'apiInfo': {'storageApi': {'apiUrl': 'https://api003.backblazeb2.com',
    's3ApiUrl': 'https://s3.eu-central-003.backblazeb2.com', 'allowed': {'capabilities': probe.lab.CAPABILITIES,
    'buckets': [{'id': probe.setup.BUCKET_ID, 'name': probe.setup.BUCKET}], 'namePrefix': probe.lab.PREFIX}}}}
original_environment = probe.environment


def local_environment(value, work):
    return {**original_environment(value, work), 'RESTIC_REPOSITORY': str(root / 'local-repository')}


with patch.object(probe.b2, 'request', return_value=auth), patch.object(probe, 'environment', side_effect=local_environment):
    result = probe.probe(credential, root / 'work', args.restic)
result.update(backend='local_rehearsal_only', remoteB2Tested=False, realCredentialsUsed=False)
(root / 'work/result.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2))
sys.exit(0 if result['basicResticPassed'] else 1)
