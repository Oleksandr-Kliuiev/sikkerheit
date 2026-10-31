"""Prepare the already approved exact A Dale policy request. Never sends HTTP or mutates SQL."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from integration_release_guards import digest, need
from integration_release_io import private_file, write_new
from optiplex_acceptance_readonly import ORG


def prepare(before_file, proposed_file, preview_file, human_approval_file, output):
    before_bytes = private_file(before_file, 1024*1024); proposed_bytes = private_file(proposed_file, 1024*1024)
    preview_bytes = private_file(preview_file, 65536); human_bytes = private_file(human_approval_file, 65536)
    before, proposed, preview, human = map(json.loads, (before_bytes, proposed_bytes, preview_bytes, human_bytes))
    need(preview['organizationId'] == human['organizationId'] == ORG and human['approved'] is True
         and human['applyOnlyAfterCompatibleServerAcceptance'] is True and human['allOtherFieldsMustRemainExact'] is True,
         'exact_human_approved_organization_scope_required')
    sha = lambda raw: hashlib.sha256(raw).hexdigest()
    need(human['previewSha256'] == sha(preview_bytes) and human['proposedFileSha256'] == sha(proposed_bytes)
         and preview['beforeFileSha256'] == sha(before_bytes) and preview['proposedFileSha256'] == sha(proposed_bytes),
         'approved_policy_file_pins_required')
    need(human['expectedPreviousVersion'] == preview['expectedPreviousVersion'] == 1 and preview['proposedNextVersion'] == 2
         and digest(before) == human['expectedPreviousConfigurationSha256'] == preview['expectedPreviousConfigurationSha256'],
         'exact_version_one_configuration_required')
    need('WIN-025' not in before['activeCheckIds'] and 'WIN-025' not in before['checks'], 'check_must_be_new_for_this_revision')
    restored = deepcopy(proposed)
    need(restored['activeCheckIds'].count('WIN-025') == 1 and restored['checks']['WIN-025'] == preview['newCheck']
         and restored['checks']['WIN-025']['assessmentMode'] == 'informational', 'exact_informational_check_required')
    restored['activeCheckIds'].remove('WIN-025'); del restored['checks']['WIN-025']
    need(digest(restored) == digest(before), 'unapproved_policy_field_changed')
    body = (json.dumps({'configuration': proposed}, sort_keys=True, separators=(',', ':'), ensure_ascii=False) + '\n').encode()
    write_new(output, body)
    metadata = {'schemaVersion': 'sikkerheit-adale-win025-request-preparation-v1', 'organizationId': ORG,
        'method': 'POST', 'path': '/api/v1/organizations/' + ORG + '/policy-revisions', 'ifMatch': '"1"',
        'contentType': 'application/json', 'authentication': 'existing Admin session plus in-memory X-CSRF-Token; never export cookies/tokens',
        'expectedResponseStatus': 201, 'expectedResponseEtag': '"2"', 'expectedResponseVersion': 2,
        'currentVersionAndCanonicalConfigurationMustBeRecheckedImmediatelyBeforePost': True,
        'expectedCurrentConfigurationSha256': digest(before), 'expectedNewConfigurationSha256': digest(proposed),
        'bodySha256': sha(body), 'bodyFile': str(Path(output).resolve()), 'bodyBytes': len(body),
        'humanApprovalFileSha256': sha(human_bytes), 'compatibleServerAcceptanceRequiredBeforeApply': True,
        'orgWideImpactAlreadyApproved': True, 'companyPolicy4MustRemainUnchanged': True,
        'appliedByThisTool': False, 'automaticRetryAllowed': False}
    write_new(Path(str(output) + '.request.json'), (json.dumps(metadata, indent=2) + '\n').encode())
    return metadata


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('before','proposed','preview','human-approval','output'):p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args();print(json.dumps(prepare(a.before,a.proposed,a.preview,a.human_approval,a.output)))
