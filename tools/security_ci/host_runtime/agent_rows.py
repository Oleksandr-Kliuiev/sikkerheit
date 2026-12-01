"""Independent DB assertions for the synthetic session-bound Windows batch and duplicate retry."""
import json
import re
import uuid

from resources import require


def verify(lab, pg, org, agent):
    require(agent.get('performed') is True and agent.get('syntheticAgent') is True
            and agent.get('nativeWindowsCollector') is False and agent['organizationId'] == org,
            'synthetic_agent_proof_binding_failed')
    device = str(uuid.UUID(agent['deviceId'])); scan = str(uuid.UUID(agent['scanId'])); org = str(uuid.UUID(org))
    require(re.fullmatch('[a-f0-9]{64}', agent['batchSha256']) is not None, 'synthetic_batch_digest_required')
    sql = """select json_build_object(
      'deviceRows',(select count(*) from device where organization_id='{org}' and id='{device}' and platform='windows'),
      'batchRows',(select count(*) from scan_batch where organization_id='{org}' and device_id='{device}' and scan_id='{scan}'),
      'fullBatch',(select is_full from scan_batch where organization_id='{org}' and device_id='{device}' and scan_id='{scan}'),
      'batchSha256',(select payload_hash from scan_batch where organization_id='{org}' and device_id='{device}' and scan_id='{scan}'),
      'sequence',(select sequence from scan_batch where organization_id='{org}' and device_id='{device}' and scan_id='{scan}'),
      'observations',(select count(*) from observation o join scan_batch b on (b.organization_id,b.id)=(o.organization_id,o.scan_batch_id)
        where b.organization_id='{org}' and b.device_id='{device}' and b.scan_id='{scan}'),
      'collectedCheckIds',(select json_agg(x.check_id) from (select o.check_id from observation o join scan_batch b
        on (b.organization_id,b.id)=(o.organization_id,o.scan_batch_id) where b.organization_id='{org}' and b.scan_id='{scan}'
        and o.collection_status='collected' order by o.check_id)x),
      'unavailableCheckIds',(select json_agg(x.check_id) from (select o.check_id from observation o join scan_batch b
        on (b.organization_id,b.id)=(o.organization_id,o.scan_batch_id) where b.organization_id='{org}' and b.scan_id='{scan}'
        and o.collection_status='unavailable' order by o.check_id)x));""".format(org=org, device=device, scan=scan)
    value = json.loads(lab.psql(pg, sql))
    require(value['deviceRows'] == 1 and value['batchRows'] == 1 and value['fullBatch'] is True
            and value['batchSha256'] == agent['batchSha256'] and value['sequence'] == agent['sequence']
            and value['observations'] == agent['observations']
            and (value['collectedCheckIds'] or []) == sorted(agent['collectedCheckIds'])
            and (value['unavailableCheckIds'] or []) == sorted(agent['unavailableCheckIds']),
            'synthetic_intake_or_duplicate_db_assertion_failed')
    return value
