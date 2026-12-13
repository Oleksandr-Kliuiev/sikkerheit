-- A queued scan can arrive after an upgrade. Existing rows have no reliable version.
alter table scan_batch add column agent_version text;

-- Look up the checks for a page of devices without reading unrelated observations.
create index observation_agent_batch_check on observation (organization_id, scan_batch_id, check_id)
    where source = 'agent';
