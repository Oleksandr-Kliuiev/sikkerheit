"""Composition of API components; individual schema families remain in their owner modules."""

PAGED = ['OrganizationOverview', 'StaffUser', 'PolicyRevision', 'AuditEvent', 'CollectionRun', 'Assessment',
         'Finding', 'FindingEvent', 'Report', 'EnrollmentKeySummary', 'Device', 'WindowsRelease']


def api_schemas(observation, batch):
    from contract_schemas import (obj, string, integer, enum, array, nullable, ref, policy_configuration,
                                  _agent_schemas, _portal_schemas, PROBLEM_CODES, VERSION, UUID, TIME,
                                  TIME_UTC, BOOL, ASSURANCE_EVIDENCE, SERVER_EVIDENCE, safe_text, number)
    import contract_assurance
    import contract_advanced
    import contract_portal_overview
    schemas = {
        'ScanBatch': batch, 'Observation': observation,
        'Problem': obj({'type': string(500), 'title': string(200), 'status': integer(400, maximum=599),
                        'code': enum(*[code for code, _, _ in PROBLEM_CODES]), 'correlationId': string(100),
                        'detail': string(1000), 'instance': string(500), 'minimumAgentVersion': VERSION},
                       ['type', 'title', 'status', 'code', 'correlationId']),
        **_agent_schemas(), **_portal_schemas(),
    }
    # Optional for consumers of older responses. Reasons are bound to the evaluation, never to today's policy.
    schemas['OrganizationOverview']['properties']['lastCollectionState'] = nullable(enum('completed', 'partial', 'failed'))
    schemas['OrganizationOverview']['properties']['lastCollectionAttemptAt'] = nullable(TIME)
    schemas['OrganizationOverview']['properties']['lastFullCollectionAt'] = nullable(TIME)
    schemas['AssessmentReason'] = obj({'code': string(64), 'subject': string(256),
                                       'actual': nullable(string(256)), 'required': nullable(string(256))})
    schemas['Assessment']['properties']['reasons'] = array(ref('AssessmentReason'), 10000)
    from contract_policy_templates import schemas as template_schemas
    schemas.update(template_schemas(policy_configuration(), obj, array, enum, integer, ref, string, nullable,
                                    safe_text, UUID, TIME, BOOL, [code for code, _, _ in PROBLEM_CODES]))
    schemas['AssuranceSnapshot'] = contract_assurance.input_schema(obj, string, UUID, TIME_UTC, nullable, ASSURANCE_EVIDENCE)
    schemas.update({cid.replace('-', '') + 'Evidence': value for cid, value in ASSURANCE_EVIDENCE.items()})
    schemas.update({cid.replace('-', '') + 'Evidence': value for cid, value in SERVER_EVIDENCE.items()})
    for entity in [*PAGED, 'PolicyTemplate']:
        schemas[entity + 'Page'] = obj({'items': array(ref(entity), 100), 'nextCursor': nullable(string(2048))})
    contract_advanced.extend(schemas, obj, array, integer, string, enum, nullable, ref, TIME, UUID, BOOL)
    contract_portal_overview.extend(schemas, obj, array, integer, number, string, enum, nullable, ref, TIME, BOOL)
    from contract_monthly_report import extend as monthly_reports
    monthly_reports(schemas)
    from contract_atera_inventory import extend as atera_inventory
    atera_inventory(schemas, obj, array, integer, string, enum, nullable, ref, TIME_UTC, UUID, BOOL)
    schemas['Finding']['properties']['ateraTicket'] = nullable(schemas['AteraFindingLink'])
    from contract_external_checks import extend as external_checks
    external_checks(schemas, obj, array, integer, string, enum, nullable, ref, TIME_UTC, UUID, BOOL)
    from contract_backup_upload import extend as backup_upload
    backup_upload(schemas, obj, array, integer, string, enum, nullable, ref, TIME_UTC, UUID, BOOL, safe_text)
    from contract_directory import extend as directory
    directory(schemas, obj, array, integer, string, enum, nullable, ref, TIME_UTC, UUID, BOOL, safe_text)
    from contract_revision import extend as revisions
    revisions(schemas, obj, array, integer, string, enum, nullable, ref, TIME_UTC, UUID, BOOL, safe_text)
    from contract_report_composition import extend as report_composition
    report_composition(schemas, obj, array, integer, string, enum, nullable, ref, TIME, UUID, BOOL, safe_text)
    return schemas
