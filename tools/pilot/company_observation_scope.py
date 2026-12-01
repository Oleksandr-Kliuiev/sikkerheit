"""Company pilot monitoring must remain scoped when another client organization is added."""


def scope_company_sql(sql, organization_id):
    from uuid import UUID
    identifier = str(UUID(organization_id))
    tables = ['organization', 'policy_revision', 'tenant_connection', 'subject', 'collection_run',
              'job', 'report', 'assessment', 'observation', 'finding']
    ctes = []
    for table in tables:
        column = 'id' if table == 'organization' else 'organization_id'
        predicate = column + "='" + identifier + "'"
        if table == 'job': predicate += ' or organization_id is null'  # Keep platform maintenance failures visible.
        ctes.append(table + " as (select * from public." + table + " where " + predicate + ')')
    marker = 'select json_build_object('
    if sql.count(marker) < 1: raise ValueError('Expected monitoring JSON SELECT')
    prefix, marker, suffix = sql.partition(marker)
    return prefix + 'with ' + ','.join(ctes) + '\n' + marker + suffix
