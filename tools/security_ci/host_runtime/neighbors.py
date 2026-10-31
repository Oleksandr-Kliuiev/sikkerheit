"""Keep persistent neighbors strict; report independently owned Testcontainers lifecycle separately."""


def compare(before, after):
    current = {row['id']: row for row in after}
    changed = [row for row in before if current.get(row['id']) != row]
    known = [row['id'] for row in changed if row.get('testcontainers') is True]
    protected = [row['id'] for row in changed if row.get('testcontainers') is not True]
    added = [row['id'] for row in after if row['id'] not in {item['id'] for item in before}]
    return {'originalNeighborsUnchanged': not changed, 'protectedNeighborsUnchanged': not protected,
            'knownTestcontainersConcurrentChange': known, 'protectedNeighborChanges': protected,
            'foreignConcurrentActivity': bool(changed or added), 'foreignAddedCount': len(added),
            'beforeNeighborCount': len(before), 'afterNeighborCount': len(after)}
