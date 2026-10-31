"""Optional Atera provenance on existing Device, independent of signed agent facts and assessment."""


def extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean):
    schemas['AteraPatch'] = obj({k: nullable(string(512, 0)) for k in ('name', 'class', 'kbId', 'status')})
    schemas['AteraPatchInventory'] = obj({
        'availableAt': nullable(time), 'available': nullable(array(ref('AteraPatch'), 2000)),
        'installedAt': nullable(time), 'installedCount': nullable(integer(0)),
        'installedSha256': nullable(string(64, 64, pattern='^[0-9a-f]{64}$'))})
    schemas['AteraInventoryDevice'] = obj({
        'deviceId': uuid, 'agentId': integer(1), 'customerId': integer(1), 'deviceGuid': uuid,
        'status': enum('imported', 'partial', 'failed', 'stale'), 'errorCode': nullable(string(80)),
        'importedAt': time, 'name': nullable(string(512, 0)), 'operatingSystem': nullable(string(512, 0)),
        'online': nullable(boolean), 'lastSeenAt': nullable(time),
        'patches': nullable(schemas['AteraPatchInventory'])})
    schemas['Device']['properties']['atera'] = {
        **nullable(schemas['AteraInventoryDevice']),
        'description': 'Необязательный read-only импорт по проверенной ID-связи. imported означает получение '
            'данных, не безопасность. null/старое время/ошибка не означают отсутствие обновлений. '
            'Внешние сведения не заменяют подписанные факты агента.'}
    from contract_device_review import extend as device_review
    device_review(schemas, obj, array, integer, string, enum, nullable, time, uuid, boolean)
