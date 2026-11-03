"""Backup evidence uploaded by a collector script with an organization upload key; read by SYS-005/SYS-006 (0.3.3)."""
REFERENCE = r'^[A-Za-z0-9_.:-]{1,120}$'
UPLOAD_KEY_PATTERN = r'^sikb_[A-Za-z0-9_-]{43}$'
MAX_ACTIVE_KEYS = 20
MAX_BODY_BYTES = 262144
SECURITY = {'BackupUploadKey': {
    'type': 'apiKey', 'in': 'header', 'name': 'Authorization',
    'description': 'BackupUpload <key>: ключ загрузки доказательств бэкапа одной организации; хранится только SHA-256, '
                   'не даёт регистрации агента и других операций (04, «Ключ загрузки доказательств бэкапа»).'}}


def extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean, safe_text):
    reference = string(120, pattern=REFERENCE)
    schemas['BackupEvidenceWorkload'] = obj({
        'id': reference, 'lastSuccessAt': nullable(time), 'lastAttemptAt': nullable(time),
        'lastAttemptStatus': enum('success', 'failed', 'running', 'unknown'),
        'retentionDays': nullable(integer(0, maximum=36500)), 'immutable': nullable(boolean),
        'lastRestoreTestAt': nullable(time), 'lastRestoreTestResult': enum('success', 'failed', 'unknown')})
    schemas['BackupEvidenceDocument'] = {**obj({
        'schemaVersion': {'type': 'string', 'const': 'backup-evidence-v1'}, 'organizationId': uuid,
        'provider': reference, 'observedAt': time, 'complete': boolean,
        'workloads': array(ref('BackupEvidenceWorkload'), 2000)}),
        'description': 'Результаты заданий бэкапа одного источника (tools/assurance/Collect-BackupEvidence.ps1 или '
                       'адаптер провайдера). organizationId должен совпасть с организацией ключа. Пути, имена файлов, '
                       'пользователей и тексты событий не передаются.'}
    schemas['BackupUploadKeyCreate'] = obj({'label': safe_text(120)})
    schemas['BackupUploadKey'] = obj({'id': uuid, 'uploadKey': {**string(48, 48, pattern=UPLOAD_KEY_PATTERN),
                                      'description': 'Секрет; показывается один раз, хранится только SHA-256.'},
                                      'label': safe_text(120), 'createdAt': time})
    schemas['BackupUploadKeySummary'] = obj({
        'id': uuid, 'label': safe_text(120), 'keyPrefix': string(9, 9, pattern=r'^sikb_[A-Za-z0-9_-]{4}$'),
        'createdAt': time, 'createdBy': uuid, 'revokedAt': nullable(time), 'lastUsedAt': nullable(time),
        'lastObservedAt': nullable(time), 'workloads': integer(0)})
    schemas['BackupUploadKeySummaryPage'] = obj({'items': array(ref('BackupUploadKeySummary'), 100),
                                                 'nextCursor': nullable(string(2048))})
    status = enum('success', 'failed', 'running', 'unknown')
    schemas['BackupWorkload'] = {**obj({
        'id': reference, 'keyId': uuid, 'keyLabel': safe_text(120), 'observedAt': time, 'complete': boolean,
        'lastAttemptAt': nullable(time), 'lastAttemptStatus': status, 'lastSuccessAt': nullable(time),
        'lastRestoreTestAt': nullable(time), 'lastRestoreTestResult': enum('success', 'failed', 'unknown')}),
        'description': 'Задание из последнего документа активного ключа загрузки; restore-тест — последний записанный '
                       'техником для этого задания. Не оценка: SYS-005/SYS-006 учитывают ещё ожидаемые задания и сроки.'}
    schemas['BackupWorkloadList'] = obj({'items': array(ref('BackupWorkload'), 2000)})
    schemas['BackupRestoreTestCreate'] = obj({
        'workloadIds': array(reference, 50, 1, unique=True), 'testedAt': time, 'result': enum('success', 'failed'),
        'note': nullable(safe_text(1000))})
    schemas['BackupRestoreTest'] = obj({
        'id': uuid, 'workloadIds': array(reference, 50, 1, unique=True), 'testedAt': time,
        'result': enum('success', 'failed'), 'note': nullable(safe_text(1000)), 'recordedBy': uuid, 'recordedAt': time})


def paths(operation, org_path, agent_path, org, page, pathparam, admin_roles, read_roles=None, work_roles=None):
    return {
        org_path + '/backup-workloads': {'get': operation(
            'listBackupWorkloads', 'Задания бэкапа из загруженных документов', 'P1', 'portal', 200, 'BackupWorkloadList',
            roles=read_roles, parameters=org)},
        org_path + '/backup-restore-tests': {'post': operation(
            'createBackupRestoreTest', 'Запись restore-теста техником', 'P1', 'portal_mutation', 201, 'BackupRestoreTest',
            'BackupRestoreTestCreate', work_roles, org, description=(
                'testedAt не позже текущего времени и не раньше 3650 суток. Последняя запись по заданию — источник '
                'lastRestoreTestAt/lastRestoreTestResult для SYS-006, если источник бэкапа их не сообщает. Запись не '
                'меняется и не удаляется, кроме удаления данных организации.'))},
        agent_path + '/backup-evidence': {'post': operation(
            'uploadBackupEvidence', 'Загрузка результатов заданий бэкапа ключом организации', 'P2', 'agent_bootstrap',
            204, request='BackupEvidenceDocument', security=[{'BackupUploadKey': []}], description=(
                f'Тело больше {MAX_BODY_BYTES} байт — 413. Неизвестный, отозванный ключ или ключ неактивной '
                'организации — 401 upload_key_invalid; organizationId другой организации — 422 validation_failed. '
                'Сохраняется последний документ ключа; SYS-005/SYS-006 читают объединение последних документов '
                'активных ключей (05, «Загрузка доказательств бэкапа»).'))},
        org_path + '/backup-upload-keys': {
            'post': operation('createBackupUploadKey', 'Ключ загрузки доказательств бэкапа', 'P1', 'portal_mutation', 201,
                              'BackupUploadKey', 'BackupUploadKeyCreate', admin_roles, org, description=(
                                  f'Не больше {MAX_ACTIVE_KEYS} активных ключей; обычно один на сервер с бэкапом.')),
            'get': operation('listBackupUploadKeys', 'Ключи загрузки без секрета', 'P1', 'portal', 200,
                             'BackupUploadKeySummaryPage', roles=admin_roles, parameters=org + page)},
        org_path + '/backup-upload-keys/{keyId}/revoke': {'post': operation(
            'revokeBackupUploadKey', 'Отзыв ключа загрузки', 'P1', 'portal_mutation', 204, roles=admin_roles,
            parameters=org + [pathparam('keyId')], description=(
                'Документ отозванного ключа перестаёт участвовать в SYS-005/SYS-006 со следующего цикла.'))},
    }
