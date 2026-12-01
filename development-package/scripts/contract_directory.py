"""Active Directory hygiene (SYS-011, SYS-012): a collector on a domain controller uploads with the organization upload key."""
CHECKS = [('SYS-011', 'stale_directory_accounts', 'P1', 'informational', 'server', 'organization'),
          ('SYS-012', 'domain_admin_count', 'P1', 'informational', 'server', 'organization')]
IDS = [row[0] for row in CHECKS]
MAX_ACCOUNTS = 5000
MAX_BODY_BYTES = 2097152
DOMAIN = r'^[a-z0-9.-]{1,253}$'


def extend(schemas, obj, array, integer, string, enum, nullable, ref, time, uuid, boolean, safe_text):
    account = {'id': uuid, 'name': safe_text(256), 'enabled': boolean, 'lastLogonAt': nullable(time), 'createdAt': nullable(time)}
    schemas['DirectoryUser'] = obj({**account, 'privileged': boolean, 'passwordNeverExpires': nullable(boolean)})
    schemas['DirectoryComputer'] = obj({**account, 'operatingSystem': nullable(safe_text(120))})
    schemas['DirectoryEvidenceDocument'] = {**obj({
        'schemaVersion': {'type': 'string', 'const': 'directory-evidence-v1'}, 'organizationId': uuid,
        'domain': string(253, pattern=DOMAIN), 'observedAt': time, 'complete': boolean,
        'users': array(ref('DirectoryUser'), MAX_ACCOUNTS), 'computers': array(ref('DirectoryComputer'), MAX_ACCOUNTS)}),
        'description': 'Учётные записи пользователей и компьютеров одного домена (tools/assurance/Collect-DirectoryEvidence.ps1 '
                       'на контроллере домена). lastLogonAt — lastLogonTimestamp (реплицируется с задержкой до 14 суток); '
                       'privileged — прямое или вложенное членство в Domain Admins, Enterprise Admins или Administrators '
                       'домена. Пароли, хэши, группы и атрибуты сверх перечисленных не передаются.'}
    schemas['DirectoryAccount'] = {**obj({'id': uuid, 'kind': enum('user', 'computer'), 'domain': string(253, pattern=DOMAIN),
        'name': safe_text(256), 'enabled': boolean, 'lastLogonAt': nullable(time), 'createdAt': nullable(time),
        'privileged': boolean, 'stale': boolean, 'operatingSystem': nullable(safe_text(120))}),
        'description': 'stale — включённая учётная запись без входа дольше inactiveDays SYS-011 (созданная позже этого срока '
                       'и ещё без входа не считается).'}
    schemas['DirectorySource'] = obj({'keyId': uuid, 'keyLabel': safe_text(120), 'domain': string(253, pattern=DOMAIN),
                                      'observedAt': time, 'complete': boolean, 'users': integer(0), 'computers': integer(0)})
    schemas['DirectoryAccountList'] = obj({'inactiveDays': integer(30, maximum=365), 'sources': array(ref('DirectorySource'), 20),
                                           'items': array(ref('DirectoryAccount'), 2 * MAX_ACCOUNTS * 20)})


def evidence(obj, integer, boolean, nullable, enum, array, time):
    row = obj({'kind': enum('user', 'computer'), 'enabled': boolean, 'lastLogonAt': nullable(time),
               'createdAt': nullable(time), 'privileged': boolean})
    shape = {**obj({'observedAt': time, 'complete': boolean, 'domains': integer(0, maximum=20),
                    'accounts': array(row, 2 * MAX_ACCOUNTS * 20)}),
             'description': 'Без имён и идентификаторов: только вид, состояние и даты учётных записей (04, «Данные каталога AD»).'}
    return {'SYS-011': shape, 'SYS-012': shape}


def parameters(obj, integer, boolean):
    age = integer(1, maximum=720, default=48)
    return {
        'SYS-011': obj({'maxSnapshotAgeHours': age, 'inactiveDays': integer(30, maximum=365, default=90),
                        'includeComputers': {**boolean, 'default': True},
                        'maxStaleAccounts': integer(0, maximum=1000, default=0)}),
        'SYS-012': obj({'maxSnapshotAgeHours': age, 'maxDomainAdmins': integer(1, maximum=50, default=4)}),
    }


def paths(operation, org_path, agent_path, org, work_roles):
    return {
        agent_path + '/directory-evidence': {'post': operation(
            'uploadDirectoryEvidence', 'Загрузка учётных записей AD ключом организации', 'P2', 'agent_bootstrap', 204,
            request='DirectoryEvidenceDocument', security=[{'BackupUploadKey': []}], description=(
                f'Тот же ключ загрузки организации, что и для бэкапа. Тело больше {MAX_BODY_BYTES} байт — 413. Неизвестный, '
                'отозванный ключ или ключ неактивной организации — 401 upload_key_invalid; organizationId другой '
                'организации — 422 validation_failed. Хранится последний документ ключа и домена; более старый observedAt '
                'его не заменяет (05, «Данные каталога AD»).'))},
        org_path + '/directory-accounts': {'get': operation(
            'listDirectoryAccounts', 'Учётные записи AD с именами для техника', 'P1', 'portal', 200, 'DirectoryAccountList',
            roles=work_roles, parameters=org, description=(
                'Только Admin и Technician: имена учётных записей не показываются роли Reader и не попадают в отчёт '
                'клиенту, где остаются только количества. Каждое чтение пишется в аудит.'))},
    }
