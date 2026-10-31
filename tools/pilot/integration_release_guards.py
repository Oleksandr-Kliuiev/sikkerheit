"""Pure gates for a single reviewed test-server integration release; no external I/O."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import PurePosixPath
import re

PIN_SHA = 'bc1567d206cdfd9337e372174cb2818bf8c4306ad63d640a8ba481d8638b808c'
ENV_DELTA = {'ExternalChecks__Managed__Enabled': 'false', 'BrowserVersion__Enabled': 'false'}
SHA = re.compile(r'^[a-f0-9]{64}$')
IMAGE = re.compile(r'^sha256:[a-f0-9]{64}$')
IDENTIFIER = re.compile(r'^[a-z_][a-z0-9_]{0,62}$')


class GateError(ValueError):
    pass


def need(value, reason):
    if not value:
        raise GateError(reason)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=False).encode()).hexdigest()


def inventory(pin_bytes):
    need(hashlib.sha256(pin_bytes).hexdigest() == PIN_SHA, 'trusted_migration_pin_file_required')
    rows = json.loads(pin_bytes)['migrationInventory']
    need(len(rows) == 22, 'twenty_two_pinned_migrations_required')
    return rows


def migrations(actual, expected, *, prefix=False):
    need(isinstance(actual, list), 'migration_history_list_required')
    if prefix:
        need(13 <= len(actual) <= 22 and actual == expected[:len(actual)], 'exact_known_migration_prefix_required')
    else:
        need(actual == expected, 'exact_target_migrations_required')


def approval(value, action, now=None):
    need(value.get('schemaVersion') == 'sikkerheit-integration-server-approval-v1'
         and value.get('approved') is True and value.get('rootOperatorOnly') is True,
         'explicit_root_bound_approval_required')
    need(action in value.get('allowedActions', []) and action in ('preflight', 'stage', 'rehearse', 'deploy', 'emergency', 'final'),
         'operation_not_approved')
    need(re.fullmatch('[a-f0-9]{32}', value.get('nonce', '')) is not None, 'owned_nonce_required')
    expiry = datetime.fromisoformat(value['expiresAtUtc'].replace('Z', '+00:00'))
    need(expiry.tzinfo is not None and (now or datetime.now(timezone.utc)) < expiry, 'approval_expired')
    need(value.get('environmentDelta') == ENV_DELTA, 'only_reviewed_environment_delta_permitted')
    need(value.get('targetRoot') == '/srv/sikkerheit-test' and value.get('project') == 'sikkerheit-test',
         'exact_test_target_required')
    for key in ('identitySha256', 'baselineSha256', 'composeSha256', 'sourceDeltaReviewSha256'):
        need(SHA.fullmatch(value.get(key, '')) is not None, 'approval_file_pin_required_' + key)
    for key in ('previousImageId', 'candidateImageId'):
        need(IMAGE.fullmatch(value.get(key, '')) is not None, 'immutable_image_id_required')
    need(value['candidateImageId'] != value['previousImageId'], 'different_candidate_image_required')
    need(SHA.fullmatch(value.get('dbContainerId', '')) is not None, 'exact_database_container_id_required')
    need(value.get('allowOldImageRollback') is False and value.get('allowLiveDatabaseRestore') is False,
         'backward_image_or_live_restore_forbidden')


def source_delta(value, approved):
    need(value.get('schemaVersion') == 'sikkerheit-reviewed-source-delta-v1' and value.get('approved') is True
         and value.get('previousImageId') == approved['previousImageId']
         and value.get('candidateImageId') == approved['candidateImageId']
         and value.get('concurrentChangesPreserved') is True and value.get('dependenciesUnchanged') is True,
         'reviewed_source_delta_preserving_concurrent_work_required')
    for key in ('previousSourceManifestSha256', 'candidateSourceManifestSha256'):
        need(SHA.fullmatch(value.get(key, '')) is not None, 'source_manifest_identity_required')
    need(value.get('changedPaths') is not None and isinstance(value['changedPaths'], list)
         and len(value['changedPaths']) <= 2007, 'bounded_reviewed_source_delta_required')
    for path in value['changedPaths']:
        need(isinstance(path, str) and not PurePosixPath(path).is_absolute()
             and '..' not in PurePosixPath(path).parts and '\\' not in path, 'safe_source_delta_path_required')


def proposed_config(before, image):
    need(IMAGE.fullmatch(image) is not None, 'immutable_candidate_image_required')
    result = deepcopy(before)
    try:
        for name in ('app', 'migrate'):
            result['services'][name]['image'] = image
            env = result['services'][name]['environment']
            need(isinstance(env, dict), 'normalized_environment_map_required')
            env.update(ENV_DELTA)
    except (KeyError, TypeError) as error:
        raise GateError('complete_app_and_migrate_compose_required') from error
    return result


def compose_transition(before, after, approved, resolved):
    need(after == proposed_config(before, approved['candidateImageId']), 'compose_changes_exceed_explicit_scope')
    for name in ('app', 'migrate'):
        need(resolved.get(name) == {'reference': before['services'][name]['image'], 'id': approved['previousImageId']},
             'both_previous_compose_image_bindings_required')
    need(before['services']['app']['environment'].get('Jobs__Enabled') == 'true'
         and before['services']['app']['environment'].get('Jobs__SchedulerEnabled') == 'true'
         and before['services']['app']['environment'].get('Database__MigrateOnStart') == 'false',
         'existing_job_and_migration_mode_required')


def state_binding(state, expected, expected_migrations):
    need(state['image'] == expected['image'], 'running_image_drift')
    migrations(state['migrations'], expected_migrations, prefix=True)
    need(state['migrations'] == expected['migrations'], 'preflight_migration_drift')
    for key in ('appId', 'env', 'mounts', 'labels', 'neighbors', 'networks', 'protectedHashes', 'operator', 'companyPolicy'):
        need(state[key] == expected[key], 'preflight_state_drift_' + key)
    need(state.get('runningJobs') == 0, 'running_jobs_block_maintenance')


def preservation(before, after, *, operator=None):
    env = dict(row.split('=', 1) for row in before['env'])
    env.update(ENV_DELTA)
    need(sorted(k + '=' + v for k, v in env.items()) == after['env'], 'runtime_environment_drift')
    for key in ('mounts', 'neighbors', 'networks', 'protectedHashes', 'companyPolicy'):
        need(before[key] == after[key], 'protected_state_drift_' + key)
    need(after['operator'] == (operator or before['operator']), 'company_operator_or_cutoff_drift')


def preserved_rows(before, after):
    need(before == after, 'old_business_rows_changed')


def emergency_allowed(state, expected, candidate):
    migrations(state['migrations'], expected)
    need(state['image'] in (candidate, None), 'emergency_refuses_unreviewed_running_image')
    need(state.get('migrationOperationUnknown') is not True, 'unknown_migration_operation_requires_operator')
    return candidate
