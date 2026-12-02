"""Pure gates for a single reviewed test-server integration release; no external I/O."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import PurePosixPath
import re

PIN_SHA = '4f1cddaddbf1d7165446b34ccbf0acba685578991ba8b01a720a61c952610cc7'
# Every pinned SQL is applied in order; the live server ran 29 of them before the 0030 install invitation drafts release.
MIGRATION_COUNT = 30
# The only old rows the pinned migrations change. 0026 deletes the jobs of the retired Teams digest; 0027 adds the built-in
# «Kjerne» template and its first revision. Everything else in every old table must stay byte-identical, so the comparison
# reads each of these tables without exactly these rows, before and after, on the copy and on the live database.
KJERNE_TEMPLATE_ID = 'ffffffff-0000-4000-8000-000000000001'
REVIEWED_ROW_CHANGES = {'job': "type <> 'teams_digest'",
                        'policy_template': "id <> '" + KJERNE_TEMPLATE_ID + "'",
                        'policy_template_revision': "template_id <> '" + KJERNE_TEMPLATE_ID + "'"}
# 2026-11-04: Assurance__Enabled evaluates the backup and directory uploads (SYS-005/006/011/012) hourly; with no
# Assurance__Customers it reads only organizations that have an upload key and makes no outside calls.
# 2026-11-08: the VPS is permanent, so the Atera import no longer has a stop date; an empty value overrides the 2026-11-01 overlay.
# 2026-12-01: the vendor version refresh is on (owner): it is the shared WIN-016 catalog for every client and reads only
# public Chrome and Edge version data.
ENV_DELTA = {'ExternalChecks__Managed__Enabled': 'false', 'BrowserVersion__Enabled': 'true', 'Assurance__Enabled': 'true',
             'AteraInventory__StopAt': ''}
# Set by the base image itself: a new .NET patch base changes them, to the candidate image's own values only.
IMAGE_RUNTIME_ENV = ('DOTNET_VERSION', 'ASPNET_VERSION')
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
    need(len(rows) == MIGRATION_COUNT, 'exact_pinned_migration_count_required')
    return rows


def migrations(actual, expected, *, prefix=False):
    need(isinstance(actual, list), 'migration_history_list_required')
    if prefix:
        need(13 <= len(actual) <= len(expected) and actual == expected[:len(actual)], 'exact_known_migration_prefix_required')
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
         and value.get('concurrentChangesPreserved') is True,
         'reviewed_source_delta_preserving_concurrent_work_required')
    # A dependency change (such as the 2026-11-04 runtime base 10.0.13 -> 10.0.14) is allowed only when each changed
    # file is named in the review with what changed.
    changes = value.get('reviewedDependencyChanges', [])
    need(isinstance(changes, list) and len(changes) <= 20 and all(
        isinstance(c, dict) and set(c) == {'path', 'change'} and isinstance(c['path'], str) and isinstance(c['change'], str)
        and 0 < len(c['change']) <= 200 for c in changes), 'reviewed_dependency_change_list_required')
    need((value.get('dependenciesUnchanged') is True and not changes)
         or (value.get('dependenciesUnchanged') is False and changes), 'dependency_changes_must_be_reviewed')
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


def own_containers(neighbors):
    """Only this service's own containers (database, db-material): other projects on the shared VPS restart on their own
    schedule and are not ours to hold still (owner decision 2026-12-01, two false stops on 11-30 and 12-01)."""
    return {name: value for name, value in (neighbors or {}).items() if name.startswith('/sikkerheit-test')}


def own_networks(networks):
    """Every network's settings, but on another project's network only this service's containers: those projects start
    short-lived containers on their own networks (atlas-api-run-* every two minutes), which stopped the deploy of
    2026-12-01g for nothing. Our own networks keep every attached container, the shared proxy included."""
    out = []
    for network in networks or []:
        network = dict(network)
        if not str(network.get('Name', '')).startswith('sikkerheit-test'):
            network['Containers'] = {key: item for key, item in (network.get('Containers') or {}).items()
                                     if str(item.get('Name', '')).startswith('sikkerheit-test')}
        out.append(network)
    return out


def state_binding(state, expected, expected_migrations):
    need(state['image'] == expected['image'], 'running_image_drift')
    migrations(state['migrations'], expected_migrations, prefix=True)
    need(state['migrations'] == expected['migrations'], 'preflight_migration_drift')
    for key in ('appId', 'env', 'mounts', 'labels', 'protectedHashes', 'operator', 'companyPolicy'):
        need(state[key] == expected[key], 'preflight_state_drift_' + key)
    need(own_networks(state['networks']) == own_networks(expected['networks']), 'preflight_state_drift_networks')
    need(own_containers(state['neighbors']) == own_containers(expected['neighbors']), 'preflight_state_drift_neighbors')
    need(state.get('runningJobs') == 0, 'running_jobs_block_maintenance')


def preservation(before, after, *, operator=None, image_env=None):
    env = dict(row.split('=', 1) for row in before['env'])
    env.update(ENV_DELTA)
    env.update({key: image_env[key] for key in IMAGE_RUNTIME_ENV if key in (image_env or {})})
    need(sorted(k + '=' + v for k, v in env.items()) == after['env'], 'runtime_environment_drift')
    # Client policies are not compared after the deploy: the new service may bring them to its standard on its own.
    for key in ('mounts', 'protectedHashes'):
        need(before[key] == after[key], 'protected_state_drift_' + key)
    need(own_networks(before['networks']) == own_networks(after['networks']), 'protected_state_drift_networks')
    need(own_containers(before['neighbors']) == own_containers(after['neighbors']), 'protected_state_drift_neighbors')
    need(after['operator'] == (operator or before['operator']), 'company_operator_or_cutoff_drift')


def preserved_rows(before, after):
    need(before == after, 'old_business_rows_changed')


def emergency_allowed(state, expected, candidate):
    migrations(state['migrations'], expected)
    need(state['image'] in (candidate, None), 'emergency_refuses_unreviewed_running_image')
    need(state.get('migrationOperationUnknown') is not True, 'unknown_migration_operation_requires_operator')
    return candidate
