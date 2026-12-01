import type { PolicyConfiguration } from '../../api/types';
import { Button, Dialog, ErrorMessage, Notice } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { formatDateTime } from '../../lib/format';
import { policyChanges } from '../../lib/policy-changes';
import { PolicyImpactPreview } from './PolicyImpactPreview';

const labels: Record<string, string> = {
  activeCheckIds: 'checks', collectionHourLocal: 'collectionHour', excludedUserIds: 'excludedUsers',
  minGlobalAdmins: 'minAdmins', maxGlobalAdmins: 'maxAdmins', allowedPermissionGrantPolicies: 'allowedConsent',
  phoneMethodsAccepted: 'phoneAccepted', deviceAlternativeAccepted: 'deviceAlternative',
  phishingResistantRegistrationRequired: 'phishingResistantRegistration',
  trustedLocationsExclusionAccepted: 'trustedLocations', freshnessWindowHours: 'freshness', assessmentMode: 'mode',
  enabledReason: 'enabledReason',
};

/** The dictionary key that names a policy field in the review. */
export function policyFieldKey(name: string): string {
  if (name === 'activeCheckIds') return 'policy.changedChecks';
  return labels[name] ? `policy.${labels[name]}` : `policy.param.${name}`;
}

export function PolicyReview({ before, after, pending, error, onClose, onConfirm, title, help, confirmLabel, impact }: {
  before: PolicyConfiguration; after: PolicyConfiguration; pending: boolean; error: unknown;
  title?: string; help?: string; confirmLabel?: string;
  impact?: { organizationId: string; version: number };
  onClose: () => void; onConfirm: () => void;
}) {
  const { t } = useI18n();
  const changes = policyChanges(before, after);
  return <Dialog open wide title={title ?? t('policy.reviewTitle')} onClose={() => { if (!pending) onClose(); }}
    footer={<>
      <Button disabled={pending} onClick={onClose}>{t('common.cancel')}</Button>
      <Button variant="primary" busy={pending} disabled={changes.length === 0} onClick={onConfirm}>{confirmLabel ?? t('policy.applyChanges')}</Button>
    </>}>
    <ErrorMessage error={error} />
    <Notice>{changes.length === 0 ? t('policy.noChanges') : help ?? t('policy.reviewHelp')}</Notice>
    <PolicyChangesTable before={before} after={after} />
    {impact && <PolicyImpactPreview {...impact} configuration={after} />}
  </Dialog>;
}

export function PolicyChangesTable({ before, after }: { before: PolicyConfiguration; after: PolicyConfiguration }) {
  const { t, locale } = useI18n();
  const changes = policyChanges(before, after);
  function field(name: string) {
    const key = policyFieldKey(name);
    const text = t(key);
    return text === key ? name : text;
  }
  function label(path: string[]) {
    const name = path.at(-1)!;
    if (name === 'activeCheckIds') return field(name);
    if (path.length === 2 && path[0] === 'checks') return `${t(`check.${name}`)} (${name}) — ${t('policy.active')}`;
    return path[0] === 'checks' ? `${t(`check.${path[1]}`)} (${path[1]}) — ${field(name)}` : field(name);
  }
  /** A list item that is an object, in words: a rule for unwanted software, an agreed backup, or its fields. */
  function entry(item: Record<string, unknown>, name: string | undefined): string {
    if (name === 'rules' && typeof item.name === 'string') {
      const severity = typeof item.severity === 'string' ? t(`severity.${item.severity}`) : t('common.unknown');
      return typeof item.publisher === 'string' && item.publisher
        ? t('policy.ruleItem', { name: item.name, publisher: item.publisher, severity })
        : t('policy.ruleItemAny', { name: item.name, severity });
    }
    if (name === 'declaredWorkloads' && typeof item.id === 'string') {
      const immutable = item.immutable === true ? 'policy.workloadImmutable' : item.immutable === false ? 'policy.workloadMutable' : 'policy.workloadImmutableUnknown';
      return t('policy.workloadItem', { id: item.id, days: typeof item.retentionDays === 'number' ? item.retentionDays : '–', immutable: t(immutable) });
    }
    return Object.entries(item).map(([key, inner]) => `${field(key)}: ${value(inner, key)}`).join('; ');
  }
  function value(item: unknown, name?: string): string {
    if (typeof item === 'boolean') return t(item ? 'common.yes' : 'common.no');
    if (item === null || item === undefined || (Array.isArray(item) && item.length === 0)) return t('common.none');
    if (Array.isArray(item)) return item.map((inner) => value(inner, name)).join(name === 'rules' || name === 'declaredWorkloads' ? '; ' : ', ');
    if (name === 'requiredProfiles' && typeof item === 'string') {
      const profile = t(`policy.profile.${item}`);
      return profile === `policy.profile.${item}` ? item : profile;
    }
    if (typeof item === 'object' && 'revision' in item && 'products' in item && Array.isArray(item.products)) {
      const summary = t('security.catalogSummary', { revision: String(item.revision), count: item.products.length,
        published: formatDateTime('publishedAt' in item && typeof item.publishedAt === 'string' ? item.publishedAt : null, locale) });
      const kev = 'kev' in item ? item.kev : null;
      if (kev && typeof kev === 'object' && 'entries' in kev && Array.isArray(kev.entries)
          && 'catalogVersion' in kev && typeof kev.catalogVersion === 'string' && 'dateReleased' in kev
          && typeof kev.dateReleased === 'string' && 'retrievedAt' in kev && typeof kev.retrievedAt === 'string'
          && 'sha256' in kev && typeof kev.sha256 === 'string')
        return `${summary}. ${t('security.kevSummary', { revision: kev.catalogVersion, count: kev.entries.length,
          released: formatDateTime(kev.dateReleased, locale), retrieved: formatDateTime(kev.retrievedAt, locale), sha256: kev.sha256 })}`;
      return summary;
    }
    if (typeof item === 'object') return entry(item as Record<string, unknown>, name);
    if (item === 'assessed' || item === 'informational') return t(item === 'assessed' ? 'policy.modeAssessed' : 'policy.modeInformational');
    return String(item);
  }
  function display(item: unknown, path: string[], opposite: unknown, side: 'before' | 'after') {
    if (path.length === 2 && path[0] === 'checks') return t(item === undefined ? 'common.no' : 'common.yes');
    if (path.at(-1) === 'activeCheckIds' && Array.isArray(item) && Array.isArray(opposite)) {
      const changed = item.filter((id): id is string => typeof id === 'string' && !opposite.includes(id));
      return `${t(side === 'before' ? 'policy.deactivatedChecks' : 'policy.activatedChecks')}: ${changed.length
        ? changed.map(id => `${t(`check.${id}`)} (${id})`).join(', ') : t('common.none')}`;
    }
    // Lists of ids (roles, editions, users): what was removed and what was added, as exact identifiers.
    if (path.at(-1)?.endsWith('Ids') && Array.isArray(item) && Array.isArray(opposite)) {
      const changed = item.filter((id) => !opposite.includes(id));
      return <>{t(side === 'before' ? 'policy.removedIds' : 'policy.addedIds')}: {changed.length
        ? <code>{value(changed, path.at(-1))}</code> : t('common.none')}</>;
    }
    return path.at(-1)?.endsWith('Ids') ? <code>{value(item, path.at(-1))}</code> : value(item, path.at(-1));
  }
  return changes.length > 0 ? <div className="table-wrap policy-review"><table className="table compact">
      <thead><tr><th scope="col">{t('policy.changedSetting')}</th><th scope="col">{t('policy.before')}</th><th scope="col">{t('policy.after')}</th></tr></thead>
      <tbody>{changes.map((change) => <tr key={change.path.join('.')}>
        <th scope="row">{label(change.path)}</th><td className="wrap" data-label={t('policy.before')}>{display(change.before, change.path, change.after, 'before')}</td><td className="wrap" data-label={t('policy.after')}>{display(change.after, change.path, change.before, 'after')}</td>
      </tr>)}</tbody>
    </table></div> : null;
}
