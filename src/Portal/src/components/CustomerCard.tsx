import { Fragment } from 'react';
import { Link } from 'react-router';
import type { OrganizationOverview } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { formatDateTime, formatPercent } from '../lib/format';
import type { CustomerState } from '../lib/overview';
import { Icon, type IconName } from './Icon';

const tone: Record<CustomerState, string> = { critical: 'bad', warning: 'warn', gap: 'neutral', ok: 'neutral' };
const icon: Record<CustomerState, IconName> = { critical: 'critical', warning: 'warning', gap: 'unknown', ok: 'info' };

/** The state of a customer in words with its mark, never colour alone. */
export function CustomerStateBadge({ state }: { state: CustomerState }) {
  const { t } = useI18n();
  return <span className={`badge badge-${tone[state]} badge-icon`}><Icon name={icon[state]} />{t(`overview.state.${state}`)}</span>;
}

/**
 * A customer in the grid. When it opens, the card becomes the header of the customer page: the clicked card carries
 * the shared View Transition name (data-hero) at the moment the transition starts.
 */
export function CustomerCard({ item, state, hero, onOpen }: {
  item: OrganizationOverview;
  state: CustomerState;
  hero: boolean;
  onOpen: (id: string) => void;
}) {
  const { t, locale } = useI18n();
  const { organization, openCritical, openWarning, coverageAt, activeDevices, lastCollectedAt, m365Status } = item;
  const active = organization.status === 'active';
  return (
    <Link to={`/organizations/${encodeURIComponent(organization.id)}`} viewTransition className={`customer-card customer-card-${active ? state : 'inactive'}`}
      data-hero={hero ? '' : undefined} onClick={() => onOpen(organization.id)}>
      <span className="cc-top">
        <span className="cc-name">{organization.name}</span>
        {active ? <CustomerStateBadge state={state} /> : <span className="badge badge-neutral">{t(`orgStatus.${organization.status}`)}</span>}
      </span>
      {active ? <>
        {openCritical + openWarning > 0 && <span className="cc-counts">
          {t('orgs.counts', { critical: openCritical, warning: openWarning })}
        </span>}
        <span className="cc-coverage">
          <meter className="cc-meter" min={0} max={1} low={0.8} high={0.95} optimum={1} value={coverageAt ?? 0} aria-hidden="true" />
          <span>{t('orgs.coverageLine', { coverage: formatPercent(coverageAt, locale, t('common.noData')) })}</span>
        </span>
        {/* Each part stays whole; the «·» keeps to the part before it, so a line never starts with it. */}
        <span className="cc-meta">
          {[
            t(`connection.status.${m365Status}`),
            lastCollectedAt ? t('overview.lastCollected', { time: formatDateTime(lastCollectedAt, locale) }) : t('overview.neverCollected'),
            t('orgs.devices', { count: activeDevices }),
          ].map((part, index) => (
            <Fragment key={part}>{index > 0 && '\u00a0· '}<span className="cc-meta-part">{part}</span></Fragment>
          ))}
        </span>
      </> : <span className="cc-meta">{t('orgs.monitoringStopped')}</span>}
    </Link>
  );
}
