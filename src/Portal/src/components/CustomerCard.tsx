import { Fragment } from 'react';
import { Link } from 'react-router';
import type { OrganizationOverview } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { formatDateTime } from '../lib/format';
import { sourcesOf, staleDevices, type CustomerState } from '../lib/overview';
import { Icon, type IconName } from './Icon';

const tone: Record<CustomerState, string> = { critical: 'bad', warning: 'warn', gap: 'neutral', setup: 'neutral', ok: 'neutral' };
const icon: Record<CustomerState, IconName> = { critical: 'critical', warning: 'warning', gap: 'unknown', setup: 'plug', ok: 'info' };
const platformNames: Record<string, string> = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };

/** Parts of one line that each stay whole; the «·» keeps to the part before it, so a line never starts with it. */
function Parts({ parts }: { parts: string[] }) {
  return parts.map((part, index) => (
    <Fragment key={part}>{index > 0 && '\u00a0· '}<span className="cc-meta-part">{part}</span></Fragment>
  ));
}

/** The sources the customer is monitored by, one line each: Microsoft 365 from the consent on, PCs with an agent. */
export function CustomerSources({ item }: { item: OrganizationOverview }) {
  const { t, locale } = useI18n();
  const sources = sourcesOf(item);
  if (!sources.m365 && !sources.devices) {
    return <span className="cc-source"><Icon name="plug" /><span>{t('orgs.sourceNone')}</span></span>;
  }
  return <>
    {sources.m365 && <span className="cc-source"><Icon name="cloud" /><span><Parts parts={[
      t('orgs.sourceM365', { status: t(`connection.status.${item.m365Status}`) }),
      item.lastCollectedAt ? t('overview.lastCollected', { time: formatDateTime(item.lastCollectedAt, locale) }) : t('overview.neverCollected'),
    ]} /></span></span>}
    {/* A silent PC is named as the problem in the warning tone, never as «4 of 5 fine». */}
    {sources.devices && <span className={`cc-source${staleDevices(item) > 0 ? ' cc-source-warn' : ''}`}><Icon name="laptop" /><span><Parts parts={[
      staleDevices(item) > 0
        ? t('overview.issue.devices_stale', { stale: staleDevices(item), devices: item.activeDevices })
        : t('orgs.sourceDevices', { fresh: item.freshDevices, count: item.activeDevices }),
      item.devicePlatforms.map((platform) => platformNames[platform] ?? platform).join(', '),
    ]} /></span></span>}
  </>;
}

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
  const { organization, openCritical, openWarning, coverageAt, freshPairs, requiredPairs } = item;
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
          <span>{requiredPairs > 0
            ? t('orgs.coverageLine', { fresh: freshPairs.toLocaleString(locale), required: requiredPairs.toLocaleString(locale) })
            : t('orgs.coverageNone')}</span>
        </span>
        <span className="cc-meta cc-sources"><CustomerSources item={item} /></span>
      </> : <span className="cc-meta">{t('orgs.monitoringStopped')}</span>}
    </Link>
  );
}
