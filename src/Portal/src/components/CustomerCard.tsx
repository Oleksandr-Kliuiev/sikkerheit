import { rowCountText } from '../lib/finding-groups';
import { Fragment } from 'react';
import { Link } from 'react-router';
import type { OrganizationOverview } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { dot, formatDateTime } from '../lib/format';
import { sourcesOf, staleDevices, type CustomerState } from '../lib/overview';
import { CustomerMark } from './CustomerMark';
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
export function CustomerSources({ item, linked = false }: { item: OrganizationOverview; linked?: boolean }) {
  const { t, locale } = useI18n();
  const sources = sourcesOf(item);
  if (!sources.m365 && !sources.devices) {
    return <span className="cc-source"><Icon name="plug" /><span>{t('orgs.sourceNone')}</span></span>;
  }
  const Row = linked ? 'a' : 'span';
  return <>
    {sources.m365 && <Row href={linked ? '#connection-title' : undefined} className="cc-source"><Icon name="cloud" /><span><Parts parts={[
      t('orgs.sourceM365', { status: t(`connection.status.${item.m365Status}`) }),
      ...(item.lastCollectionState === 'failed' || item.lastCollectionState === 'partial'
        ? [t(`overview.issue.${item.lastCollectionState}`),
          ...(item.lastCollectionAttemptAt ? [t('overview.attempt', { time: formatDateTime(item.lastCollectionAttemptAt, locale) })] : []),
          item.lastFullCollectionAt ? t('overview.full', { time: formatDateTime(item.lastFullCollectionAt, locale) }) : t('overview.noFull')] : []),
      item.lastCollectedAt ? t('overview.lastCollected', { time: formatDateTime(item.lastCollectedAt, locale) }) : t('overview.neverCollected'),
    ]} /></span></Row>}
    {/* A silent PC is named as the problem in the warning tone, never as «4 of 5 fine». */}
    {sources.devices && <Row href={linked ? '#pcs-title' : undefined} className={`cc-source${staleDevices(item) > 0 ? ' cc-source-warn' : ''}`}><Icon name="laptop" /><span><Parts parts={[
      staleDevices(item) > 0
        ? t('overview.issue.devices_stale', { stale: staleDevices(item), devices: item.activeDevices })
        : t('orgs.sourceDevices', { fresh: item.freshDevices, count: item.activeDevices }),
      item.devicePlatforms.map((platform) => platformNames[platform] ?? platform).join(', '),
    ]} /></span></Row>}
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
export function CustomerCard({ item, state, hero, onOpen, counts }: {
  counts?: { critical: number; warning: number; rows: number } | undefined;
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
      <CustomerMark name={organization.name} />
      <span className="cc-name">{organization.name}</span>
      <span className="cc-top">
        {active ? <CustomerStateBadge state={state} /> : <span className="badge badge-neutral">{t(`orgStatus.${organization.status}`)}</span>}
      </span>
      {active ? <>
        {openCritical + openWarning > 0 && <span className="cc-counts">
          {counts && <>{t('orgs.counts', { critical: counts.critical, warning: counts.warning })}{dot}</>}
          {rowCountText(t, counts?.rows ?? openCritical + openWarning)}
        </span>}
        <span className="cc-coverage">
          <meter className="cc-meter" min={0} max={1} low={0.8} high={0.95} optimum={1} value={coverageAt ?? 0} aria-hidden="true" />
          <span>{requiredPairs > 0
            ? t('orgs.coverageLine', { fresh: freshPairs.toLocaleString(locale), required: requiredPairs.toLocaleString(locale) })
            : t('orgs.coverageNone')}</span>
        </span>
        <span className="cc-meta cc-sources"><CustomerSources item={item} /></span>
      </> : <span className="cc-meta">{t('orgs.monitoringStopped')}</span>}
      <Icon name="chevron" className="cc-chevron" />
    </Link>
  );
}
