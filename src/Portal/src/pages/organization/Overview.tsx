import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { idempotencyKey, post } from '../../api/client';
import { org, useConnection, useDevices, useOpenFindings, useOrganizationCheck, useOrganizations, usePolicyRevisions, useReports, useRuns } from '../../api/hooks';
import type { CollectionRun, ConsentStart, Finding, OrganizationOverview, Page, TenantConnection } from '../../api/types';
import { subjectText } from '../../components/FindingDrawer';
import { FindingGroupWalk } from '../../components/FindingGroupWalk';
import { Term } from '../../components/Hint';
import { Icon, severityIcon } from '../../components/Icon';
import { Badge, Button, Dialog, Empty, ErrorMessage, Facts, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { platformName, silentDevices } from '../../lib/device-freshness';
import { formatDate, formatDateTime } from '../../lib/format';
import { sourcesOf } from '../../lib/overview';
import { useNow } from '../../lib/use-now';
import { connectionTone } from '../Organizations';
import { useOrganizationId } from './OrganizationLayout';

/**
 * The customer at a glance: what needs doing, then one card per source the customer has (PCs with the agent, Microsoft
 * 365) with the source the customer actually uses first, and the latest report. Collections of Microsoft 365 are shown
 * only when the tenant is part of the monitoring.
 */
export function OverviewTab() {
  const id = useOrganizationId();
  const { isAdmin } = useAuth();
  const item = useOrganizations().data?.find((entry) => entry.organization.id === id);
  const sources = item ? sourcesOf(item) : { m365: true, devices: false };
  const pcsFirst = sources.devices && !sources.m365;
  // Without a tenant the card only says «not connected»: an Admin can connect from it, the others read that in Status.
  const connection = (sources.m365 || isAdmin) && <ConnectionCard />;
  return (
    <div className="stack">
      {item && <SummaryCard item={item} />}
      {item && <SourcesCard item={item} />}
      <div className="grid-2">
        {pcsFirst ? <><DevicesSummaryCard item={item} />{connection}</> : <>{connection}<DevicesSummaryCard item={item} /></>}
      </div>
      <div className="grid-2">
        <ReportsSummaryCard />
        {sources.m365 && <RunsCard />}
      </div>
    </div>
  );
}

/** Active checks of the policy that apply to the sources the customer has, per source (Microsoft 365 and each platform). */
function checksInUse(configuration: unknown, item: OrganizationOverview): { label: string; count: number }[] {
  const ids = Array.isArray((configuration as { activeCheckIds?: unknown } | undefined)?.activeCheckIds)
    ? ((configuration as { activeCheckIds: unknown[] }).activeCheckIds.filter((id): id is string => typeof id === 'string')) : [];
  const count = (test: (id: string) => boolean) => ids.filter(test).length;
  const rows: { label: string; count: number }[] = [];
  if (sourcesOf(item).m365) rows.push({ label: 'Microsoft 365', count: count((id) => id.startsWith('M365-')) });
  // SYS-001…003 are computed by the service for each Windows PC (presence, Windows version, updates).
  if (item.devicePlatforms.includes('windows')) rows.push({ label: 'Windows', count: count((id) => id.startsWith('WIN-') || /^SYS-00[1-3]$/.test(id)) });
  if (item.devicePlatforms.includes('macos')) rows.push({ label: 'macOS', count: count((id) => id.startsWith('MAC-')) });
  if (item.devicePlatforms.includes('linux')) rows.push({ label: 'Linux', count: count((id) => id.startsWith('LIN-')) });
  return rows.filter((row) => row.count > 0);
}

/** Open problems of the assessed checks with the most important first, coverage, sources and checks in one place. */
function SummaryCard({ item }: { item: OrganizationOverview }) {
  const { t, locale, language } = useI18n();
  const id = useOrganizationId();
  const open = useOpenFindings(id, language);
  const policy = usePolicyRevisions(id).data?.items[0]?.configuration;
  const [selected, setSelected] = useState<Finding | null>(null);
  const top = [...(open.data ?? [])]
    .sort((a, b) => Number(b.severity === 'critical') - Number(a.severity === 'critical') || Date.parse(b.openedAt) - Date.parse(a.openedAt))
    .slice(0, 5);
  const sources = sourcesOf(item);
  const sourceNames = [sources.devices && t('summary.sourcePcs', { count: item.activeDevices }),
    sources.m365 ? 'Microsoft 365' : t('summary.m365Off')].filter(Boolean).join('\u00a0· ');
  const checks = checksInUse(policy, item);
  const path = `/organizations/${encodeURIComponent(id)}`;
  return (
    <Section title={t('summary.title')} id="summary-title"
      actions={<Link className="inline-link" to={`${path}/findings`}>
        {t('summary.allFindings', { count: item.openCritical + item.openWarning })}</Link>}>
      <Facts items={[
        [<Term key="problems" word="problem">{t('summary.problems')}</Term>, t('orgs.counts', { critical: item.openCritical, warning: item.openWarning })],
        [<Term key="coverage" word="dekning">{t('summary.coverage')}</Term>, <span key="coverage">{item.requiredPairs > 0
          ? t('summary.coveragePairs', { fresh: item.freshPairs.toLocaleString(locale), required: item.requiredPairs.toLocaleString(locale) })
          : t('orgs.coverageNone')}
          <span className="muted">{'\u00a0· '}{t('summary.coverageHelp')}</span></span>],
        [t('summary.sources'), sources.m365 || sources.devices ? sourceNames : t('summary.noSources')],
        ...(checks.length > 0 ? [[<Term key="checks" word="kontroll">{t('summary.checks')}</Term>, <Link key="checks" className="inline-link" to={`${path}/policy`}>
          {checks.map((row) => `${row.label}\u00a0${row.count}`).join('\u00a0· ')}</Link>]] as [ReactNode, ReactNode][] : []),
      ]} />
      <ErrorMessage error={open.error} onRetry={() => void open.refetch()} />
      {open.data && top.length === 0 && <p className="muted">{t('summary.noOpen')}</p>}
      {top.length > 0 && (
        <>
          <h3 className="summary-subheading">{t('summary.top')}</h3>
          <ul className="summary-list">
            {top.map((finding) => (
              <li key={finding.id}>
                <span className={`summary-mark tone-${finding.severity === 'critical' ? 'bad' : 'warn'}`}><Icon name={severityIcon(finding.severity)} /></span>
                {/* The title opens the issue; what it concerns and since when go on their own line under it. */}
                <span className="summary-item">
                  <button type="button" className="link-button summary-item-title" onClick={() => setSelected(finding)}>
                    <span className="visually-hidden">{t(`severity.${finding.severity}`)}: </span>{finding.title}
                  </button>
                  {/* Never the tenant id: a tenant-wide finding reads «Hele tenanten», as in the queue and the drawer. */}
                  <span className="muted">{subjectText(finding, t)}
                    {'\u00a0· '}{t('overview.opened', { time: formatDateTime(finding.openedAt, locale) })}</span>
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
      {selected && <FindingGroupWalk findings={top} start={selected} organizationNames={new Map([[id, item.organization.name]])}
        onClose={() => setSelected(null)} />}
    </Section>
  );
}

type SourceRow = { key: string; name: string; text: ReactNode; detail?: ReactNode; badge: { tone: 'good' | 'warn' | 'neutral'; mark: string; label: string } };
type CoverageEvidence = { devices?: { agent: string | null }[]; unmatchedAgentCount?: number };
type DomainEvidence = { domains?: { name: string; spf: string; dkim: string; dmarc: string; mtaSts?: string | null; tlsRpt?: string | null }[] };
type BackupEvidence = { observedAt?: string };

/**
 * «Dette følger vi med på» (owner request 2026-12-01): where the answers of this customer come from and when we last
 * got data, in words a manager reads without the glossary. A source that is not connected says what that means.
 */
function SourcesCard({ item }: { item: OrganizationOverview }) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const policy = usePolicyRevisions(id).data?.items[0]?.configuration;
  const m365 = item.m365Status === 'active';
  const coverage = useOrganizationCheck(id, 'SYS-004').data;
  const mail = useOrganizationCheck(id, 'SYS-009', m365).data;
  const backup = useOrganizationCheck(id, 'SYS-005').data;
  const ateraNumber = (policy?.checks['SYS-004']?.parameters as { ateraCustomerId?: string | null } | undefined)?.ateraCustomerId ?? null;
  const connected = { tone: 'good', mark: '\u2713', label: t('sources.badge.connected') } as const;
  const notConnected = { tone: 'neutral', mark: '?', label: t('sources.badge.notConnected') } as const;

  const devices = (coverage?.evidence as CoverageEvidence | null | undefined)?.devices ?? [];
  const covered = devices.filter((device) => device.agent === 'present' || device.agent === 'stale').length;
  const outside = (coverage?.evidence as CoverageEvidence | null | undefined)?.unmatchedAgentCount ?? 0;
  const pcText = ateraNumber && devices.length > 0 ? t('sources.pcs.atera', { covered, total: devices.length })
    : item.activeDevices > 0 ? t('sources.pcs.noAtera', { count: item.activeDevices }) : t('sources.pcs.none');
  const pcDetail = [item.activeDevices > 0 && t('sources.pcs.fresh', { fresh: item.freshDevices, total: item.activeDevices,
    time: formatDateTime(item.lastDeviceDataAt, locale) }), outside > 0 && t('sources.pcs.outside', { count: outside })].filter(Boolean).join(' ');
  const missing = devices.length - covered;

  const domains = (mail?.evidence as DomainEvidence | null | undefined)?.domains ?? [];
  const domainsOk = domains.length > 0 && domains.every((domain) => domain.spf === 'pass' && domain.dkim === 'pass' && domain.dmarc === 'pass');
  const domainNames = domains.map((domain) => domain.name).join(', ');
  // MTA-STS and TLS reporting of the mail domains: facts only, they do not change the badge (owner decision 2026-12-09).
  const mailDomains = domains.filter((domain) => typeof domain.mtaSts === 'string' && typeof domain.tlsRpt === 'string');
  const transport = mailDomains.length > 0 ? t('sources.domains.transport', { total: mailDomains.length,
    mtaSts: mailDomains.filter((domain) => domain.mtaSts === 'enforce').length,
    tlsRpt: mailDomains.filter((domain) => domain.tlsRpt === 'present').length }) : null;
  const backupAt = (backup?.evidence as BackupEvidence | null | undefined)?.observedAt ?? null;

  const rows: SourceRow[] = [
    { key: 'pcs', name: t('how.often.pcs'), text: pcText, detail: pcDetail || undefined,
      badge: item.activeDevices === 0 && devices.length === 0 ? notConnected
        : missing > 0 ? { tone: 'warn', mark: '\u25b2', label: t('sources.badge.missing', { count: missing }) } : connected },
    { key: 'm365', name: 'Microsoft 365', text: t(m365 ? 'sources.m365.connected' : 'sources.m365.none'),
      detail: m365 ? t('sources.m365.last', { time: formatDateTime(item.lastCollectedAt, locale) }) : undefined,
      badge: m365 ? connected : notConnected },
    { key: 'domains', name: t('how.often.domains'),
      text: !m365 ? t('sources.domains.waiting') : domains.length === 0 ? t('sources.domains.none')
        : t(domainsOk ? 'sources.domains.ok' : 'sources.domains.problem', { domains: domainNames }),
      detail: m365 ? [t('sources.domains.note'), transport].filter(Boolean).join(' ') : undefined,
      badge: !m365 || domains.length === 0 ? notConnected
        : domainsOk ? { tone: 'good', mark: '\u2713', label: t('sources.badge.ok') } : { tone: 'warn', mark: '\u25b2', label: t('sources.badge.fix') } },
    { key: 'backup', name: t('how.source.backup.name'),
      text: backupAt ? t('sources.backup.connected', { time: formatDateTime(backupAt, locale) }) : t('sources.backup.none'),
      // The upload key and the Atera script live on the customer's Sikkerhetskopi tab.
      detail: backupAt ? undefined : <Link className="inline-link" to={`/organizations/${encodeURIComponent(id)}/backups`}>{t('sources.backup.howTo')}</Link>,
      badge: backupAt ? connected : notConnected },
    { key: 'atera', name: 'Atera', text: ateraNumber ? t('sources.atera.number', { number: ateraNumber }) : t('sources.atera.none'),
      detail: ateraNumber ? t('sources.atera.skip') : undefined, badge: ateraNumber ? connected : notConnected },
  ];
  return (
    <Section title={t('sources.title')} id="sources-title"
      actions={<Link className="inline-link" to="/help">{t('sources.link')}</Link>}>
      <p className="help">{t('sources.lead')}</p>
      <ul className="sources-list">
        {rows.map((row) => (
          <li key={row.key} className="sources-row">
            <strong>{row.name}</strong>
            <div>
              <p>{row.text}</p>
              {row.detail && <p className="muted">{row.detail}</p>}
            </div>
            <Badge tone={row.badge.tone}><span aria-hidden="true">{row.badge.mark} </span>{row.badge.label}</Badge>
          </li>
        ))}
      </ul>
    </Section>
  );
}

/** The PCs with the agent: how many, how fresh, which ones are silent, how many are linked to Atera. */
function DevicesSummaryCard({ item }: { item: OrganizationOverview | undefined }) {
  const { t, locale } = useI18n();
  const { isAdmin } = useAuth();
  const id = useOrganizationId();
  const now = useNow();
  const devices = useDevices(id, { status: 'active' });
  const policy = usePolicyRevisions(id).data?.items[0]?.configuration;
  const active = devices.data?.pages.flatMap((page) => page.items) ?? [];
  const silent = silentDevices(active, policy, now);
  const byPlatform = ['windows', 'macos', 'linux'].map((platform) => [platform, active.filter((d) => d.platform === platform).length] as const)
    .filter(([, count]) => count > 0).map(([platform, count]) => `${platformName(platform)}\u00a0${count}`).join('\u00a0· ');
  const atera = active.filter((device) => device.atera);
  const ateraProblems = atera.filter((device) => device.atera?.status !== 'imported').length;
  const devicesPath = `/organizations/${encodeURIComponent(id)}/devices`;
  return (
    <Section title={t('pcs.title')} id="pcs-title"
      actions={active.length > 0 && <Link className="inline-link" to={devicesPath}>{t('pcs.all')}</Link>}>
      {devices.isPending && <Loading />}
      <ErrorMessage error={devices.error} onRetry={() => void devices.refetch()} />
      {devices.data && active.length === 0 && (
        <>
          <p className="muted">{t('pcs.none')}</p>
          {isAdmin && <p><Link className="inline-link" to={devicesPath}>{t('pcs.noneAdmin')}</Link></p>}
        </>
      )}
      {active.length > 0 && (
        <>
          <Facts items={[
            [t('pcs.active'), `${active.length}\u00a0· ${byPlatform}`],
            [t('pcs.fresh'), t('pcs.freshValue', { fresh: active.length - silent.length, count: active.length })],
            [t('pcs.lastData'), formatDateTime(item?.lastDeviceDataAt ?? null, locale)],
            ...(atera.length > 0 ? [[t('pcs.atera'), ateraProblems > 0
              ? t('pcs.ateraProblems', { linked: atera.length, count: active.length, problems: ateraProblems })
              : t('pcs.freshValue', { fresh: atera.length, count: active.length })]] as [string, string][] : []),
          ]} />
          {silent.length > 0 && (
            <Notice tone="warn">
              <div>
                <strong>{t('overview.issue.devices_stale', { stale: silent.length, devices: active.length })}.</strong> {t('pcs.silentHelp')}
                <ul className="summary-list compact">
                  {silent.slice(0, 5).map((device) => (
                    <li key={device.id}><Link className="inline-link" to={devicesPath}>{device.displayName}</Link>
                      <span className="muted">{'\u00a0· '}{platformName(device.platform)}{'\u00a0· '}{device.lastFullScanAt
                        ? t('pcs.silentSince', { time: formatDateTime(device.lastFullScanAt, locale) }) : t('devices.noScan')}
                      {'\u00a0· '}{t('pcs.silentSeen', { time: formatDateTime(device.lastSeenAt, locale) })}</span></li>
                  ))}
                </ul>
              </div>
            </Notice>
          )}
        </>
      )}
    </Section>
  );
}

/** The latest report of the customer, so the overview answers «what did the customer get from us last». */
function ReportsSummaryCard() {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const reports = useReports(id);
  const latest = reports.data?.items.find((report) => report.state === 'ready');
  return (
    <Section title={t('reports.title')} id="reports-summary-title"
      actions={<Link className="inline-link" to={`/organizations/${encodeURIComponent(id)}/reports`}>{t('reportsCard.open')}</Link>}>
      {reports.isPending && <Loading />}
      <ErrorMessage error={reports.error} />
      {reports.data && !latest && <p className="muted">{t('reportsCard.none')}</p>}
      {latest && (
        <Facts items={[
          [t('reportsCard.last'), `${t(latest.kind === 'monthly' ? 'reports.monthly' : 'reports.weekly')}\u00a0· ${formatDate(latest.periodStart, locale)}–${formatDate(new Date(Date.parse(latest.periodEnd) - 60_000).toISOString(), locale)}`],
          [t('reportsCard.summary'), latest.summary
            ? t('orgs.counts', { critical: latest.summary.openCritical, warning: latest.summary.openWarning }) : t('common.noData')],
        ]} />
      )}
    </Section>
  );
}

function ConnectionCard() {
  const { t, locale } = useI18n();
  const { isAdmin, canWork } = useAuth();
  const id = useOrganizationId();
  const client = useQueryClient();
  const connection = useConnection(id);
  const runs = useRuns(id);
  const [consent, setConsent] = useState<ConsentStart | null>(null);
  const [startOpen, setStartOpen] = useState(false);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  const refresh = async () => {
    await client.invalidateQueries({ queryKey: ['connection', id] });
    await client.invalidateQueries({ queryKey: ['runs', id] });
    await client.invalidateQueries({ queryKey: ['organizations'] });
  };
  const verify = useMutation({ mutationFn: () => post<TenantConnection>(`${org(id)}/m365-connection/verify`, {}), onSuccess: refresh });
  const disconnect = useMutation({
    mutationFn: () => post<TenantConnection>(`${org(id)}/m365-connection/disconnect`, {}),
    onSuccess: async () => {
      setConfirmDisconnect(false);
      await refresh();
    },
  });
  const collect = useMutation({
    mutationFn: (organizationId: string) => post<CollectionRun>(`${org(organizationId)}/collection-runs`, { idempotencyKey: idempotencyKey() }),
    onSuccess: async (run, organizationId) => {
      // Retain the acknowledged run before refetching: a fast collection may finish before its first list response.
      client.setQueryData<Page<CollectionRun>>(['runs', organizationId], (page) => ({
        items: [run, ...(page?.items.filter((item) => item.id !== run.id) ?? [])].slice(0, 20),
        nextCursor: page?.nextCursor ?? null,
      }));
      await Promise.all([
        client.invalidateQueries({ queryKey: ['connection', organizationId] }),
        client.invalidateQueries({ queryKey: ['runs', organizationId] }),
        client.invalidateQueries({ queryKey: ['organizations'] }),
      ]);
    },
  });
  const requestedRun = collect.variables === id && collect.data
    ? runs.data?.items.find((run) => run.id === collect.data.id) ?? collect.data : null;
  const data = connection.data;
  // «Delvis» says which areas of the last collection were not read in full (05: partial, permission_missing, temporary_error).
  const gaps = (data?.capabilities ?? []).filter((capability) => ['partial', 'permission_missing', 'temporary_error'].includes(capability.status));
  return (
    <Section title={t('connection.title')} id="connection-title"
      actions={data && (
        <Badge tone={connectionTone(data.status)}>{t(`connection.status.${data.status}`)}</Badge>
      )}>
      {connection.isPending && <Loading />}
      <ErrorMessage error={connection.error ?? verify.error ?? disconnect.error ?? collect.error} />
      {data && (
        <>
          {data.status === 'not_connected' && <p className="muted">{t('connection.notConnectedLead')}</p>}
          {data.entraTenantId && (
            <Facts items={[
              [t('connection.tenant'), [data.tenantDisplayName, data.primaryDomain].filter(Boolean).join('\u00a0· ') || data.entraTenantId],
              [t('connection.tenantId'), <code key="id">{data.entraTenantId}</code>],
              [t('connection.connectedAt'), formatDateTime(data.connectedAt, locale)],
              [t('connection.lastCollection'), data.lastCollectionState
                ? `${formatDateTime(data.lastCollectedAt, locale)}\u00a0· ${t(`runState.${data.lastCollectionState}`)}`
                : t('common.never')],
              [t('connection.entraP1'), data.entraP1 === null ? t('common.unknown') : data.entraP1 ? t('common.yes') : t('common.no')],
            ]} />
          )}
          {data.lastCollectionState === 'partial' && gaps.length > 0 && (
            <p className="help connection-gaps">
              {t('connection.partialWhy', { modules: gaps.map((capability) => `${t(`module.${capability.module}`)} (${t(`capability.${capability.status}`).toLowerCase()})`).join(', ') })}
            </p>
          )}
          {data.entraP1 === false && <Notice>{t('connection.entraP1Help')}</Notice>}
          {data.status === 'consent_pending' && data.pendingTenantId && (
            <Notice>
              {t('connection.expectedTenant', { tenant: data.pendingTenantId })}{' '}
              {data.pendingExpiresAt && t('connection.consentExpires', { time: formatDateTime(data.pendingExpiresAt, locale) })}
            </Notice>
          )}
          {requestedRun?.state === 'queued' && <Notice tone="info">{t('connection.collectQueued')}</Notice>}
          {data.capabilities.length > 0 && (
            <details className="modules">
              <summary>{t('connection.modules')}</summary>
              <ul className="module-list">
                {data.capabilities.map((capability) => (
                  <li key={capability.module}>
                    <span>{t(`module.${capability.module}`)}</span>
                    <Badge tone={capability.status === 'available' ? 'good' : capability.status === 'skipped' ? 'neutral' : 'warn'}>
                      {t(`capability.${capability.status}`)}
                    </Badge>
                  </li>
                ))}
              </ul>
            </details>
          )}
          <div className="button-row">
            {isAdmin && data.status !== 'active' && (
              <Button variant="primary" onClick={() => setStartOpen(true)}>
                {t('connection.startConsent')}
              </Button>
            )}
            {isAdmin && data.status === 'consent_pending' && (
              <Button busy={verify.isPending} onClick={() => verify.mutate()}>
                {t('connection.verify')}
              </Button>
            )}
            {canWork && data.status === 'active' && (
              <Button variant="primary" busy={collect.isPending} onClick={() => collect.mutate(id)}>
                {t('verify.request')}
              </Button>
            )}
            {isAdmin && (data.status === 'active' || data.status === 'consent_pending') && (
              // Kept apart from the everyday «Be om ny innsamling»: a disconnect stops all Microsoft 365 checks of the customer.
              <Button variant="danger" className="button-apart" onClick={() => setConfirmDisconnect(true)}>
                {t('connection.disconnect')}
              </Button>
            )}
          </div>
        </>
      )}
      <ConsentDialog open={startOpen} consent={consent} onConsent={setConsent} onClose={() => {
        setStartOpen(false);
        setConsent(null);
        void refresh();
      }} />
      <Dialog open={confirmDisconnect} onClose={() => setConfirmDisconnect(false)} title={t('connection.disconnect')}
        footer={
          <>
            <Button onClick={() => setConfirmDisconnect(false)}>{t('common.cancel')}</Button>
            <Button variant="danger" busy={disconnect.isPending} onClick={() => disconnect.mutate()}>
              {t('connection.disconnect')}
            </Button>
          </>
        }>
        <p>{t('connection.disconnectConfirm')}</p>
      </Dialog>
    </Section>
  );
}

function ConsentDialog({ open, consent, onConsent, onClose }: {
  open: boolean;
  consent: ConsentStart | null;
  onConsent: (consent: ConsentStart) => void;
  onClose: () => void;
}) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const [tenantHint, setTenantHint] = useState('');
  const [allowCompanyTenant, setAllowCompanyTenant] = useState(false);
  const [copied, setCopied] = useState(false);
  const start = useMutation({
    mutationFn: () => post<ConsentStart>(`${org(id)}/m365-connection/consent`, { tenantHint: tenantHint.trim(), allowCompanyTenant }),
    onSuccess: onConsent,
  });
  return (
    <Dialog open={open} onClose={onClose} title={t('connection.startConsent')} wide
      footer={consent ? <Button variant="primary" onClick={onClose}>{t('common.close')}</Button> : (
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={start.isPending} disabled={!tenantHint.trim()} onClick={() => start.mutate()}>
            {t('connection.startConsent')}
          </Button>
        </>
      )}>
      <ErrorMessage error={start.error} />
      {!consent ? (
        <>
          <Field label={t('connection.tenantHint')}>
            {(fieldId) => <input id={fieldId} value={tenantHint} maxLength={255} placeholder="kunde.no" onChange={(e) => setTenantHint(e.target.value)} />}
          </Field>
          <label className="check">
            <input type="checkbox" checked={allowCompanyTenant} onChange={(e) => setAllowCompanyTenant(e.target.checked)} />
            {t('connection.allowCompanyTenant')}
          </label>
        </>
      ) : (
        <>
          <p>{t('connection.consentInstructions')}</p>
          <div className="copy-row">
            <input readOnly value={consent.consentUrl} aria-label={t('connection.startConsent')} onFocus={(e) => e.target.select()} />
            <Button onClick={() => {
              void navigator.clipboard?.writeText(consent.consentUrl).then(() => setCopied(true));
            }}>
              {copied ? t('common.copied') : t('common.copy')}
            </Button>
          </div>
          <p className="muted">
            {t('connection.expectedTenant', { tenant: consent.expectedTenantId })} · {t('connection.consentExpires', { time: formatDateTime(consent.expiresAt, locale) })}
          </p>
        </>
      )}
    </Dialog>
  );
}

function RunsCard() {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const runs = useRuns(id);
  return (
    <Section title={t('runs.title')} id="runs-title">
      {runs.isPending && <Loading />}
      <ErrorMessage error={runs.error} />
      {runs.data && runs.data.items.length === 0 && <Empty>{t('runs.empty')}</Empty>}
      {runs.data && runs.data.items.length > 0 && (
        <div className="table-wrap">
          <table className="table compact">
            <thead>
              <tr>
                <th scope="col">{t('runs.queuedAt')}</th>
                <th scope="col">{t('runs.trigger')}</th>
                <th scope="col">{t('findings.state')}</th>
                <th scope="col">{t('runs.completedAt')}</th>
              </tr>
            </thead>
            <tbody>
              {runs.data.items.slice(0, 5).map((run) => (
                <tr key={run.id}>
                  <td>{formatDateTime(run.queuedAt, locale)}</td>
                  <td>{t(`trigger.${run.trigger}`)}</td>
                  <td>
                    <Badge tone={run.state === 'completed' ? 'good' : run.state === 'failed' ? 'bad' : run.state === 'partial' ? 'warn' : 'info'}>
                      {t(`runState.${run.state}`)}
                    </Badge>
                    {run.failureCode && <span className="muted">{'\u00a0· '}{t(`runFailure.${run.failureCode}`)}</span>}
                    {run.state === 'running' && run.progress && (
                      <span className="muted">{'\u00a0· '}{run.progress.phase === 'assessing' || !run.progress.module
                        ? t(`runPhase.${run.progress.phase}`)
                        : t('runs.progress', { module: t(`module.${run.progress.module}`), done: run.capabilities.length,
                          total: run.progress.modulesTotal })}</span>
                    )}
                  </td>
                  <td>{formatDateTime(run.completedAt, locale)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Section>
  );
}
