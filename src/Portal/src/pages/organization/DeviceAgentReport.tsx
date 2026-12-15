import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { query } from '../../api/client';
import { all, org } from '../../api/hooks';
import type { Assessment, Device } from '../../api/types';
import { ScanCoverage } from '../../components/ScanCoverage';
import { unsupported } from '../../lib/collection-status';
import { Reason } from '../../components/Hint';
import { Badge, ErrorMessage, Loading } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { reasonLines } from '../../lib/assessment-reasons';
import { sidText } from '../../lib/finding-facts';
import { agentWindowHours, isDeviceFresh } from '../../lib/device-freshness';
import { dot, formatDateTime, typeset } from '../../lib/format';
import { useNow } from '../../lib/use-now';

type AgentDevice = Pick<Device, 'id' | 'platform' | 'status' | 'clockStatus' | 'lastSeenAt' | 'lastFullScanAt' | 'health' | 'latestCollection'>;

export function AgentContact({ device, policy }: { device: AgentDevice; policy: unknown }) {
  const { t, locale } = useI18n();
  const now = useNow();
  const supported = device.health?.supportedScanAt;
  const scan = device.latestCollection;
  const supportAt = scan?.capabilitiesAt ?? supported;
  const limited = !!supportAt && !!unsupported(device).length && Date.parse(supportAt) <= now + 300_000
    && isDeviceFresh({ platform: device.platform, lastFullScanAt: supportAt }, policy, now);
  const state = device.status === 'revoked' ? 'revoked' : device.clockStatus === 'inconsistent' ? 'clock'
    : device.health?.configRejected ? 'rejected' : limited ? 'limited'
    : scan?.missingChecks.length ? 'partial'
    : !device.lastFullScanAt ? 'waiting' : !isDeviceFresh(device, policy, now) ? 'late'
    : scan?.errors.length ? 'errors' : 'recent';
  const label = state === 'limited' || state === 'rejected' ? t(`care.version.${state}`) : t(`agentReport.${state}`);
  const help = state === 'limited' ? (scan ? null : t('care.limitedHelp')) : state === 'rejected' ? t('care.issue.rejected')
    : t(`agentReport.${state}Help`, { hours: agentWindowHours(policy, device.platform) });
  const date = (at: string | null) => at ? formatDateTime(at, locale) : t('agentReport.never');
  return <section className="agent-contact">
    <div className="actions-row">
      <h3>{t('agentReport.title')}</h3>
      <Badge tone={state === 'recent' || state === 'revoked' ? 'neutral' : 'warn'}>{label}</Badge>
    </div>
    <dl>
      <div><dt>{t('devices.lastFullScan')}</dt><dd>{device.lastFullScanAt ? date(device.lastFullScanAt) : t('devices.noScan')}</dd></div>
      {state === 'limited' && supported && <div><dt>{t('care.supported')}</dt><dd>{date(supported)}</dd></div>}
      <div><dt>{t('agentReport.contact')}</dt><dd>{date(device.lastSeenAt)}</dd></div>
    </dl>
    {help && <p>{help}</p>}
    {scan && <ScanCoverage scan={scan} />}
  </section>;
}

// The key of a volume is different from the PC's key. Only its deviceId tells us which PC it belongs to.
async function loadResults(organizationId: string, device: AgentDevice, signal: AbortSignal) {
  const path = org(organizationId) + '/assessments' + query({ scope: 'current', deviceId: device.id });
  const rows = await all<Assessment>(path, signal);
  return rows.filter(row => row.assessmentScope === 'current' &&
    (row.subject.type === 'device' || row.subject.type === 'volume') && row.subject.deviceId === device.id);
}

const groups = ['fail', 'unconfirmed', 'pass', 'not_applicable', 'informational'] as const;
function groupOf(row: Assessment) {
  if (row.freshness === 'stale') return 'unconfirmed';
  if (row.assessmentMode === 'informational') return 'informational';
  return row.result === null || row.result === 'unknown' ? 'unconfirmed' : row.result;
}

const categories = ['all', 'security', 'updates', 'hardware', 'software'] as const;
function category(id: string) {
  if (/^(WIN-0(06|07|11|29|34)|MAC-0(06|08|15)|LIN-0(05|08|10)|SYS-00[23])$/.test(id)) return 'updates';
  if (/^(WIN-0(01|26|27|30|31|33|35|36)|MAC-0(01|11|12|13|16)|LIN-001|SYS-001)$/.test(id)) return 'hardware';
  if (['WIN-015', 'WIN-016', 'MAC-014', 'SYS-010'].includes(id)) return 'software';
  return 'security';
}

export function DeviceAgentResults({ organizationId, device }: { organizationId: string; device: AgentDevice }) {
  const { t, locale, language } = useI18n();
  const title = useId();
  const [selection, select] = useState<typeof categories[number]>('all');
  const results = useQuery({
    queryKey: ['device-check-review', organizationId, device.id, 'results', language, device.lastFullScanAt, device.latestCollection?.completedAt],
    queryFn: ({ signal }) => loadResults(organizationId, device, signal),
    refetchInterval: 60_000,
  });
  const rows = results.data ?? [];
  const available = categories.filter(key => key === 'all' || rows.some(row => category(row.checkId) === key));
  const selected = available.includes(selection) ? selection : 'all';
  return <section className="agent-results" aria-labelledby={title}>
    <h3 id={title}>{t('agentReport.results')}</h3>
    {results.isPending && <Loading />}
    <ErrorMessage error={results.error} onRetry={() => void results.refetch()} />
    {results.isSuccess && (rows.length === 0 ? <p>{t('agentReport.empty')}</p> : <>
      <p className="help">{t('agentReport.scope')}</p>
      {available.length > 2 && <div className="agent-filter" role="group" aria-labelledby={title}>
        {available.map(key => <button type="button" key={key} aria-pressed={selected === key} onClick={() => select(key)}>
          {t(`health.section.${key}`)}
        </button>)}
      </div>}
      {groups.map(group => {
        const items = rows.filter(row => groupOf(row) === group && (selected === 'all' || selected === category(row.checkId))).sort((a, b) =>
          t(`check.${a.checkId}`).localeCompare(t(`check.${b.checkId}`), locale));
        if (!items.length) return null;
        return <details key={selected + group} open={group === 'unconfirmed' || selected !== 'all'}>
          <summary>{t(`agentReport.${group}`)} <Badge tone={group === 'unconfirmed' || group === 'fail' ? 'warn' : 'neutral'}>{items.length}</Badge></summary>
          {group === 'unconfirmed' && <p>{t('agentReport.retry')}</p>}
          <ul>{items.map(row => <li key={row.id}>
            <div>
              <strong>{t(`check.${row.checkId}`)}</strong>
              {row.subject.type === 'volume' && <>{dot}{row.subject.displayName || t('agentReport.volume')}</>}
              <div className="help"><ResultDetail row={row} /></div>
            </div>
            <time dateTime={row.observedAt}>{formatDateTime(row.observedAt, locale)}</time>
          </li>)}</ul>
        </details>;
      })}
    </>)}
  </section>;
}

function ResultDetail({ row }: { row: Assessment }) {
  const { t, locale } = useI18n();
  if (row.freshness === 'stale') {
    const previous = row.assessmentMode === 'informational' ? 'informational' : row.result ?? 'unknown';
    return t('agentReport.stale', { result: t(`result.${previous}`) });
  }
  // The server knows which prerequisite is missing. A generic policy hint can be wrong, e.g. a PC with no battery.
  if (row.explanation && (row.reasonCode === 'policy_not_applicable' || row.reasonCode === 'unmapped_state')) return row.explanation;
  if (row.checkId === 'MAC-013' && row.reasonCode === 'permission_denied') return t('scan.advice.timeMachine');
  if (row.reasonCode) {
    const key = `reasonHelp.${row.reasonCode}`;
    const help = t(key);
    return help === key ? <Reason code={row.reasonCode} /> : help;
  }
  const reasons = reasonLines(row, t, locale, sid => sidText(sid, t));
  return reasons.length
    ? <div className="fact-lines">{reasons.map((line, index) => <span key={index}><Whole text={typeset(line)} /></span>)}</div>
    : <Whole text={row.explanation} />;
}
