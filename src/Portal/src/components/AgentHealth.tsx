import type { Device } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { agentIssues, versionState, type Signal } from '../lib/device-care';
import { dot, formatDateTime, formatMeasure } from '../lib/format';
import { useNow } from '../lib/use-now';
import { DeviceTimeouts } from './TimeoutHistory';
import { Facts } from './ui';

export function SignalDetail({ signal }: { signal: Signal }) {
  const { t, locale } = useI18n();
  return <div>{t(`care.signal.${signal.kind}`, {
    since: formatDateTime(signal.since, locale), before: signal.before, after: signal.after, days: signal.days ?? '',
  })}</div>;
}

export function AgentHealth({ device }: { device: Device }) {
  const { t, locale } = useI18n();
  const now = useNow();
  const health = device.health;
  if (!health) return device.timeoutHistory?.length ?
    <section className="agent-health"><DeviceTimeouts checks={device.timeoutHistory} /></section> : null;
  const when = (date: string | null) => date ? formatDateTime(date, locale) : t('deviceReview.unknown');
  const issues = agentIssues(device, now);
  const checks = (ids: string[]) => ids.map(id => t(`check.${id}`)).join(', ');
  const version = health.version ?? device.agentVersion ?? t('deviceReview.unknown');
  return <section className="agent-health">
    {health.signals.length > 0 && <div className="care-outlook">
      <h3>{t('care.view.prevention')}</h3>
      {health.signals.map(signal => <SignalDetail signal={signal} key={signal.kind} />)}
      <p className="help">{t('care.advisory')}</p>
    </div>}
    <details open={issues.length > 0}>
      <summary>{t('care.health')}{dot}{version}{dot}{t(`care.version.${versionState(device, now)}`)}</summary>
      {issues.length > 0 && <ul>{issues.map(reason => <li key={reason}>{t(`care.issue.${reason}`)}</li>)}</ul>}
      <Facts items={[
        [t('care.checkin'), when(health.checkedInAt)],
        [t('care.versionSince'), when(health.versionSince)],
        ...(health.previousVersion ? [[t('care.previous'), health.previousVersion] as [string, string]] : []),
        [t('care.complete'), when(health.verifiedAt)],
        [t('care.supported'), when(health.supportedScanAt)],
        [t('care.queue'), String(health.queueDepth ?? '—')],
        [t('care.memory'), health.memoryMiB === null ? '—' : formatMeasure(health.memoryMiB, 'MiB', locale)],
        [t('care.cpu'), health.cpuPercent === null ? '—' : formatMeasure(health.cpuPercent, '%', locale)],
        [t('care.cpuTotal'), health.cpuSeconds === null ? '—' : formatMeasure(health.cpuSeconds, 's', locale)],
      ]} />
      <p className="help">{t('care.thresholds')}</p>
      <p>{t('care.counters', { starts: health.starts, dropped: health.dropped, rejected: health.rejected, abandoned: health.abandoned })}</p>
      {health.lastCrashAt && <p>{t('care.crash')}{dot}{when(health.lastCrashAt)}</p>}
      {health.timeouts.length > 0 && !device.timeoutHistory?.length &&
        <p>{t('care.timeout')}{dot}{when(health.measuredAt)}{dot}{checks(health.timeouts)}</p>}
      {!device.latestCollection && health.missingChecks.length > 0 && <details><summary>{t('care.missing', { count: health.missingChecks.length })}</summary>
        <p>{checks(health.missingChecks)}</p></details>}
    </details>
    <DeviceTimeouts checks={device.timeoutHistory} />
  </section>;
}
