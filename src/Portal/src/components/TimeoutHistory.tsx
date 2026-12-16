import { useI18n } from '../i18n/i18n';
import type { TimeoutCheck } from '../lib/check-timeouts';
import { dot, formatDateTime } from '../lib/format';
import { Badge } from './ui';

export function TimeoutHistory({ checks }: { checks: TimeoutCheck[] }) {
  const { t, locale } = useI18n();
  const when = (value: string, version: string | null) =>
    `${formatDateTime(value, locale)} (${version ? t('care.timeouts.version', { version }) : t('care.timeouts.unknown')})`;
  return <div className="timeout-history">{checks.map(check => {
    const recovered = check.latest === 'collected';
    const other = check.attempts - check.timeouts - check.collected;
    return <div key={check.checkId} className="timeout-check">
      <div className="actions-row">
        <strong>{t(`check.${check.checkId}`)}</strong>
        <Badge tone={recovered ? 'neutral' : 'warn'}>{t(`care.timeouts.${check.latest}`)}</Badge>
      </div>
      <p>{t('care.timeouts.totals', { attempts: check.attempts, timeouts: check.timeouts, collected: check.collected })}
        {other > 0 && <>{dot}{t('care.timeouts.other', { count: other })}</>}</p>
      {check.consecutiveTimeouts >= 2 && <p><strong>{t('care.timeouts.consecutive', { count: check.consecutiveTimeouts })}</strong></p>}
      <p className="help">{t('care.timeouts.last', { date: when(check.lastTimeoutAt, check.lastTimeoutVersion) })}</p>
      <p className="help">{check.lastCollectedAt
        ? t('care.timeouts.success', { date: when(check.lastCollectedAt, check.lastCollectedVersion) }) : t('care.timeouts.never')}</p>
      {check.latest === 'unavailable' && <p>{t('care.timeouts.unavailableAt', { date: formatDateTime(check.lastAttemptAt, locale) })}</p>}
    </div>;
  })}</div>;
}

export function DeviceTimeouts({ checks }: { checks?: TimeoutCheck[] }) {
  const { t } = useI18n();
  if (!checks?.length) return null;
  const pending = checks.some(c => c.latest !== 'collected');
  return <details open={pending}>
    <summary>{t('care.view.timeouts')}{dot}{checks.length}</summary>
    <TimeoutHistory checks={checks} />
    <p>{t(pending ? 'care.timeouts.followUp' : 'care.timeouts.done')}</p>
  </details>;
}
