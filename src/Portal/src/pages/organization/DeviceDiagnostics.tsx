import { useState } from 'react';
import type { components } from '../../api/schema';
import { Badge, Notice } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { needsReview } from '../../lib/device-care';
import { arrow, dot, formatDateTime, formatMeasure } from '../../lib/format';
import '../../styles/device-diagnostics.css';

type Diagnostics = NonNullable<components['schemas']['DeviceCheckReview']['diagnostics']>;
type Application = Diagnostics['applications'][number];

const flags = new Set(['True', 'False', 'on', 'off', 'expired', 'snoozed', 'unknown', 'healthy', 'warning', 'failed']);
const fields = new Set(['status', 'drives', 'present', 'capacityPercent', 'lastScanAt', 'consecutiveFailures', 'lastAttemptAt',
  'lastFailedUpdate', 'sameUpdateFailures', 'destinations', 'withoutSnapshot', 'oldestSuccessAt', 'boundCount', 'boundExpiry',
  'checked', 'stopped', 'earliestExpiry', 'lastSuccessAt', 'lastFailureAt', 'offsetSeconds', 'topApplication', 'topCount',
  'lastCheckedAt', 'availableUpdates', 'model', 'logicalCpus', 'memoryMiB', 'productVersion', 'buildVersion', 'architecture',
  'automaticCheckEnabled', 'automaticDownloadEnabled', 'criticalUpdateInstallEnabled', 'count']);

function MacApplications({ items, complete }: { items: Application[]; complete: boolean }) {
  const { t, locale } = useI18n();
  const [search, setSearch] = useState('');
  const term = search.trim().toLocaleLowerCase(locale);
  const visible = items.filter(app => [app.name, app.bundleId].some(s => s.toLocaleLowerCase(locale).includes(term)));
  return <details>
    <summary>{t('check.MAC-014')}{dot}{items.length}</summary>
    <p>{t('health.appScope')}</p>
    {!complete && <Notice tone="warn">{t('deviceReview.partialInventory')}</Notice>}
    {items.length > 0 && <label>{t('health.search')}<input type="search" value={search} onChange={event => setSearch(event.target.value)} /></label>}
    {visible.length === 0 && <p>{t('health.noApps')}</p>}
    <ul>{visible.map((app, i) => <li key={app.bundleId + i}>
      <div><strong>{app.name}</strong> <Badge tone={['unknown', 'outdated'].includes(app.status) ? 'warn' : 'neutral'}>{t(`health.app.${app.status}`)}</Badge></div>
      <div>{t('deviceReview.installed')}{dot}{app.installed ?? t('deviceReview.unknown')}
        {app.minimum && <>{dot}{t('policy.param.minimumVersion')} {app.minimum}</>}</div>
      <small>{app.bundleId}</small>
    </li>)}</ul>
  </details>;
}

export function DeviceDiagnostics({ data }: { data: Diagnostics }) {
  const { t, locale } = useI18n();
  const { disk, readings, applications, changes } = data;
  const review = data.stale ? [] : changes.filter(change => change.at === data.asOf && needsReview(change));
  const when = (date: string) => formatDateTime(date, locale);
  const number = new Intl.NumberFormat(locale, { maximumFractionDigits: 2 });
  function size(bytes: number) {
    const value = Math.abs(bytes);
    if (value < 1024) return number.format(value) + '\u00a0B';
    const units = ['KiB', 'MiB', 'GiB', 'TiB'];
    const unit = Math.min(4, Math.floor(Math.log2(value) / 10));
    return number.format(value / (1024 ** unit)) + '\u00a0' + units[unit - 1];
  }
  function show(field: string, value: string) {
    if (field === 'totalBytes') return size(Number(value));
    if (field === 'memoryMiB') return size(Number(value) * 1024 ** 2);
    if (['capacityPercent', 'offsetSeconds'].includes(field) && Number.isFinite(Number(value)))
      return formatMeasure(Number(value), field === 'capacityPercent' ? '%' : 's', locale);
    if (field.endsWith('At') || field.endsWith('Expiry')) return when(value);
    if (flags.has(value) && !['model', 'version', 'appAdded', 'appRemoved'].includes(field)) return t(`health.value.${value}`);
    return value;
  }
  return <section className="device-diagnostics stack">
    <h3>{t('health.title')}</h3>
    <p className="help">{t('health.asOf', { date: when(data.asOf) })}</p>
    {data.stale && <Notice tone="warn">{t('health.stale')}</Notice>}
    {review.length > 0 && <Notice tone="warn">
      <strong>{t('care.reviewChange')}</strong>
      <ul>{review.map(({ kind, before, after }) => <li key={kind}>
        {t(`health.field.${kind}`)}{dot}{before && show(kind, before)}{before && after && arrow}{after && show(kind, after)}
      </li>)}</ul>
    </Notice>}
    {disk && <div className="device-disk">
      <h4>{t('health.free', { free: size(disk.freeBytes), total: size(disk.totalBytes) })}</h4>
      <meter min={0} max={disk.totalBytes} value={disk.freeBytes} aria-label={t('health.space')} />
      {disk.changeBytes !== null && <p>{t(`health.${disk.changeBytes > 0 ? 'gained' : disk.changeBytes < 0 ? 'lost' : 'same'}`,
        { amount: size(disk.changeBytes), date: when(disk.since) })}</p>}
      {disk.estimatedDays !== null ? <p>{t('health.forecast', { days: disk.estimatedDays })}</p>
        : !data.stale && <p className="help">{t('health.noForecast')}</p>}
    </div>}
    <details>
      <summary>{t('health.history')}{dot}{data.totalChanges}</summary>
      <p>{t('health.historyScope', { since: when(data.since), count: data.scans })}</p>
      {data.scans < 2 ? <p>{t('health.needsScan')}</p> : <>
        <p className="help">{t('health.comparison')}</p>
        {!changes.length && <p>{t('health.none')}</p>}
        {changes.length < data.totalChanges && <p>{t('health.limited', { shown: changes.length, total: data.totalChanges })}</p>}
        <ol>{changes.map(({ at, kind, item, before, after }, i) => <li key={at + i}>
          <time dateTime={at}>{when(at)}</time>
          <div><strong>{t(`health.field.${kind}`)}</strong>{item && <>{dot}{item}</>}</div>
          {(before || after) && <div>{before && show(kind, before)}{before && after && arrow}{after && show(kind, after)}</div>}
        </li>)}</ol>
      </>}
    </details>
    {data.correlations && data.correlations.length > 0 && <details>
      <summary>{t('care.correlation')}{dot}{data.correlations.length}</summary>
      <p className="help">{t('care.correlationHelp')}</p>
      <ul>{data.correlations.map((row, i) => <li key={i}>
        <strong>{row.name}</strong>{dot}{row.before}{arrow}{row.after}
        <p>{t('care.crashes', { date: when(row.at), count: row.additionalCrashes })}</p>
      </li>)}</ul>
    </details>}
    {readings.length > 0 && <details>
      <summary>{t('health.measurements')}</summary>
      <dl>{readings.map(({ key, value }) => {
        const [check, field] = key.split('.');
        if (!check || !field || !fields.has(field)) return null;
        const label = field === 'count' && check === 'MAC-007' ? 'count' : field === 'count' ? 'events' : field;
        return <div key={key}>
          <dt>{t(`check.${check}`)}{dot}{t(`health.field.${label}`)}</dt>
          <dd>{show(field, value)}</dd>
        </div>;
      })}</dl>
    </details>}
    {data.applicationsComplete !== null && <MacApplications items={applications} complete={data.applicationsComplete} />}
  </section>;
}
