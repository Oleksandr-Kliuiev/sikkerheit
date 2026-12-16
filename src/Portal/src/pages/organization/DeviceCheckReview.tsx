import { DeviceDiagnostics } from './DeviceDiagnostics';
import { useQuery } from '@tanstack/react-query';
import type { components } from '../../api/schema';
import { get } from '../../api/client';
import { org } from '../../api/hooks';
import { Badge, Button, ErrorMessage, Facts, Loading, Notice } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { dot, formatDateTime } from '../../lib/format';

type Review = components['schemas']['DeviceCheckReview'];

export function DeviceCheckReview({ organizationId, deviceId }: { organizationId: string; deviceId: string }) {
  const { t, locale } = useI18n();
  const query = useQuery({ queryKey: ['device-check-review', organizationId, deviceId],
    queryFn: () => get<Review>(`${org(organizationId)}/devices/${deviceId}/check-review`), refetchInterval: 30_000 });
  const review = query.isSuccess ? query.data : undefined;
  const value = (v: string | number | boolean | null | undefined) => v === null || v === undefined ? t('deviceReview.unknown')
    : typeof v === 'boolean' ? t(v ? 'common.yes' : 'common.no') : String(v);
  const when = (at: string | null) => at ? formatDateTime(at, locale) : t('agentReport.never');
  const version = (v: string | null) => v ? <code>{v}</code> : t('deviceReview.unknown');
  return <section className="stack device-check-review">
    {review?.diagnostics && <DeviceDiagnostics data={review.diagnostics} />}
    <div className="actions-row"><h3>{t('deviceReview.title')}</h3>
      <Button variant="secondary" disabled={query.isFetching} onClick={() => void query.refetch()}>{t('deviceReview.refresh')}</Button></div>
    <p className="help">{t('deviceReview.information')}</p>
    {query.isPending && <Loading />}<ErrorMessage error={query.error} />
    {review && <>
      {review.software && <section className="stack device-review-part">
        <h4>{t('deviceReview.software')}</h4>
        <Badge tone={review.software.status === 'compared' ? 'neutral' : 'warn'}>{t(`deviceReview.status.${review.software.status}`)}</Badge>
        {['unavailable', 'stale_or_future'].includes(review.software.status) && <p>{t('deviceReview.collect')}</p>}
        <Facts items={[
          [t('deviceReview.observed'), when(review.software.observedAt)],
          [t('deviceReview.catalog'), when(review.software.catalogFetchedAt)],
        ]} />
        {review.software.products.map((product, index) => <article className="device-review-product" key={index}>
          <strong>{product.name}</strong><Badge tone={product.status === 'outdated' ? 'warn' : 'neutral'}>{t(`deviceReview.product.${product.status}`)}</Badge>
          <Facts items={[[t('deviceReview.installed'), version(product.installedVersion)], [t('deviceReview.target'), version(product.targetVersion)]]} />
          {product.reason && <p className="help">{t(`deviceReview.reason.${product.reason}`)}</p>}
          {product.status === 'outdated' && <p>{t('deviceReview.updateAction')}</p>}
        </article>)}
        {review.software.inventoryComplete === false && <Notice tone="warn">{t('deviceReview.partialInventory')}</Notice>}
        {review.software.inventoryComplete !== null && <p className="help">{t('deviceReview.softwareScope', { count: review.software.otherProducts })}</p>}
      </section>}
      <section className="stack device-review-part"><h4>{t('deviceReview.updates')}</h4>
        <Badge tone={review.updates.status === 'none_reported' ? 'neutral' : 'warn'}>{t(review.updates.status === 'unknown' ? 'deviceReview.noPatchData' : `deviceReview.status.${review.updates.status}`)}</Badge>
        <Facts items={[
          [t('deviceReview.patchSource'), when(review.updates.sourceAt)],
          ...(review.updates.rebootObservedAt || review.updates.rebootRequired !== null ? [
            [t('deviceReview.reboot'), value(review.updates.rebootRequired)] as [string, string],
            [t('deviceReview.rebootSource'), when(review.updates.rebootObservedAt)] as [string, string],
          ] : []),
        ]} />
        {review.updates.groups.map(group => <div className="device-updates" key={group.kind}>
          <strong>{t(`deviceReview.group.${group.kind}`, { count: group.count })}</strong>
          {group.kind === 'os_choices' && <p className="help">{t('deviceReview.alternatives')}</p>}
          <ul>{group.names.map((name, index) => <li key={index}><Whole text={name} /></li>)}</ul>
          {group.count > group.names.length && <p className="help">{t('deviceReview.more', { count: group.count - group.names.length })}</p>}
        </div>)}
        {review.updates.status === 'updates_reported' && <p>{t('deviceReview.patchAction')}</p>}
        <p className="help">{t(review.updates.status === 'unknown' ? 'deviceReview.verifySource' : 'deviceReview.patchLimit')}</p>
      </section>
      {review.xProtect && <section className="stack device-review-part"><h4>{t('deviceReview.mac')}</h4>
        <p>{t(['receipts_reported', 'bundles_without_receipts'].includes(review.xProtect.status)
          ? 'deviceReview.macMeaning' : 'deviceReview.macMissing')}</p>
        <Facts items={[
          [t('deviceReview.observed'), when(review.xProtect.observedAt)],
          [t('deviceReview.autoSecurity'), value(review.xProtect.automaticUpdatesEnabled)],
        ]} />
        <details><summary>{t('deviceReview.macVersions')}</summary>
          <Badge tone="neutral">{t(`deviceReview.xprotect.${review.xProtect.status}`)}</Badge>
          <p className="help">{t('deviceReview.historyLimit')}</p>
          <Facts items={[
            [t('deviceReview.definitionReceipt'), version(review.xProtect.configurationReceiptVersion)],
            [t('deviceReview.payloadReceipt'), version(review.xProtect.payloadReceiptVersion)],
            [t('deviceReview.definitionBundle'), version(review.xProtect.configurationBundleVersion)],
            [t('deviceReview.payloadBundle'), version(review.xProtect.payloadBundleVersion)],
          ]} />
        </details>
        <h5>{t('deviceReview.history')}</h5>
        {review.xProtect.historySourceAt && <p className="help">{t('deviceReview.historySource', { time: when(review.xProtect.historySourceAt) })}</p>}
        {review.xProtect.history?.map(event => <p key={event.family}>
          <strong>{t(event.family === 'XProtectPlistConfigData' ? 'deviceReview.definitions' : 'deviceReview.payloads')}</strong>
          {dot}{event.version}{dot}{formatDateTime(event.installedAt, locale)}
        </p>)}
        {(!review.xProtect.history?.length || review.xProtect.historyError) && <Notice>{t('deviceReview.historyUnknown')}</Notice>}
      </section>}
    </>}
  </section>;
}
