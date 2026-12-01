import { useQuery } from '@tanstack/react-query';
import type { components } from '../../api/schema';
import { get } from '../../api/client';
import { org } from '../../api/hooks';
import { Badge, Button, ErrorMessage, Facts, Loading, Notice } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { formatDateTime } from '../../lib/format';

type Review = components['schemas']['DeviceCheckReview'];

export function DeviceCheckReview({ organizationId, deviceId }: { organizationId: string; deviceId: string }) {
  const { t, locale } = useI18n();
  const query = useQuery({ queryKey: ['device-check-review', organizationId, deviceId],
    queryFn: () => get<Review>(`${org(organizationId)}/devices/${deviceId}/check-review`), refetchInterval: 30_000 });
  const review = query.data;
  const value = (v: string | number | boolean | null | undefined) => v === null || v === undefined ? t('deviceReview.unknown')
    : typeof v === 'boolean' ? t(v ? 'common.yes' : 'common.no') : String(v);
  const version = (v: string | null) => v ? <code>{v}</code> : t('deviceReview.unknown');
  return <section className="stack device-check-review">
    <div className="actions-row"><h3>{t('deviceReview.title')}</h3>
      <Button variant="secondary" disabled={query.isFetching} onClick={() => void query.refetch()}>{t('deviceReview.refresh')}</Button></div>
    <p className="help">{t('deviceReview.information')}</p>
    {query.isPending && <Loading />}<ErrorMessage error={query.error} />
    {review && <>
      {review.software && <section className="stack device-review-part">
        <h4>{t('deviceReview.software')}</h4>
        <Badge tone="neutral">{t(`deviceReview.status.${review.software.status}`)}</Badge>
        <Facts items={[
          [t('deviceReview.observed'), formatDateTime(review.software.observedAt, locale)],
          [t('deviceReview.catalog'), formatDateTime(review.software.catalogFetchedAt, locale)],
        ]} />
        {review.software.products.map((product, index) => <article className="device-review-product" key={index}>
          <strong>{product.name}</strong><Badge tone={product.status === 'outdated' ? 'warn' : 'neutral'}>{t(`deviceReview.product.${product.status}`)}</Badge>
          <Facts items={[[t('deviceReview.installed'), version(product.installedVersion)], [t('deviceReview.target'), version(product.targetVersion)]]} />
          {product.reason && <p className="help">{t(`deviceReview.reason.${product.reason}`)}</p>}
          {product.status === 'outdated' && <p>{t('deviceReview.updateAction')}</p>}
        </article>)}
        {review.software.inventoryComplete === false && <Notice tone="warn">{t('deviceReview.partialInventory')}</Notice>}
        <p className="help">{t('deviceReview.softwareScope', { count: review.software.otherProducts })}</p>
      </section>}
      <section className="stack device-review-part"><h4>{t('deviceReview.updates')}</h4>
        <Badge tone="neutral">{t(`deviceReview.status.${review.updates.status}`)}</Badge>
        <Facts items={[[t('deviceReview.patchSource'), formatDateTime(review.updates.sourceAt, locale)]]} />
        {review.updates.groups.map(group => <div key={group.kind}>
          <strong>{t(`deviceReview.group.${group.kind}`, { count: group.count })}</strong>
          {group.kind === 'os_choices' && <p className="help">{t('deviceReview.alternatives')}</p>}
          <ul>{group.names.map((name, index) => <li key={index}>{name}</li>)}</ul>
          {group.count > group.names.length && <p className="help">{t('deviceReview.more', { count: group.count - group.names.length })}</p>}
        </div>)}
        {review.software && <Facts items={[
          [t('deviceReview.reboot'), value(review.updates.rebootRequired)],
          [t('deviceReview.rebootSource'), formatDateTime(review.updates.rebootObservedAt, locale)],
        ]} />}
        {review.updates.status === 'updates_reported' && <p>{t('deviceReview.patchAction')}</p>}
        <p className="help">{t('deviceReview.patchLimit')}</p>
      </section>
      {review.xProtect && <section className="stack device-review-part"><h4>XProtect</h4>
        <Badge tone="neutral">{t(`deviceReview.xprotect.${review.xProtect.status}`)}</Badge>
        <Facts items={[
          [t('deviceReview.observed'), formatDateTime(review.xProtect.observedAt, locale)],
          [t('deviceReview.definitionReceipt'), version(review.xProtect.configurationReceiptVersion)],
          [t('deviceReview.payloadReceipt'), version(review.xProtect.payloadReceiptVersion)],
          [t('deviceReview.definitionBundle'), version(review.xProtect.configurationBundleVersion)],
          [t('deviceReview.payloadBundle'), version(review.xProtect.payloadBundleVersion)],
          [t('deviceReview.autoSecurity'), value(review.xProtect.automaticUpdatesEnabled)],
        ]} />
        <h5>{t('deviceReview.history')}</h5>
        <p className="help">{t('deviceReview.historyLimit')}</p>
        <p className="help">{t('deviceReview.historySource', { time: formatDateTime(review.xProtect.historySourceAt, locale) })}</p>
        {review.xProtect.history?.map(event => <p key={event.family}>
          <strong>{t(event.family === 'XProtectPlistConfigData' ? 'deviceReview.definitions' : 'deviceReview.payloads')}</strong>
          {' · '}{event.version}{' · '}{formatDateTime(event.installedAt, locale)}
        </p>)}
        {(!review.xProtect.history?.length || review.xProtect.historyError) && <Notice>{t('deviceReview.historyUnknown')}</Notice>}
      </section>}
    </>}
  </section>;
}
