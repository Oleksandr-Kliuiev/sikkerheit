import { useQuery } from '@tanstack/react-query';
import { get } from '../../api/client';
import { org } from '../../api/hooks';
import type { CollectionQuality } from '../../api/types';
import { Reason } from '../../components/Hint';
import { Badge, Button, ErrorMessage, Loading, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { formatDateTime } from '../../lib/format';
import { useOrganizationId } from './OrganizationLayout';
import './quality.css';
import { CollectionSources } from './CollectionSources';

export function CollectionQualityTab() {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const query = useQuery({ queryKey: ['collection-quality', id], queryFn: () => get<CollectionQuality>(`${org(id)}/collection-quality`) });
  const data = query.data;
  return <div className="stack">
    <CollectionSources organizationId={id} />
    <Section title={t('quality.title')}>
      <p>{t('quality.help')}</p>
      <Button busy={query.isFetching} onClick={() => void query.refetch()}>{t('quality.refresh')}</Button>
      {query.isPending && <Loading />}<ErrorMessage error={query.error} />
      {data && <>
        <p className="help">{t('quality.asOf', { time: formatDateTime(data.asOf, locale), version: data.policyVersion })}</p>
        <div className="quality-list quality-scroll" role="region" aria-label={t('quality.title')} tabIndex={0}>{data.checks.map(row => <details className="quality-row" key={row.checkId}>
          <summary>{t(`check.${row.checkId}`)} <code>{row.checkId}</code> · {row.collected}/{row.subjects}
            {row.missing + row.unavailable > 0 && <> · {t('quality.missing')}: {row.missing + row.unavailable}</>}</summary>
          <dl className="quality-grid">{(['subjects', 'collected', 'missing', 'unavailable', 'stale'] as const).map(key =>
            <div className="quality-stat" key={key}><dt>{t(`quality.${key}`)}</dt><dd>{row[key]}</dd></div>)}</dl>
          <p className="help">{t('quality.lastObserved')}: {formatDateTime(row.lastObservedAt, locale)}</p>
          {row.reasons.length > 0 && <ul>{row.reasons.map(reason => <li key={reason.reasonCode}>
            <Reason code={reason.reasonCode} />: {reason.count}</li>)}</ul>}
        </details>)}</div>
      </>}
    </Section>
    {data && <><Section title={t('quality.compatibility')}>
      <Notice>{t('quality.capabilityHelp')}</Notice>
      <div className="quality-list quality-scroll" role="region" aria-label={t('quality.compatibility')} tabIndex={0}>{data.devices.length === 0 && <p>{t('quality.noDevices')}</p>}
        {data.devices.map(device => <article className="quality-row" key={device.deviceId}>
          <h3 className="wrap">{device.displayName}</h3><p>{device.platform} · {device.agentVersion ?? t('common.none')} · v{device.configSchemaVersion ?? '?'}</p>
          <p className="help">{t(device.capabilitiesDeclared ? 'quality.declared' : 'quality.legacy')}
            {' · '}{formatDateTime(device.capabilitiesObservedAt ?? device.lastSeenAt, locale)}</p>
          <Badge tone={device.unsupportedCheckIds.length ? 'warn' : 'neutral'}>
            {t(device.unsupportedCheckIds.length ? 'quality.upgrade' : 'quality.compatible')}</Badge>
          {device.unsupportedCheckIds.length > 0 && <p className="wrap"><code>{device.unsupportedCheckIds.join(', ')}</code></p>}
        </article>)}
      </div>
    </Section><Section title={t('quality.qualification')}>
      <Notice>{t('quality.qualificationHelp')}</Notice>
      <div className="quality-list quality-scroll" role="region" aria-label={t('quality.qualification')} tabIndex={0}>{data.qualification.map(row => <details className="quality-row" key={row.checkId}>
        <summary><code>{row.checkId}</code> {t(`check.${row.checkId}`)} · {row.contexts.length}</summary>
        {row.contexts.length === 0 ? <p>{t('quality.notRecorded')}</p> : row.contexts.map(context => <p key={`${context.environment}|${context.executionContext}|${context.evidence}`}>
          {context.environment} · {context.executionContext}<br /><span className="help">{context.evidence}</span></p>)}
        <dl className="quality-grid">{(['positiveNativeCase', 'negativeNativeCase', 'missingNativeCase'] as const).map(key =>
          <div className="quality-stat" key={key}><dt>{t(`quality.${key}`)}</dt><dd>{t(`quality.case.${row[key]}`)}</dd></div>)}</dl>
      </details>)}</div>
    </Section></>}
  </div>;
}
