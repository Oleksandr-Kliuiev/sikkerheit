import { useConnection, useRuns } from '../../api/hooks';
import { Badge, ErrorMessage, Loading, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { dot, formatDateTime } from '../../lib/format';

export function CollectionSources({ organizationId }: { organizationId: string }) {
  const { t, locale } = useI18n();
  const connection = useConnection(organizationId); const runs = useRuns(organizationId);
  const latest = runs.data?.items[0];
  // A customer without a tenant has no Microsoft 365 areas to read; the PC data quality follows below.
  if (connection.data?.status === 'not_connected' && !latest) return null;
  return <Section title={t('connection.modules')}>
    <ErrorMessage error={connection.error ?? runs.error} />
    {(connection.isPending || runs.isPending) && <Loading />}
    {connection.data && <p>{t('connection.title')}: <Badge>{t(`connection.status.${connection.data.status}`)}</Badge>
      {dot}{t('connection.lastCollection')}: {formatDateTime(connection.data.lastCollectedAt, locale)}</p>}
    {latest && <p>{t('runs.title')}: {t(`runState.${latest.state}`)}
      {latest.failureCode && <>{dot}{t(`runFailure.${latest.failureCode}`)}</>}</p>}
    <ul>{connection.data?.capabilities.map(capability => <li key={capability.module}>
      {t(`module.${capability.module}`)}: {t(`capability.${capability.status}`)}</li>)}</ul>
  </Section>;
}
