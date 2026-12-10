import { Link } from 'react-router';
import { usePaged } from '../api/hooks';
import type { components } from '../api/schema';
import { Button, Empty, ErrorMessage, Loading } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { findingLink } from '../lib/atera-ticket';
import { formatDateTime } from '../lib/format';
import { weekRange } from '../lib/weekly';

export function VerifiedWeek({ week, names, reportWeek }: { week: string; names: Map<string, string>; reportWeek?: string }) {
  const { t, locale } = useI18n();
  const events = usePaged<components['schemas']['VerifiedFindingEvent']>(['verified-events', week],
    '/api/v1/findings/verified?week=' + encodeURIComponent(week));
  const rows = events.data?.pages.flatMap(page => page.items);
  return <>
    <div className="page-header"><div><h1 tabIndex={-1}>{t('overview.statVerified')}</h1>
      <p>{t('weekly.weekTitle', { week: Number(week.slice(-2)), range: weekRange(week, locale) })}</p></div></div>
    <p>{t('verified.eventsLead')}</p>
    {events.isPending && <Loading />}<ErrorMessage error={events.error} onRetry={() => void events.refetch()} />
    {rows && (rows.length ? <ul>{rows.map(event => <li key={event.organizationId + ':' + event.id}>
      <Link to={findingLink('', { id: event.findingId, organizationId: event.organizationId })}>{t(`check.${event.checkId}`)} · {event.subject}</Link>
      {' · '}{names.get(event.organizationId)} · <time dateTime={event.occurredAt}>{formatDateTime(event.occurredAt, locale)}</time>
    </li>)}</ul> : <Empty>{t('verified.none')}</Empty>)}
    {events.hasNextPage && <Button busy={events.isFetchingNextPage} onClick={() => void events.fetchNextPage()}>{t('common.loadMore')}</Button>}
    {reportWeek && <p><Link to={'/reports?week=' + reportWeek}>{t('verified.reports', { range: weekRange(reportWeek, locale) })}</Link></p>}
  </>;
}
