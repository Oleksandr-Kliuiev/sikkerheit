import { Link } from 'react-router';
import { usePaged } from '../api/hooks';
import type { components } from '../api/schema';
import { Button, Empty, ErrorMessage, Loading } from '../components/ui';
import { Whole } from '../components/Whole';
import { useI18n } from '../i18n/i18n';
import { findingLink } from '../lib/atera-ticket';
import { dot, formatDateTime, unbroken } from '../lib/format';
import { weekRange } from '../lib/weekly';

export function VerifiedWeek({ week, names, reportWeek }: { week: string; names: Map<string, string>; reportWeek?: string }) {
  const { t, locale } = useI18n();
  const events = usePaged<components['schemas']['VerifiedFindingEvent']>(['verified-events', week],
    '/api/v1/findings/verified?week=' + encodeURIComponent(week));
  const rows = events.data?.pages.flatMap(page => page.items);
  return <>
    <div className="page-header daily-header"><div className="page-heading"><h1 tabIndex={-1}>{t('overview.statVerified')}</h1>
      <p className="page-sub">{t('weekly.weekTitle', { week: Number(week.slice(-2)), range: weekRange(week, locale) })}</p></div></div>
    <p className="muted">{t('verified.eventsLead')}</p>
    {events.isPending && <Loading />}<ErrorMessage error={events.error} onRetry={() => void events.refetch()} />
    {rows && (rows.length ? <ul className="event-list card">{rows.map(event => <li key={event.organizationId + ':' + event.id}>
      <Link className="inline-link" to={findingLink('', { id: event.findingId, organizationId: event.organizationId })}><Whole text={`${t(`check.${event.checkId}`)}${dot}${event.subject}`} /></Link>
      {' '}<span>{names.get(event.organizationId)}</span>{' '}<time dateTime={event.occurredAt}>{formatDateTime(event.occurredAt, locale)}</time>
    </li>)}</ul> : <Empty>{t('verified.none')}</Empty>)}
    {events.hasNextPage && <Button busy={events.isFetchingNextPage} onClick={() => void events.fetchNextPage()}>{t('common.loadMore')}</Button>}
    {reportWeek && <p><Link className="inline-link" to={'/reports?week=' + reportWeek}>{t('verified.reports', { range: unbroken(weekRange(reportWeek, locale)) })}</Link></p>}
  </>;
}
