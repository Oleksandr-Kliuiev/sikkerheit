import { Link } from 'react-router';
import { org, useFindingEvents, usePaged } from '../api/hooks';
import { query } from '../api/client';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { findingLink } from '../lib/atera-ticket';
import { dot, formatDateTime } from '../lib/format';
import { historyText } from '../lib/history';
import { verificationOutcome } from '../lib/verification';
import { subjectText } from './FindingDrawer';
import { Button, Dialog, Empty, ErrorMessage, Loading } from './ui';
import { Whole } from './Whole';

function ClosedRow({ finding }: { finding: Finding }) {
  const { t, locale } = useI18n();
  const events = useFindingEvents(finding.organizationId, finding.id);
  const closure = verificationOutcome(finding, events.data ?? []);
  return <li><Link className="inline-link" to={findingLink('', finding)}><Whole text={subjectText(finding, t)} /></Link>
    {events.isPending && <Loading />}<ErrorMessage error={events.error} onRetry={() => void events.refetch()} />
    {events.data && closure.kind !== 'open' && <p>{formatDateTime(closure.at, locale)}{dot}{closure.kind === 'verified'
      ? t('verdict.verified') : closure.eventType && closure.cause ? historyText(closure.eventType, closure.cause, t) : t('technical.resolved')}</p>}</li>;
}

export function ClosedCheckHistory({ organizationId, checkId, account, onClose }: {
  organizationId: string; checkId: string; account?: string; onClose: () => void;
}) {
  const { t, language } = useI18n();
  const result = usePaged<Finding>(['findings', organizationId, 'closed-check', checkId, language],
    org(organizationId) + '/findings' + query({ checkId, technicalState: 'resolved' }));
  const rows = result.data?.pages.flatMap(p => p.items).filter(f => !account || (f.subject.type === 'user' && f.subject.key === account));
  return <Dialog open title={t('finding.history') + dot + t(`check.${checkId}`)} onClose={onClose}>
    {result.isPending && <Loading />}<ErrorMessage error={result.error} onRetry={() => void result.refetch()} />
    {rows && (rows.length ? <ul className="event-list">{rows.map(f => <ClosedRow key={f.id} finding={f} />)}</ul> : <Empty>{t('closed.none')}</Empty>)}
    {result.hasNextPage && <Button busy={result.isFetchingNextPage} onClick={() => void result.fetchNextPage()}>{t('common.loadMore')}</Button>}
  </Dialog>;
}
