import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { useFindings, useOrganizations, useWeeklySummary, type FindingFilters } from '../api/hooks';
import type { Finding, FindingWeek } from '../api/types';
import { FindingDrawer } from '../components/FindingDrawer';
import { subjectText } from '../components/Findings';
import { Rich, Term } from '../components/Hint';
import { Icon } from '../components/Icon';
import { PageIntro } from '../components/PageIntro';
import { ErrorMessage, Loading } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { formatDate } from '../lib/format';
import { summarize } from '../lib/overview';
import { splitByWeek, weekStart } from '../lib/since-last';
import { useNow } from '../lib/use-now';

const openFilters: FindingFilters = { technicalState: ['open'] };
const criticalFilters: FindingFilters = { technicalState: ['open'], severity: ['critical'] };
const staleFilters: FindingFilters = { technicalState: ['open'], freshness: ['stale'] };
const shown = 6;
/** Pages of open findings (newest first) read to cover two weeks; the queue has the rest. */
const maxPages = 5;

/**
 * What changed since the last weekly report, with the report's own definitions (FindingWeek): new problems, problems
 * fixed and confirmed by a new collection, other closures that are not fixes, what is still open and what is unknown.
 * Built only from operations the API already has.
 */
export function SinceLastPage() {
  const { t, locale, language } = useI18n();
  const client = useQueryClient();
  const now = useNow();
  const weekly = useWeeklySummary(2);
  const organizations = useOrganizations();
  const open = useFindings(null, openFilters, language);
  const critical = useFindings(null, criticalFilters, language);
  const stale = useFindings(null, staleFilters, language);
  const [period, setPeriod] = useState<'now' | 'last'>('now');
  const [selected, setSelected] = useState<Finding | null>(null);
  const weeks = weekly.data?.weeks ?? [];
  const current = weeks.at(-1);
  const previous = weeks.at(-2);
  const week: FindingWeek | undefined = period === 'now' ? current : previous;
  const summary = useMemo(() => (organizations.data ? summarize(organizations.data, now) : null), [organizations.data, now]);
  const names = useMemo(() => new Map((organizations.data ?? []).map((item) => [item.organization.id, item.organization.name])), [organizations.data]);

  // Newest first: read on until the findings are older than the two weeks this page shows.
  const loaded = open.data?.pages.flatMap((page) => page.items) ?? [];
  const oldest = loaded.at(-1);
  const reachBack = previous ? weekStart(previous.week).getTime() : null;
  useEffect(() => {
    if (!open.hasNextPage || open.isFetchingNextPage || !oldest || reachBack === null) return;
    if ((open.data?.pages.length ?? 0) < maxPages && new Date(oldest.openedAt).getTime() >= reachBack) void open.fetchNextPage();
  }, [open, oldest, reachBack]);

  const fresh = week ? splitByWeek(loaded, week.week).inWeek : [];
  const older = week ? splitByWeek(critical.data?.pages[0]?.items ?? [], week.week).before : [];
  const unknown = stale.data?.pages[0]?.items ?? [];
  const unknownMore = Boolean(stale.data?.pages[0]?.nextCursor);
  const silent = (summary?.issues ?? []).filter((issue) => issue.kind !== 'no_sources');
  const number = (value: number | undefined) => (value === undefined ? '—' : String(value));
  const weekNumber = (item: FindingWeek | undefined) => (item ? Number(item.week.slice(6)) : '');

  function closed() {
    setSelected(null);
    void client.invalidateQueries({ queryKey: ['findings'] });
    void client.invalidateQueries({ queryKey: ['organizations'] });
  }

  const row = (finding: Finding, meta: string) => (
    <li key={`${finding.organizationId}/${finding.id}`}>
      <button type="button" className="attention-item" onClick={() => setSelected(finding)}>
        <span className={`attention-icon tone-${finding.severity === 'critical' ? 'bad' : 'warn'}`}>
          <Icon name={finding.severity === 'critical' ? 'critical' : 'warning'} />
        </span>
        <span className="attention-body">
          <span className="attention-title"><span className="visually-hidden">{t(`severity.${finding.severity}`)}: </span>{finding.title}</span>
          <span className="attention-meta">{meta}</span>
        </span>
        <Icon name="chevron" className="attention-chevron" />
      </button>
    </li>
  );
  const where = (finding: Finding) => `${names.get(finding.organizationId) ?? ''}\u00a0· ${subjectText(finding, t)}`;
  // A finding that came back says so, with the day it came back.
  const opened = (finding: Finding) => (finding.reopenedAt && Date.parse(finding.reopenedAt) > Date.parse(finding.openedAt)
    ? t('since.reopenedOn', { date: formatDate(finding.reopenedAt, locale) })
    : t('since.openedOn', { date: formatDate(finding.openedAt, locale) }));
  const more = (count: number, to: string, label: string) => (
    <p className="since-more">{count > 0 && <span className="muted">{t('since.more', { count })} · </span>}<Link className="inline-link" to={to}>{label}</Link></p>
  );
  // Which problems were fixed or closed is listed in the weekly report; this week's report comes when the week is over.
  const listedLater = period === 'last' ? more(0, '/reports', t('since.seeReports')) : <p className="since-extra">{t('since.whichLater')}</p>;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 tabIndex={-1}>{t('since.title')}</h1>
          <p className="page-sub">{t('since.lead')}</p>
        </div>
      </div>
      <PageIntro page="since" title={t('intro.since.title')} lines={[
        <Rich key="1" text={t('intro.since.1')} parts={{ verified: <Term word="verifisert" inline /> }} />,
        <Rich key="2" text={t('intro.since.2')} parts={{ other: <Term word="andreLukkinger" /> }} />,
        <Rich key="3" text={t('intro.since.3')} parts={{ unknown: <Term word="ukjent" /> }} />,
        t('intro.since.4'),
      ]} />
      <ErrorMessage error={weekly.error ?? open.error ?? organizations.error}
        onRetry={() => { void weekly.refetch(); void open.refetch(); void organizations.refetch(); }} />
      <div className="since-period">
        <span className="since-period-label" id="since-period">{t('since.period')}</span>
        <div className="segmented-control" role="group" aria-labelledby="since-period">
          <button type="button" className="segment" aria-pressed={period === 'now'} onClick={() => setPeriod('now')}>
            {t('since.weekNow', { week: weekNumber(current) })}
          </button>
          <button type="button" className="segment" aria-pressed={period === 'last'} disabled={!previous} onClick={() => setPeriod('last')}>
            {t('since.weekLast', { week: weekNumber(previous) })}
          </button>
        </div>
      </div>
      {weekly.isPending && <Loading />}
      {!weekly.isPending && !week && <p className="help">{t('since.notYet')}</p>}
      {week && (
        <div className="since-grid">
          <Block tone="bad" icon="critical" title={t('since.new.title')} value={number(week.opened)} text={t('since.new.text')}
            extra={week.openedOther > 0 ? t('since.new.other', { count: week.openedOther }) : undefined} />
          <Block tone="good" icon="ok" title={<Term word="verifisert" />} value={number(week.verified)} text={t('since.better.text')}>
            {listedLater}
          </Block>
          <Block tone="info" icon="info" title={<Term word="andreLukkinger" />} value={number(week.closedOther)} text={t('since.other.text')}>
            {listedLater}
          </Block>
          <Block tone="warn" icon="unknown" title={t('since.unknown.title')} value={stale.isPending ? '—' : `${unknown.length}${unknownMore ? '+' : ''}`}
            text={t('since.unknown.text')}>
            {unknown.length > 0 && more(0, '/findings?view=stale', t('since.seeStale'))}
          </Block>
        </div>
      )}
      {week && (
        <div className="since-details">
          <section className="card" aria-labelledby="since-new-list">
            <header className="card-header">
              <h2 id="since-new-list">{t('since.new.listTitle')}</h2>
              {!open.isPending && <Count value={fresh.length} />}
            </header>
            <p className="help">{t('since.new.listHelp')}</p>
            {open.isPending ? <Loading /> : fresh.length > 0 ? <>
              <ul className="attention-list">{fresh.slice(0, shown).map((finding) => row(finding, `${where(finding)}\u00a0· ${opened(finding)}`))}</ul>
              {more(fresh.length - shown, '/findings', t('since.seeQueue'))}
            </> : <p className="help">{week.opened > 0 ? t('since.new.allClosed') : t('since.new.none')}</p>}
          </section>
          <section className="card" aria-labelledby="since-silent">
            <header className="card-header">
              <h2 id="since-silent">{t('since.unknown.customers')}</h2>
              {summary && <Count value={new Set(silent.map((issue) => issue.organizationId)).size} />}
            </header>
            {silent.length === 0 ? <p className="help">{t('since.unknown.allFresh')}</p> : (
              <ul className="since-customers">
                {silent.slice(0, shown).map((issue) => (
                  <li key={`${issue.organizationId}/${issue.kind}`}>
                    <Link className="inline-link" to={`/organizations/${encodeURIComponent(issue.organizationId)}${issue.kind === 'devices_stale' ? '/devices' : ''}`}>
                      {issue.name}
                    </Link>
                    <span className="muted">{'\u00a0· '}{t(`overview.issue.${issue.kind}`, { stale: issue.staleDevices ?? 0, devices: issue.devices ?? 0 })}</span>
                  </li>
                ))}
              </ul>
            )}
            {silent.length > 0 && more(silent.length - shown, '/organizations', t('since.seeCustomers'))}
          </section>
        </div>
      )}
      {week && (
        <section className="card since-open" aria-labelledby="since-open-title">
          <header className="card-header">
            <h2 id="since-open-title">{t('since.open.title')}</h2>
            {!critical.isPending && <Count value={older.length} more={Boolean(critical.data?.pages[0]?.nextCursor)} />}
          </header>
          <p className="help">{t('since.open.text')}</p>
          {/* Only the newest page is read; with more critical problems the oldest ones are in the queue. */}
          {critical.data?.pages[0]?.nextCursor && <p className="help">{t('since.open.partial', { count: critical.data.pages[0].items.length })}</p>}
          {critical.isPending ? <Loading /> : older.length === 0 ? <p className="help">{t('since.open.none')}</p> : <>
            <ul className="attention-list">{older.slice(0, shown).map((finding) => row(finding, `${where(finding)}\u00a0· ${opened(finding)}`))}</ul>
            {more(older.length - shown, '/findings?view=critical', t('since.seeQueue'))}
          </>}
        </section>
      )}
      {selected && (
        <FindingDrawer organizationId={selected.organizationId} findingId={selected.id}
          organizationName={names.get(selected.organizationId)} onClose={closed} />
      )}
    </>
  );
}

/** A count in a card header, said in words to a screen reader. */
function Count({ value, more = false }: { value: number; more?: boolean }) {
  const { t } = useI18n();
  const shownValue = `${value}${more ? '+' : ''}`;
  return <span className="muted small"><span aria-hidden="true">{shownValue}</span><span className="visually-hidden">{t('since.count', { count: shownValue })}</span></span>;
}

function Block({ tone, icon, title, value, text, extra, children }: {
  tone: 'bad' | 'warn' | 'good' | 'info'; icon: 'critical' | 'ok' | 'info' | 'unknown'; title: ReactNode; value: string; text: string;
  extra?: string; children?: ReactNode;
}) {
  return (
    <section className={`card since-block since-${tone}`}>
      <h2 className="since-block-title"><span className="stat-icon" aria-hidden="true"><Icon name={icon} /></span>{title}</h2>
      <p className="since-number">{value}</p>
      <p className="since-text">{text}</p>
      {(extra || children) && (
        <div className="since-block-foot">
          {extra && <p className="since-extra">{extra}</p>}
          {children}
        </div>
      )}
    </section>
  );
}
