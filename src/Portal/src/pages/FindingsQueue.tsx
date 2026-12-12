import { Segments } from '../components/Segments';
import { useQueryClient } from '@tanstack/react-query';
import { useMemo } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useFinding, useOrganizations, useWeeklySummary, type FindingFilters } from '../api/hooks';
import { FindingDrawer } from '../components/FindingDrawer';
import { FindingGroupWalk } from '../components/FindingGroupWalk';
import { FindingsList } from '../components/Findings';
import { FreshnessLine } from '../components/FreshnessLine';
import { Rich, Term } from '../components/Hint';
import { PageIntro } from '../components/PageIntro';
import { QueueGroups } from '../components/QueueGroups';
import { useI18n } from '../i18n/i18n';
import { findingFromLink } from '../lib/atera-ticket';
import { summarize } from '../lib/overview';
import { parseWeekKey } from '../lib/weekly';
import { VerifiedWeek } from './VerifiedWeek';
import { useNow } from '../lib/use-now';

/** Entry points from the overview figures (?view=…); unknown values open the default «all open». */
const views: Record<string, FindingFilters> = {
  critical: { technicalState: ['open'] },
  warning: { technicalState: ['open'] },
  new: { technicalState: ['open'] },
  untracked: { technicalState: ['open'] },
  // «Ukjent nå» on «Siden sist»: open problems whose data is too old to confirm.
  stale: { technicalState: ['open'] },
};

/** The shared queue of all customers (FR-09). */
export function FindingsQueuePage() {
  const { t } = useI18n();
  const [params, setParams] = useSearchParams();
  const client = useQueryClient();
  const view = params.get('view') ?? '';
  // «Søk eller gå til» opens one check across all customers (?check=M365-002).
  const check = params.get('check');
  // The link in an Atera ticket opens that finding over the queue: its deviation while open, its panel once closed.
  const linked = findingFromLink(params.get('finding'));
  const organizations = useOrganizations();
  const week = params.get('verifiedWeek');
  // «Per kontroll» is the default; «Alle rader» keeps the list of single findings with its filters and saved views.
  const rows = params.get('list') === 'rows';
  function chooseList(next: boolean) {
    setParams((current) => {
      const updated = new URLSearchParams(current);
      if (next) updated.set('list', 'rows');
      else updated.delete('list');
      return updated;
    }, { replace: true });
  }
  const now = useNow();
  const summary = useMemo(() => (organizations.data ? summarize(organizations.data, now) : null), [organizations.data, now]);
  const names = useMemo(
    () => new Map((organizations.data ?? []).map((item) => [item.organization.id, item.organization.name])),
    [organizations.data],
  );
  if (week && parseWeekKey(week)) return <VerifiedWeekPage week={week} names={names} />;
  return (
    <>
      <div className="page-header daily-header">
        <div className="page-heading">
          <h1 tabIndex={-1} aria-label={t('findings.queueTitle')}>{t('nav.findings')}</h1>
          {check && (
            <p className="queue-scope">
              <span>{t('queue.check', { check, title: t(`check.${check}`) })}</span>
              <Link className="inline-link" to="/findings">{t('queue.allChecks')}</Link>
            </p>
          )}
        </div>
        <FreshnessLine summary={summary} updatedAt={organizations.dataUpdatedAt} />
      </div>
      <PageIntro compact page="findings" title={t('intro.findings.title')} lines={[
        t('intro.findings.1'),
        t('intro.findings.order'),
        <Rich key="2" text={t('intro.findings.2')} parts={{ status: <Term word="status" />, work: <Term word="arbeid" /> }} />,
        <Rich key="3" text={t('intro.findings.3')} parts={{ collection: <Term word="innsamling" inline /> }} />,
      ]} />
      <Segments className="findings-view-switch segmented-auto" aria-label={t('groups.viewLabel')}>
        <button type="button" className="segment" aria-pressed={!rows} onClick={() => chooseList(false)}>{t('groups.viewGroups')}</button>
        <button type="button" className="segment" aria-pressed={rows} onClick={() => chooseList(true)}>{t('groups.viewRows')}</button>
      </Segments>
      {rows
        ? <FindingsList key={`${check ?? ''}:${view}`} organizationId={null} organizationNames={names}
          scope={view === 'untracked' || view === 'new' || view === 'stale' || view === 'critical' || view === 'warning' ? view : undefined}
          initialFilters={check ? { technicalState: ['open'], checkId: [check] } : views[view]} />
        : <QueueGroups key={check ?? ''} names={names} check={check} />}
      {linked && (
        <LinkedFinding organizationId={linked.organizationId} findingId={linked.findingId} names={names}
          onClose={() => {
            setParams((current) => { current.delete('finding'); return current; }, { replace: true });
            void client.invalidateQueries({ queryKey: ['findings'] });
          }} />
      )}
    </>
  );
}

function VerifiedWeekPage({ week, names }: { week: string; names: Map<string, string> }) {
  const weeks = useWeeklySummary();
  const reportWeek = weeks.data?.weeks.filter(w => w.complete).at(-1)?.week;
  return <VerifiedWeek week={week} names={names} reportWeek={reportWeek} />;
}

/**
 * A persistent link names a single finding. An open one shows the deviation for that subject;
 * a closed one shows its panel: how it was closed and its history.
 */
function LinkedFinding({ organizationId, findingId, names, onClose }: {
  organizationId: string;
  findingId: string;
  names: Map<string, string>;
  onClose: () => void;
}) {
  const { language } = useI18n();
  const detail = useFinding(organizationId, findingId, language);
  const finding = detail.data?.finding;
  const listed = useMemo(() => (finding ? [finding] : []), [finding]);
  if (detail.isPending) return null;
  if (finding?.technicalState === 'open') return <FindingGroupWalk expand={false} findings={listed} start={finding} organizationNames={names} onClose={onClose} />;
  return <FindingDrawer organizationId={organizationId} findingId={findingId} organizationName={names.get(organizationId)} onClose={onClose} />;
}
