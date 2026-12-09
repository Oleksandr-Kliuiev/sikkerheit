import { useQueryClient } from '@tanstack/react-query';
import { useMemo } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useFinding, useOrganizations, type FindingFilters } from '../api/hooks';
import { FindingDrawer } from '../components/FindingDrawer';
import { FindingGroupWalk } from '../components/FindingGroupWalk';
import { FindingsList } from '../components/Findings';
import { FreshnessLine } from '../components/FreshnessLine';
import { Rich, Term } from '../components/Hint';
import { PageIntro } from '../components/PageIntro';
import { useI18n } from '../i18n/i18n';
import { findingFromLink } from '../lib/atera-ticket';
import { summarize } from '../lib/overview';
import { useNow } from '../lib/use-now';

/** Entry points from the overview figures (?view=…); unknown values open the default «all open». */
const views: Record<string, FindingFilters> = {
  critical: { technicalState: ['open'], severity: ['critical'] },
  warning: { technicalState: ['open'], severity: ['warning'] },
  new: { technicalState: ['open'], severity: ['critical'], workflowState: ['new'] },
  // «Ukjent nå» on «Siden sist»: open problems whose data is too old to confirm.
  stale: { technicalState: ['open'], freshness: ['stale'] },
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
  const now = useNow();
  const summary = useMemo(() => (organizations.data ? summarize(organizations.data, now) : null), [organizations.data, now]);
  const names = useMemo(
    () => new Map((organizations.data ?? []).map((item) => [item.organization.id, item.organization.name])),
    [organizations.data],
  );
  return (
    <>
      <div className="page-header">
        <div>
          <h1 tabIndex={-1}>{t('findings.queueTitle')}</h1>
          {summary && <p className="page-sub">{t('queue.summary', { count: summary.critical + summary.warning, customers: summary.withFindings })}</p>}
          {check && (
            <p className="queue-scope">
              <span>{t('queue.check', { check, title: t(`check.${check}`) })}</span>
              <Link className="inline-link" to="/findings">{t('queue.allChecks')}</Link>
            </p>
          )}
        </div>
        <FreshnessLine summary={summary} updatedAt={organizations.dataUpdatedAt} />
      </div>
      <PageIntro page="findings" title={t('intro.findings.title')} lines={[
        <Rich key="1" text={t('intro.findings.1')} parts={{ tenant: <Term word="tenant" inline /> }} />,
        <Rich key="2" text={t('intro.findings.2')} parts={{ status: <Term word="status" />, work: <Term word="arbeid" /> }} />,
        <Rich key="3" text={t('intro.findings.3')} parts={{ collection: <Term word="innsamling" inline /> }} />,
      ]} />
      <FindingsList key={check ? `check:${check}` : view} organizationId={null} organizationNames={names}
        initialFilters={check ? { technicalState: ['open'], checkId: [check] } : views[view]} />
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

/**
 * One finding by its link. An open one shows the deviation dialog of its check at its customer, with every PC or account;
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
  if (finding?.technicalState === 'open') return <FindingGroupWalk findings={listed} start={finding} organizationNames={names} onClose={onClose} />;
  return <FindingDrawer organizationId={organizationId} findingId={findingId} organizationName={names.get(organizationId)} onClose={onClose} />;
}
