import { useMemo } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useOrganizations, type FindingFilters } from '../api/hooks';
import { FindingsList } from '../components/Findings';
import { FreshnessLine } from '../components/FreshnessLine';
import { useI18n } from '../i18n/i18n';
import { summarize } from '../lib/overview';
import { useNow } from '../lib/use-now';

/** Entry points from the overview figures (?view=…); unknown values open the default «all open». */
const views: Record<string, FindingFilters> = {
  critical: { technicalState: ['open'], severity: ['critical'] },
  warning: { technicalState: ['open'], severity: ['warning'] },
  new: { technicalState: ['open'], severity: ['critical'], workflowState: ['new'] },
  mine: { technicalState: ['open'], assignedTo: 'me' },
  overdue: { technicalState: ['open'], overdue: 'true' },
};

/** The shared queue of all customers (FR-09). */
export function FindingsQueuePage() {
  const { t } = useI18n();
  const [params] = useSearchParams();
  const view = params.get('view') ?? '';
  // «Søk eller gå til» opens one check across all customers (?check=M365-002).
  const check = params.get('check');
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
      <FindingsList key={check ? `check:${check}` : view} organizationId={null} organizationNames={names}
        initialFilters={check ? { technicalState: ['open'], checkId: [check] } : views[view]} />
    </>
  );
}
