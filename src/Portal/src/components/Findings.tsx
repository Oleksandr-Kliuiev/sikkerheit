import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useFindings, type FindingFilters } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { BULK_FINDING_LIMIT, canBulkWork, findingKey } from '../lib/bulk-finding-work';
import { focusNeighbour, neighboursOf } from '../lib/focus';
import { formatDateTime } from '../lib/format';
import { prefersReducedMotion, useFlip } from '../lib/motion';
import { queueSorts, sortFindings, type QueueSort } from '../lib/queue-sort';
import { useNow } from '../lib/use-now';
import { BulkFindingWork } from './BulkFindingWork';
import { FindingDrawer, subjectText } from './FindingDrawer';
import { FindingViews } from './FindingViews';
import { Icon } from './Icon';
import { Badge, Button, ErrorMessage, Loading, SeverityBadge } from './ui';

export { subjectText } from './FindingDrawer';

const filterValues = {
  technicalState: ['open', 'resolved'],
  severity: ['critical', 'warning'],
  freshness: ['fresh', 'stale'],
  workflowState: ['new', 'in_progress', 'risk_accepted', 'suppressed'],
} as const;

const filterLabels: Record<keyof typeof filterValues, string> = {
  technicalState: 'findings.filterState',
  severity: 'findings.filterSeverity',
  freshness: 'findings.filterFreshness',
  workflowState: 'findings.filterWorkflow',
};

const valuePrefix: Record<keyof typeof filterValues, string> = {
  technicalState: 'technical',
  severity: 'severity',
  freshness: 'freshness',
  workflowState: 'workflow',
};

/** Findings of one organization or the shared queue of all (FR-06, FR-09). */
export function FindingsList({ organizationId, organizationNames, initialFilters }: {
  organizationId: string | null;
  organizationNames?: Map<string, string>;
  initialFilters?: FindingFilters;
}) {
  const { t, locale, language } = useI18n();
  const { canWork, staff: currentStaff } = useAuth();
  const client = useQueryClient();
  const now = useNow();
  const [filters, setFilters] = useState<FindingFilters>(initialFilters ?? { technicalState: ['open'] });
  const [selected, setSelected] = useState<Finding | null>(null);
  const [leaving, setLeaving] = useState<string | null>(null);
  const [workSelection, setWorkSelection] = useState<Map<string, Finding>>(new Map());
  const findings = useFindings(organizationId, filters, language, currentStaff.entraUserId);
  const [sort, setSort] = useState<QueueSort>('severity');
  const sortLabel = useId();
  const items = useMemo(() => sortFindings(findings.data?.pages.flatMap((page) => page.items) ?? [], sort), [findings.data, sort]);
  const body = useRef<HTMLTableSectionElement>(null);
  const heading = useRef<HTMLParagraphElement>(null);
  const neighbours = useRef<Element[]>([]);
  useFlip(body, items.map(findingKey).join('|'));

  function toggle(name: keyof typeof filterValues, value: string) {
    setWorkSelection(new Map());
    setFilters((current) => {
      const values = new Set(current[name] ?? []);
      if (values.has(value)) {
        values.delete(value);
      } else {
        values.add(value);
      }
      return { ...current, [name]: [...values] };
    });
  }

  function open(finding: Finding, row: Element | null) {
    neighbours.current = neighboursOf(row);
    setSelected(finding);
  }

  /** A verified finding plays out of the open queue before the list is read again. */
  function closed(finding: Finding, resolved: boolean) {
    setSelected(null);
    const reread = () => {
      setLeaving(null);
      void client.invalidateQueries({ queryKey: ['findings'] });
      void client.invalidateQueries({ queryKey: ['organizations'] });
    };
    if (!resolved) {
      reread();
      return;
    }
    setLeaving(findingKey(finding));
    window.setTimeout(reread, prefersReducedMotion() ? 0 : 420);
  }

  // Runs after the drawer has given focus back to the row it was opened from; that row is leaving (or has left).
  useEffect(() => {
    if (leaving) focusNeighbour(neighbours.current, '.link-button', heading.current);
  }, [leaving]);

  const loadedForBulk = items.filter(canBulkWork).slice(0, BULK_FINDING_LIMIT);
  const activeFilters = (Object.keys(filterValues) as (keyof typeof filterValues)[])
    .reduce((sum, name) => sum + (name === 'technicalState' && filters[name]?.length === 1 && filters[name]?.[0] === 'open' ? 0 : filters[name]?.length ?? 0), 0);
  return (
    <>
      <FindingViews key={currentStaff.entraUserId} filters={filters} onChange={(next) => { setFilters(next); setWorkSelection(new Map()); }} />
      <div className="list-tools list-tools-queue">
      <details className="filters-details">
        <summary>{t('findings.moreFilters')}{activeFilters > 0 && <span className="count-pill">{activeFilters}</span>}</summary>
        <div className="filters" role="group">
          {(Object.keys(filterValues) as (keyof typeof filterValues)[]).map((name) => (
            <fieldset key={name} className="filter">
              <legend>{t(filterLabels[name])}</legend>
              {filterValues[name].map((value) => (
                <label key={value} className="chip">
                  <input type="checkbox" checked={filters[name]?.includes(value) ?? false} onChange={() => toggle(name, value)} />
                  {t(`${valuePrefix[name]}.${value}`)}
                </label>
              ))}
            </fieldset>
          ))}
        </div>
      </details>
      {/* A new order moves the rows to their places (useFlip); the service order is «Alvorlighet». */}
      <div className="sort-control">
        <span className="sort-label" id={sortLabel}>{t('sort.label')}</span>
        <div className="segmented-control segmented-auto" role="group" aria-labelledby={sortLabel}>
          {queueSorts.map((value) => (
            <button key={value} type="button" className="segment" aria-pressed={sort === value} onClick={() => setSort(value)}>
              {t(`sort.${value}`)}
            </button>
          ))}
        </div>
      </div>
      </div>
      {sort !== 'severity' && findings.hasNextPage && <p className="help sort-hint">{t('sort.loadedOnly', { count: items.length })}</p>}
      <p className="visually-hidden" tabIndex={-1} ref={heading}>{t('findings.listHeading')}</p>
      {findings.isPending && <Loading />}
      <ErrorMessage error={findings.error} onRetry={() => void findings.refetch()} />
      {findings.data && items.length === 0 && (
        <div className="empty empty-cairn">
          <Icon name="cairn" />
          <p>{t('findings.empty')}</p>
        </div>
      )}
      {canWork && <BulkFindingWork selected={[...workSelection.values()]} organizationNames={organizationNames} onClear={() => setWorkSelection(new Map())} />}
      {items.length > 0 && (
        <div className="table-wrap queue-table">
          <table className="table">
            <thead>
              <tr>
                {canWork && <th scope="col" className="col-select"><input type="checkbox" aria-label={t('bulk.selectLoaded')}
                  disabled={!items.some(canBulkWork)} checked={loadedForBulk.length > 0 && loadedForBulk.every((finding) => workSelection.has(findingKey(finding)))}
                  onChange={(event) => setWorkSelection(event.target.checked
                    ? new Map(loadedForBulk.map((finding) => [findingKey(finding), finding])) : new Map())} /></th>}
                <th scope="col">{t('findings.severity')}</th>
                <th scope="col">{t('findings.check')}</th>
                {organizationNames && <th scope="col" className="col-wide">{t('findings.organization')}</th>}
                <th scope="col" className="col-wide">{t('findings.subject')}</th>
                <th scope="col" className="col-wide">{t('findings.state')}</th>
                <th scope="col">{t('findings.workflow')}</th>
                <th scope="col" className="col-wide">{t('findings.opened')}</th>
                <th scope="col">{t('findings.due')}</th>
              </tr>
            </thead>
            <tbody ref={body}>
              {items.map((finding) => {
                const key = findingKey(finding);
                const overdue = canBulkWork(finding) && finding.dueAt !== null && Date.parse(finding.dueAt) < now;
                return (
                  <tr key={key} data-flip={key} className={`clickable${workSelection.has(key) ? ' selected' : ''}${leaving === key ? ' row-leaving' : ''}`}
                    onClick={(event) => {
                      // The title button becomes the opener, so focus comes back to this row when the drawer closes.
                      event.currentTarget.querySelector<HTMLElement>('.link-button')?.focus({ preventScroll: true });
                      open(finding, event.currentTarget);
                    }}>
                    {canWork && <td className="col-select" onClick={(event) => event.stopPropagation()}><input type="checkbox"
                      aria-label={t('bulk.selectFinding', { title: finding.title })} checked={workSelection.has(key)}
                      disabled={!canBulkWork(finding) || (!workSelection.has(key) && workSelection.size >= BULK_FINDING_LIMIT)}
                      onChange={(event) => {
                        const checked = event.target.checked;
                        setWorkSelection((current) => {
                          const next = new Map(current);
                          if (checked) next.set(key, finding); else next.delete(key);
                          return next;
                        });
                      }} /></td>}
                    <td>
                      <SeverityBadge severity={finding.severity} resolved={finding.technicalState === 'resolved'} />
                    </td>
                    <th scope="row">
                      <button type="button" className="link-button" onClick={(event) => { event.stopPropagation(); open(finding, event.currentTarget.closest('tr')); }}>
                        {finding.title}
                      </button>
                      <span className="id">
                        <span className="mono">{finding.checkId}</span>
                        {organizationNames && <span className="row-customer"> · {organizationNames.get(finding.organizationId) ?? '—'}</span>}
                      </span>
                    </th>
                    {organizationNames && <td className="col-wide">{organizationNames.get(finding.organizationId) ?? '—'}</td>}
                    <td className="wrap col-wide">{subjectText(finding, t)}</td>
                    <td className="col-wide">
                      {t(`technical.${finding.technicalState}`)}
                      {finding.technicalState === 'open' && finding.freshness === 'stale' && (
                        <>
                          {' '}
                          <Badge tone="warn">{t('freshness.stale')}</Badge>
                        </>
                      )}
                    </td>
                    <td><Badge tone={finding.workflowState === 'in_progress' ? 'info' : 'neutral'}>{t(`workflow.${finding.workflowState}`)}</Badge></td>
                    <td className="col-wide">{formatDateTime(finding.openedAt, locale)}</td>
                    <td className={overdue ? 'due-over' : finding.dueAt ? undefined : 'due-none'}>
                      {formatDateTime(finding.dueAt, locale)}{' '}
                      {overdue && <Badge tone="bad">{t('findings.overdue')}</Badge>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {findings.hasNextPage && (
        <Button busy={findings.isFetchingNextPage} onClick={() => void findings.fetchNextPage()}>
          {t('common.loadMore')}
        </Button>
      )}
      {selected && (
        <FindingDrawer organizationId={selected.organizationId} findingId={selected.id}
          organizationName={organizationNames?.get(selected.organizationId)}
          onClose={({ resolved }) => closed(selected, resolved)} />
      )}
    </>
  );
}
