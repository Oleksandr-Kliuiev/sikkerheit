import { Link } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { rowCountText, groupFindings } from '../lib/finding-groups';
import { inScope } from '../lib/queue-groups';
import { useAllOpenFindings, useFindings, type FindingFilters } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { focusNeighbour, neighboursOf } from '../lib/focus';
import { dot, formatDateTime } from '../lib/format';
import { prefersReducedMotion, useFlip } from '../lib/motion';
import { queueSorts, sortFindings, type QueueSort } from '../lib/queue-sort';
import { FindingWork } from './FindingAteraLink';
import { FindingDrawer, subjectText } from './FindingDrawer';
import { FindingGroupWalk } from './FindingGroupWalk';
import { FindingViews } from './FindingViews';
import { Term } from './Hint';
import { Icon } from './Icon';
import { Segments } from './Segments';
import { Badge, Button, ErrorMessage, Loading, SeverityBadge } from './ui';
import { Whole } from './Whole';

export { subjectText } from './FindingDrawer';

const findingKey = (finding: Pick<Finding, 'id' | 'organizationId'>) => `${finding.organizationId}:${finding.id}`;

const filterValues = {
  technicalState: ['open', 'resolved'],
  severity: ['critical', 'warning'],
  freshness: ['fresh', 'stale'],
  workflowState: ['new', 'risk_accepted', 'suppressed'],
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
export function FindingsList({ organizationId, organizationNames, initialFilters, scope }: {
  scope?: 'untracked' | 'new' | 'warning' | 'critical' | 'stale' | undefined;
  organizationId: string | null;
  organizationNames?: Map<string, string>;
  initialFilters?: FindingFilters;
}) {
  const { t, locale, language } = useI18n();
  const { staff: currentStaff } = useAuth();
  const client = useQueryClient();
  const [filters, setFilters] = useState<FindingFilters>(initialFilters ?? { technicalState: ['open'] });
  const [selected, setSelected] = useState<Finding | null>(null);
  // An open finding opens the deviation dialog of its check at its customer; a resolved one its own panel.
  const [walking, setWalking] = useState<Finding | null>(null);
  const [leaving, setLeaving] = useState<string | null>(null);
  const findings = useFindings(organizationId, filters, language, !scope);
  const allOpen = useAllOpenFindings(language, Boolean(scope));
  const source = scope ? allOpen : findings;
  const [sort, setSort] = useState<QueueSort>('severity');
  const sortLabel = useId();
  const items = useMemo(() => {
    if (!scope) return sortFindings(findings.data?.pages.flatMap(page => page.items) ?? [], sort);
    const groups = groupFindings(allOpen.data ?? [], row => subjectText(row, t));
    const scoped = groups.filter(group => inScope(group, scope)).flatMap(group => group.findings);
    const keys = Object.keys(filters) as (keyof FindingFilters)[];
    return sortFindings(scoped.filter(row => keys.every(key => !filters[key]?.length || filters[key]?.includes(row[key]))), sort);
  }, [scope, findings.data, sort, allOpen.data, filters, t]);
  const body = useRef<HTMLTableSectionElement>(null);
  const heading = useRef<HTMLParagraphElement>(null);
  const neighbours = useRef<Element[]>([]);
  useFlip(body, items.map(findingKey).join('|'));

  function toggle(name: keyof typeof filterValues, value: string) {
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
    row?.querySelector<HTMLButtonElement>('th .link-button')?.focus({ preventScroll: true });
    neighbours.current = neighboursOf(row);
    if (finding.technicalState === 'open') setWalking(finding);
    else setSelected(finding);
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

  const count = new Set(items.map(row => `${row.organizationId}:${row.checkId}`)).size;
  const more = !scope && findings.hasNextPage;
  const activeFilters = (Object.keys(filterValues) as (keyof typeof filterValues)[])
    .reduce((sum, name) => sum + (name === 'technicalState' && filters[name]?.length === 1 && filters[name]?.[0] === 'open' ? 0 : filters[name]?.length ?? 0), 0);
  return (
    <>
      <div className="rows-tools">
      <FindingViews key={currentStaff.entraUserId} filters={filters} onChange={setFilters}>
        {/* A new order moves the rows to their places (useFlip); the service order is «Alvorlighet». */}
        <div className="sort-control">
          <span className="sort-label" id={sortLabel}>{t('sort.label')}</span>
          <Segments className="segmented-auto" aria-labelledby={sortLabel}>
            {queueSorts.map((value) => (
              <button key={value} type="button" className="segment" aria-pressed={sort === value} onClick={() => setSort(value)}>
                {t(`sort.${value}`)}
              </button>
            ))}
          </Segments>
        </div>
      </FindingViews>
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
      {/* What the list under it holds: the count, the filters in force and the way back to all open rows. */}
      <div className="queue-scope active-filters">
        {scope && <span>{t(scope === 'new' || scope === 'stale' ? `queue.scopeLine.${scope}` : `queue.scope.${scope}`)}</span>}
        {source.data && <span>{more ? t('ux.checks', { n: `${count}+` }) : count === 1 ? t('ux.checkOne') : t('ux.checks', { n: count })}{dot}
          {more ? t('ux.rows', { n: `${items.length}+` }) : rowCountText(t, items.length)}</span>}
        {(Object.keys(filterValues) as (keyof typeof filterValues)[]).flatMap(name =>
          (filters[name] ?? []).map(value => <Badge key={name + value}>{t(`${valuePrefix[name]}.${value}`)}</Badge>))}
        {scope ? <Link className="inline-link" replace to="/findings?list=rows">{t('ux.clear')}</Link>
          : <Button variant="link" onClick={() => { setFilters({ technicalState: ['open'] }); setSort('severity'); }}>{t('ux.clear')}</Button>}
      </div>
      </div>
      {sort !== 'severity' && !scope && findings.hasNextPage && <p className="help sort-hint">{t('sort.loadedOnly', { count: items.length })}</p>}
      <p className="visually-hidden" tabIndex={-1} ref={heading}>{t('findings.listHeading')}</p>
      {source.isPending && <Loading />}
      <ErrorMessage error={source.error} onRetry={() => void source.refetch()} />
      {source.data && !source.isError && items.length === 0 && (
        <div className="empty empty-cairn">
          <Icon name="cairn" />
          <p>{t('findings.empty')}</p>
        </div>
      )}
      {items.length > 0 && (
        <div className="table-wrap queue-table">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('findings.severity')}</th>
                <th scope="col">{t('findings.check')}</th>
                {organizationNames && <th scope="col" className="col-wide">{t('findings.organization')}</th>}
                <th scope="col" className="col-wide">{t('findings.subject')}</th>
                {/* Two columns that are easy to mix up: what the data says and where the work is followed. */}
                <th scope="col" className="col-wide"><Term word="status">{t('findings.state')}</Term></th>
                <th scope="col"><Term word="arbeid">{t('findings.workflow')}</Term></th>
                <th scope="col" className="col-wide">{t('findings.opened')}</th>
              </tr>
            </thead>
            <tbody ref={body}>
              {items.map((finding) => {
                const key = findingKey(finding);
                return (
                  <tr key={key} data-flip={key} className={`clickable${leaving === key ? ' row-leaving' : ''}`}
                    onClick={(event) => {
                      // The title button becomes the opener, so focus comes back to this row when the drawer closes.
                      event.currentTarget.querySelector<HTMLElement>('.link-button')?.focus({ preventScroll: true });
                      open(finding, event.currentTarget);
                    }}>
                    <td>
                      <SeverityBadge severity={finding.severity} resolved={finding.technicalState === 'resolved'} />
                      {/* The whole row opens the deviation dialog (a resolved one its panel): hovering or focusing it darkens it and says so. */}
                      <span className="finding-row-overlay" aria-hidden="true">
                        {t(finding.technicalState === 'open' ? 'groups.action' : 'groups.actionDetails')}<Icon name="chevron" />
                      </span>
                    </td>
                    <th scope="row">
                      <button type="button" className="link-button" onClick={(event) => { event.stopPropagation(); open(finding, event.currentTarget.closest('tr')); }}>
                        <Whole text={finding.title} />
                      </button>
                      <span className="id">
                        <span className="mono">{finding.checkId}</span>
                        {organizationNames && <span className="row-customer">{dot}{organizationNames.get(finding.organizationId) ?? '—'}</span>}
                        {/* The PC or account has its own column on a wide screen; without it the rows of one check look the same. */}
                        <span className="row-subject">{dot}<Whole text={subjectText(finding, t)} /></span>
                      </span>
                    </th>
                    {organizationNames && <td className="col-wide">{organizationNames.get(finding.organizationId) ?? '—'}</td>}
                    <td className="wrap col-wide"><Whole text={subjectText(finding, t)} /></td>
                    <td className="col-wide">
                      {t(`technical.${finding.technicalState}`)}
                      {finding.technicalState === 'open' && finding.freshness === 'stale' && (
                        <>
                          {' '}
                          <Badge tone="warn">{t('freshness.stale')}</Badge>
                        </>
                      )}
                    </td>
                    <td><FindingWork finding={finding} /></td>
                    <td className="col-wide">{formatDateTime(finding.openedAt, locale)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {!scope && findings.hasNextPage && (
        <Button busy={findings.isFetchingNextPage} onClick={() => void findings.fetchNextPage()}>
          {t('common.loadMore')}
        </Button>
      )}
      {walking && (
        <FindingGroupWalk findings={items} start={walking} organizationNames={organizationNames}
          onClose={() => {
            setWalking(null);
            void client.invalidateQueries({ queryKey: ['findings'] });
            void client.invalidateQueries({ queryKey: ['organizations'] });
          }} />
      )}
      {selected && (
        <FindingDrawer organizationId={selected.organizationId} findingId={selected.id}
          organizationName={organizationNames?.get(selected.organizationId)}
          onClose={({ resolved }) => closed(selected, resolved)} />
      )}
    </>
  );
}
