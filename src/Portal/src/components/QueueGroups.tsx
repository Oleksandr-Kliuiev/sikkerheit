import { useFlip } from '../lib/motion';
import { Segments } from './Segments';
import { useQueryClient } from '@tanstack/react-query';
import { useId, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useAllOpenFindings, useWeeklySummary } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { groupFindings, type FindingGroup } from '../lib/finding-groups';
import { byCustomer, inScope, queueOrders, queueScope, queueScopes, type QueueOrder, type QueueScope } from '../lib/queue-groups';
import { subjectText } from './FindingDrawer';
import { scopeText } from './FindingGroupDialog';
import { FindingGroupRow } from './FindingGroups';
import { FindingGroupWalk } from './FindingGroupWalk';
import { Icon } from './Icon';
import { ErrorMessage, Loading } from './ui';
import { dot } from '../lib/format';

/**
 * The queue of all customers, one row per check at a customer (owner review 2026-12-09: 122 single rows hid that they
 * were 36 deviations). The order is the one of the reports: severity, then the priority of the check, then age. A row
 * opens the deviation dialog with every PC or account; «Forrige» and «Neste» follow the list as shown.
 */
export function QueueGroups({ names, check }: { names: Map<string, string>; check: string | null }) {
  const { t, language, locale } = useI18n();
  const client = useQueryClient();
  const [params, setParams] = useSearchParams();
  const open = useAllOpenFindings(language);
  const summary = useWeeklySummary();
  const latest = summary.data?.weeks?.at(-1);
  const list = useRef<HTMLDivElement>(null);
  const scope = queueScope(params.get('view'));
  const order: QueueOrder = params.get('order') === 'customer' ? 'customer' : 'priority';
  function setOrder(next: QueueOrder) {
    const updated = new URLSearchParams(params);
    if (next === 'priority') updated.delete('order'); else updated.set('order', next);
    setParams(updated, { replace: true });
  }
  const applied = Number(scope !== 'all') + Number(order !== 'priority') + Number(!!check);
  const [walking, setWalking] = useState<FindingGroup | null>(null);
  const scopeLabel = useId();
  const orderLabel = useId();

  const groups = useMemo(() => {
    const all = groupFindings(open.data ?? [], (item: Finding) => subjectText(item, t));
    return check ? all.filter((group) => group.checkId === check) : all;
  }, [open.data, check, t]);
  const visible = useMemo(() => groups.filter((group) => inScope(group, scope)), [groups, scope]);
  const customerName = (organizationId: string) => names.get(organizationId) ?? '—';
  const sections = order === 'customer' ? byCustomer(visible, customerName, locale) : null;
  // «Forrige» and «Neste» walk the rows in the order they stand on the page.
  const listed = useMemo(() => (sections ? sections.flatMap((section) => section.groups) : visible).flatMap((group) => group.findings), [sections, visible]);
  useFlip(list, order + ':' + visible.map((group) => group.key).join('|'));
  const points = visible.reduce((sum, group) => sum + group.findings.length, 0);
  const customers = new Set(visible.map((group) => group.organizationId)).size;

  function choose(next: QueueScope) {
    setParams((current) => {
      const updated = new URLSearchParams(current);
      if (next === 'all') updated.delete('view');
      else updated.set('view', next);
      return updated;
    }, { replace: true });
  }

  const row = (group: FindingGroup, customer: boolean) => (
    <li key={group.key} data-flip={group.key}>
      <FindingGroupRow group={group} scope={scopeText(group, t)} customer={customer ? customerName(group.organizationId) : undefined}
        onOpen={() => setWalking(group)} />
    </li>
  );
  const entry = scope === 'new' || scope === 'stale';
  const everything = new URLSearchParams(params);
  everything.delete('view');
  return (
    <div ref={list} className="finding-groups queue-groups">
      {entry && (
        <p className="queue-scope">
          <span>{t(`queue.scopeLine.${scope}`)}</span>
          <Link className="inline-link" replace to={{ search: everything.toString() }}>{t('queue.scopeAll')}</Link>
        </p>
      )}
      <div className="queue-quick">
        {(['critical', 'untracked'] as const).map(value => <button type="button" key={value}
          aria-pressed={scope === value} onClick={() => choose(scope === value ? 'all' : value)}>
          {t(`queue.scope.${value}`)}{open.data && `\u00a0${groups.filter(group => inScope(group, value)).length}`}
        </button>)}
        {applied > 0 && <Link className="inline-link" replace to="/findings">{t('ux.clear')}</Link>}
      </div>
      <details className="queue-options">
        <summary>{t('ux.filters')}{dot}{applied}{scope === 'warning' && `${dot}${t('queue.scope.warning')}`}
          {order === 'customer' && `${dot}${t('queue.order.customer')}`}</summary>
      <div className="list-tools list-tools-queue">
        <span className="visually-hidden" id={scopeLabel}>{t('queue.scopeLabel')}</span>
        <div className="filter-scroll">
          <Segments className="segmented-auto" aria-labelledby={scopeLabel}>
            {queueScopes.filter(value => value === 'all' || value === 'warning').map((value) => (
              <button key={value} type="button" className="segment" aria-pressed={scope === value} onClick={() => choose(value)}>
                {t(`queue.scope.${value}`)}{open.data && <span className="count-pill">{groups.filter((group) => inScope(group, value)).length}</span>}
              </button>
            ))}
            {!check && latest && (
              <Link className="segment verified-link" to={`/findings?verifiedWeek=${latest.week}`}>
                {t('queue.verifiedWeek', { week: Number(latest.week.slice(-2)) })}<span className="count-pill">{latest.verified}</span>
              </Link>
            )}
          </Segments>
        </div>
        <div className="sort-control">
          <span className="sort-label" id={orderLabel}>{t('sort.label')}</span>
          <Segments className="segmented-auto" aria-labelledby={orderLabel}>
            {queueOrders.map((value) => (
              <button key={value} type="button" className="segment" aria-pressed={order === value} onClick={() => setOrder(value)}>
                {t(`queue.order.${value}`)}
              </button>
            ))}
          </Segments>
        </div>
      </div>
      </details>
      {open.isPending && <Loading />}
      <ErrorMessage error={open.error} onRetry={() => void open.refetch()} />
      {open.data && (
        <p className="help queue-count" role="status">
          {visible.length > 0 && t('queue.count', { count: visible.length, points, customers })}
          {visible.length > 0 && order === 'priority' && <span className="queue-order-help"> {t('queue.orderHelp')}</span>}
        </p>
      )}
      {open.data && !open.isError && visible.length === 0 && (
        <div className="empty empty-cairn">
          <Icon name="cairn" />
          <p>{t(groups.length === 0 ? 'groups.empty' : 'queue.emptyScope')}</p>
        </div>
      )}
      {sections
        ? sections.map((section) => (
          <section key={section.organizationId} className="queue-customer" aria-labelledby={`queue-customer-${section.organizationId}`}>
            <h2 id={`queue-customer-${section.organizationId}`}>
              <Link to={`/organizations/${encodeURIComponent(section.organizationId)}/findings`}>{section.name}</Link>
              <span className="count-pill">{section.groups.length}</span>
            </h2>
            <ul className="finding-rows">{section.groups.map((group) => row(group, false))}</ul>
          </section>
        ))
        : visible.length > 0 && <ul className="finding-rows" aria-label={t('queue.listLabel')}>{visible.map((group) => row(group, true))}</ul>}
      {walking && (
        <FindingGroupWalk expand={false} findings={listed} start={walking} organizationNames={names}
          onClose={() => {
            setWalking(null);
            void client.invalidateQueries({ queryKey: ['findings'] });
            void client.invalidateQueries({ queryKey: ['organizations'] });
          }} />
      )}
    </div>
  );
}
