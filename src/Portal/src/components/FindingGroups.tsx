import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useOpenFindings } from '../api/hooks';
import { useI18n } from '../i18n/i18n';
import { ageInDays, findingAreas, groupFindings, type FindingArea, type FindingGroup } from '../lib/finding-groups';
import { ateraTicketNumber, isDecided } from '../lib/atera-ticket';
import { allDecided } from '../lib/group-follow-up';
import { ticketCoverage } from '../lib/queue-groups';
import { subjectText } from './FindingDrawer';
import { FindingGroupDialog, scopeText } from './FindingGroupDialog';
import { ClosedCheckHistory } from './ClosedCheckHistory';
import { Icon } from './Icon';
import { Badge, ErrorMessage, Loading, SeverityBadge } from './ui';

type AreaFilter = 'all' | FindingArea;

const rowId = (checkId: string) => `finding-group-${checkId}`;

/**
 * One deviation as a row: what is wrong, a second line (where, or what to do), severity and age. The whole row is the
 * button; hovering or focusing it darkens it and says what it does.
 */
export function FindingGroupRow({ group, scope, customer, id, onOpen }: {
  group: FindingGroup;
  scope: string;
  /** The queue of all customers names the customer before the PCs or accounts. */
  customer?: string;
  id?: string;
  onOpen: () => void;
}) {
  const { t, locale } = useI18n();
  const tickets = ticketCoverage(group.findings);
  const number = tickets.url ? ateraTicketNumber(tickets.url) : null;
  const days = ageInDays(group.openedAt);
  const decided = group.findings.filter(isDecided).length;
  return (
    <button type="button" id={id} className={`finding-row finding-row-${group.severity}`} onClick={onOpen}>
      <span className="finding-row-bar" aria-hidden="true" />
      <span className="finding-row-main">
        <span className="finding-row-title">{group.title}</span>
        <span className="finding-row-scope">
          {/* Accepted for every PC or account: nobody is going to fix it before the review date. */}
          {allDecided(group.findings) && <><Badge tone="info">{t('workflow.risk_accepted')}</Badge>{' '}</>}
          {/* Accepted for some: the rest came later or were left out, and still wait for a fix or a decision. */}
          {decided > 0 && decided < group.findings.length && (
            <><Badge tone="info">{t('groups.partlyAccepted', { decided, total: group.findings.length })}</Badge>{' '}</>
          )}
          {/* Someone follows the work already: the ticket, or how many of the PCs to fix have one. */}
          {tickets.linked > 0 && (
            <><Badge>{tickets.linked < tickets.total ? t('groups.ticketSome', { linked: tickets.linked, total: tickets.total })
              : number ? t('ateraLink.ticket', { number }) : t('groups.ticketAll')}</Badge>{' '}</>
          )}
          {customer && <><strong className="finding-row-customer">{customer}</strong>{' · '}</>}
          {scope}
        </span>
      </span>
      <span className="finding-row-severity"><SeverityBadge severity={group.severity} /></span>
      <span className="finding-row-age" title={new Date(group.openedAt).toLocaleString(locale)}>
        {t(`groups.age.${days === 0 ? 'today' : days === 1 ? 'one' : 'other'}`, { count: days })}
      </span>
      <Icon name="chevron" className="finding-row-chevron" />
      <span className="finding-row-overlay" aria-hidden="true">{t('groups.action')}<Icon name="chevron" /></span>
    </button>
  );
}

/**
 * The open deviations of one customer, one row per check (owner review 2026-12-07): what is wrong, where, and since when.
 * The whole row is the button; hovering or focusing it darkens it and says what it does. The dialog has the facts and steps.
 */
export function FindingGroups({ organizationId, organizationName, account }: { organizationId: string; organizationName?: string; account?: string }) {
  const { t, language } = useI18n();
  const open = useOpenFindings(organizationId, language);
  const [area, setArea] = useState<AreaFilter>('all');
  const [params, setParams] = useSearchParams();
  const filterLabel = useId();
  const scoped = useMemo(() => (open.data ?? []).filter(f => !account || (f.subject.type === 'user' && f.subject.key === account)), [open.data, account]);
  const groups = useMemo(() => groupFindings(scoped, item => subjectText(item, t)), [scoped, t]);
  const visible = area === 'all' ? groups : groups.filter((group) => group.area === area);
  const counts = new Map<AreaFilter, number>([['all', groups.length], ...findingAreas.map((value) => [value, groups.filter((group) => group.area === value).length] as const)]);

  // ?check=WIN-018 opens the dialog (a link from an Atera ticket or a report); the walk follows the list as filtered.
  const check = params.get('check');
  const walk = visible.some((group) => group.checkId === check) ? visible : groups;
  const index = check ? walk.findIndex((group) => group.checkId === check) : -1;

  function show(checkId: string | null, replace: boolean) {
    setParams((current) => {
      const next = new URLSearchParams(current);
      next.delete('history');
      if (checkId) next.set('check', checkId);
      else next.delete('check');
      return next;
    }, { replace });
  }

  // Back to the row of the deviation shown last, which may not be the one the dialog was opened from. It runs after the
  // dialog has left the page: while a modal dialog is open nothing outside it can take focus.
  const returnTo = useRef<string | null>(null);
  useEffect(() => {
    if (!returnTo.current || index >= 0) return;
    document.getElementById(rowId(returnTo.current))?.focus();
    returnTo.current = null;
  }, [index]);

  function close() {
    returnTo.current = check;
    show(null, true);
  }

  // Older check links still lead to the outcome once every finding has left the open list.
  const closed = params.get('history') === 'closed';
  const historyAddress = new URLSearchParams(params);
  historyAddress.set('history', 'closed');
  const showHistory = closed || (open.data !== undefined && index < 0);

  return (
    <div className="finding-groups">
      {account && <header><h2>{t('account.findings', { name: scoped[0]?.subject.displayName ?? account })}</h2>
        <Link to={'/organizations/' + encodeURIComponent(organizationId) + '/findings'}>{t('account.all')}</Link></header>}
      {showHistory && check && <ClosedCheckHistory organizationId={organizationId} checkId={check} account={account}
        onClose={() => closed && index >= 0 ? show(check, true) : close()} />}
      <div className="list-tools">
        <span className="visually-hidden" id={filterLabel}>{t('groups.filterLabel')}</span>
        <div className="filter-scroll">
          <div className="segmented-control segmented-auto" role="group" aria-labelledby={filterLabel}>
            {(['all', ...findingAreas] as AreaFilter[]).map((value) => (
              <button key={value} type="button" className="segment" aria-pressed={area === value} onClick={() => setArea(value)}>
                {t(`groups.area.${value}`)}<span className="count-pill">{counts.get(value) ?? 0}</span>
              </button>
            ))}
          </div>
        </div>
      </div>
      {open.isPending && <Loading />}
      <ErrorMessage error={open.error} onRetry={() => void open.refetch()} />
      {open.data && visible.length === 0 && (
        <div className="empty empty-cairn">
          <Icon name="cairn" />
          <p>{t(groups.length === 0 ? 'groups.empty' : 'groups.emptyFilter')}</p>
        </div>
      )}
      {visible.length > 0 && (
        <ul className="finding-rows" aria-label={t('groups.listLabel')}>
          {visible.map((group) => (
            <li key={group.key}>
              <FindingGroupRow group={group} id={rowId(group.checkId)} scope={scopeText(group, t)} onOpen={() => show(group.checkId, false)} />
            </li>
          ))}
        </ul>
      )}
      {index >= 0 && !closed && (
        <FindingGroupDialog closedHistoryHref={'?' + historyAddress} groups={walk} index={index} organizationName={organizationName}
          onIndex={(next) => show(walk[next]?.checkId ?? null, true)} onClose={close} />
      )}
    </div>
  );
}
