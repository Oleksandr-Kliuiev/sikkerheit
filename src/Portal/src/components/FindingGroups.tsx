import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import { useOpenFindings } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { ageInDays, findingAreas, groupFindings, type FindingArea, type FindingGroup } from '../lib/finding-groups';
import { FindingDrawer, subjectText } from './FindingDrawer';
import { FindingGroupDialog, scopeText } from './FindingGroupDialog';
import { Icon } from './Icon';
import { ErrorMessage, Loading, SeverityBadge } from './ui';

type AreaFilter = 'all' | FindingArea;

const rowId = (checkId: string) => `finding-group-${checkId}`;

/**
 * One deviation as a row: what is wrong, a second line (where, or what to do), severity and age. The whole row is the
 * button; hovering or focusing it darkens it and says what it does.
 */
export function FindingGroupRow({ group, scope, id, onOpen }: { group: FindingGroup; scope: string; id?: string; onOpen: () => void }) {
  const { t, locale } = useI18n();
  const days = ageInDays(group.openedAt);
  return (
    <button type="button" id={id} className={`finding-row finding-row-${group.severity}`} onClick={onOpen}>
      <span className="finding-row-bar" aria-hidden="true" />
      <span className="finding-row-main">
        <span className="finding-row-title">{group.title}</span>
        <span className="finding-row-scope">{scope}</span>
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
export function FindingGroups({ organizationId, organizationName }: { organizationId: string; organizationName?: string }) {
  const { t, language } = useI18n();
  const client = useQueryClient();
  const open = useOpenFindings(organizationId, language);
  const [area, setArea] = useState<AreaFilter>('all');
  const [params, setParams] = useSearchParams();
  const [finding, setFinding] = useState<Finding | null>(null);
  const filterLabel = useId();
  const groups = useMemo(() => groupFindings(open.data ?? [], (item) => subjectText(item, t)), [open.data, t]);
  const visible = area === 'all' ? groups : groups.filter((group) => group.area === area);
  const counts = new Map<AreaFilter, number>([['all', groups.length], ...findingAreas.map((value) => [value, groups.filter((group) => group.area === value).length] as const)]);

  // ?check=WIN-018 opens the dialog (a link from an Atera ticket or a report); the walk follows the list as filtered.
  const check = params.get('check');
  const walk = visible.some((group) => group.checkId === check) ? visible : groups;
  const index = check ? walk.findIndex((group) => group.checkId === check) : -1;

  function show(checkId: string | null, replace: boolean) {
    setParams((current) => {
      const next = new URLSearchParams(current);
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

  return (
    <div className="finding-groups">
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
      {index >= 0 && (
        <FindingGroupDialog groups={walk} index={index} organizationName={organizationName}
          onIndex={(next) => show(walk[next]?.checkId ?? null, true)} onClose={close} onOpenFinding={setFinding} />
      )}
      {finding && (
        <FindingDrawer organizationId={finding.organizationId} findingId={finding.id} organizationName={organizationName}
          onClose={() => {
            setFinding(null);
            void client.invalidateQueries({ queryKey: ['findings'] });
          }} />
      )}
    </div>
  );
}
