import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { useNavigate } from 'react-router';
import { useOrganizations, useSubjectIndex } from '../api/hooks';
import { messageKeys, useI18n } from '../i18n/i18n';
import { customerState, type CustomerState } from '../lib/overview';
import { searchSubjects } from '../lib/subject-search';
import { interceptLeave } from '../lib/use-leave-guard';
import { useNarrow } from '../lib/use-narrow';
import { useNow } from '../lib/use-now';
import { Icon, type IconName } from './Icon';

export interface PalettePage {
  to: string;
  label: string;
  icon: IconName;
}

interface Result {
  key: string;
  title: string;
  kind: 'page' | 'customer' | 'device' | 'account' | 'check';
  icon: IconName;
  to: string;
  /** The customer of a PC or an account, and its open deviations. */
  detail?: string;
}

// Check names come from the portal's own strings (check.<ID>), so searching them needs no request.
const checkIds = messageKeys.filter((key) => /^check\.[A-Z][A-Z0-9]*-\d+$/.test(key)).map((key) => key.slice('check.'.length));
const rank: Record<CustomerState, number> = { critical: 0, warning: 1, gap: 2, setup: 3, ok: 4 };


/** The shortcut shown beside «Søk eller gå til»: ⌘K on Apple devices, Ctrl K elsewhere. */
export function paletteShortcut(): string {
  return typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘K' : 'Ctrl K';
}

/**
 * «Søk eller gå til» (⌘K / Ctrl+K): pages, customers, PCs, accounts and checks in one list. ↑ ↓ choose, ↵ opens, Esc closes; the
 * input is a combobox, so a screen reader hears the chosen result and the number of results.
 */
export function CommandPalette({ open, pages, onClose }: { open: boolean; pages: PalettePage[]; onClose: () => void }) {
  const { t, language } = useI18n();
  const navigate = useNavigate();
  const organizations = useOrganizations();
  const now = useNow();
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const listId = useId();
  const [query, setQuery] = useState('');
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  // PCs and accounts are read once the user has typed two characters: the first search of a session costs one request
  // per customer, so nothing is fetched for a palette that is only used to jump between pages.
  const searching = open && query.trim().length >= 2;
  const activeIds = useMemo(() => (organizations.data ?? []).filter((item) => item.organization.status === 'active')
    .map((item) => item.organization.id), [organizations.data]);
  const subjects = useSubjectIndex(activeIds, language, searching);

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (open && !element.open) {
      element.showModal?.();
      input.current?.focus();
    } else if (!open && element.open) {
      element.close?.();
    }
  }, [open]);

  const results = useMemo<Result[]>(() => {
    const customers = (organizations.data ?? []).filter((item) => item.organization.status === 'active')
      .map((item) => ({ item, state: customerState(item, now) }));
    const customer = ({ item }: (typeof customers)[number]): Result => ({
      key: `customer:${item.organization.id}`, title: item.organization.name, kind: 'customer', icon: 'customers',
      to: `/organizations/${encodeURIComponent(item.organization.id)}`,
    });
    const pageResults = pages.map((page): Result => ({ key: `page:${page.to}`, title: page.label, kind: 'page', icon: page.icon, to: page.to }));
    const q = query.trim().toLowerCase();
    if (!q) {
      // Before typing: the main pages and the customers that need a person most.
      const attention = customers.filter(({ state }) => state === 'critical' || state === 'warning')
        .sort((a, b) => rank[a.state] - rank[b.state] || b.item.openCritical - a.item.openCritical || b.item.openWarning - a.item.openWarning)
        .slice(0, 3).map(customer);
      return [...pageResults.slice(0, 3), ...attention];
    }
    const checks = checkIds.map((id): Result => ({
      key: `check:${id}`, title: `${id} · ${t(`check.${id}`)}`, kind: 'check', icon: 'cairn', to: `/findings?check=${encodeURIComponent(id)}`,
    }));
    const hit = (result: Result) => result.title.toLowerCase().includes(q);
    const names = new Map(customers.map(({ item }) => [item.organization.id, item.organization.name]));
    const found = searchSubjects(q, subjects.devices, subjects.findings ?? [], names).map((subject): Result => ({
      key: subject.key, title: subject.title, kind: subject.kind, icon: subject.kind === 'device' ? 'laptop' : 'user', to: subject.to,
      detail: t(`palette.detail.${subjects.unknown ? 'unknown' : subject.open === 0 ? 'none' : subject.open === 1 ? 'one' : 'other'}`,
        { customer: names.get(subject.organizationId) ?? '', count: subject.open }),
    }));
    return [...pageResults.filter(hit), ...customers.map(customer).filter(hit), ...found, ...checks.filter(hit)];
  }, [organizations.data, now, pages, query, t, subjects.devices, subjects.findings, subjects.unknown]);
  const active = selectedKey === null ? (results.length ? 0 : -1) : results.findIndex(item => item.key === selectedKey);

  const highlighted = results[active];
  const check = highlighted?.kind === 'check' ? highlighted.key.slice(6) : null;
  // Preserve the identity of the first result as well as explicit keyboard choices.
  if (selectedKey === null && highlighted && query.trim()) setSelectedKey(highlighted.key);

  // The chosen result stays in view when the list is taller than a phone screen.
  useEffect(() => {
    if (active >= 0) document.getElementById(`${listId}-${active}`)?.scrollIntoView?.({ block: 'nearest' });
  }, [active, listId]);

  function close() {
    setQuery('');
    setSelectedKey(null);
    onClose();
  }

  function go(result: Result | undefined) {
    if (!result) return;
    dialog.current?.close?.();
    if (!interceptLeave(result.to)) void navigate(result.to, { viewTransition: true });
  }

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      const next = Math.max(0, Math.min(results.length - 1, active + (event.key === 'ArrowDown' ? 1 : -1)));
      setSelectedKey(results[next]?.key ?? null);
    } else if (event.key === 'Enter') {
      event.preventDefault();
      go(results[active]);
    }
  }

  const narrow = useNarrow();
  const trimmed = query.trim();
  const partial = subjects.incomplete || organizations.isError;
  const unavailable = organizations.data?.filter(({ organization }) => subjects.unavailable.includes(organization.id))
    .map(({ organization }) => organization.name).join(', ');
  return (
    <dialog ref={dialog} className="palette" aria-label={t('palette.label')} onClose={close} onCancel={event => { event.preventDefault(); close(); }}
      onClick={(event) => { if (event.target === event.currentTarget) dialog.current?.close?.(); }}>
      {open && (
        <div className="palette-box">
          <div className="palette-input">
            <Icon name="search" />
            <input ref={input} type="text" role="combobox" aria-expanded="true" aria-controls={listId} aria-autocomplete="list"
              aria-activedescendant={active >= 0 ? `${listId}-${active}` : undefined} aria-label={t('palette.label')}
              placeholder={t(narrow ? 'palette.label' : 'palette.placeholder')} value={query} autoComplete="off" spellCheck={false}
              onChange={(event) => { setQuery(event.target.value); setSelectedKey(null); }} onKeyDown={onKeyDown} />
            <button className="palette-close" type="button" aria-label={t('common.close')} onClick={close}><Icon name="close" /></button>
          </div>
          {selectedKey !== null && active < 0 && <p className="palette-empty" role="status">{t('ux.gone')}</p>}
          <ul id={listId} role="listbox" aria-label={t('palette.results')} className="palette-results">
            {results.map((result, position) => (
              <li key={result.key} id={`${listId}-${position}`} role="option" aria-selected={position === active}
                className={`palette-item${position === active ? ' palette-item-active' : ''}`}
                onMouseMove={event => { if (position !== active && (event.movementX || event.movementY)) setSelectedKey(result.key); }} onClick={() => go(result)}>
                <Icon name={result.icon} />
                <span className="palette-text">
                  <span className="palette-title">{result.title}</span>
                  {result.detail && <span className="palette-detail">{result.detail}</span>}
                </span>
                <span className="palette-kind">{t(`palette.kind.${result.kind}`)}</span>
              </li>
            ))}
          </ul>
          {trimmed !== '' && !partial && !subjects.loading && results.length === 0 && (
            <p className="palette-empty">{t('palette.empty', { query: trimmed })}</p>
          )}
          {check && <button className="palette-help" type="button" onClick={() => go({
            key: 'help', title: check, kind: 'page', icon: 'help', to: `/help?check=${encodeURIComponent(check)}`,
          })}>{t('ux.explain', { id: check })}</button>}
          {searching && <div className="palette-summary">
            <strong role="status">{t(subjects.loading && !results.length ? 'palette.searching' : 'palette.count', { count: results.length })}</strong>
            {subjects.loading && results.length > 0 && <span>{t('palette.searching')}</span>}
            {partial && <div className="palette-warning">{t('palette.partial')} {unavailable && `${t('common.affects', { customers: unavailable })} `}
              <button type="button" onClick={() => {
                subjects.retry();
                if (organizations.isError) void organizations.refetch();
              }}>{t('common.retry')}</button>
            </div>}
            <span>{t('palette.accounts')}</span>
          </div>}
          <p className="palette-foot" aria-hidden="true">
            <span><kbd>↑</kbd> <kbd>↓</kbd> {t('palette.keyChoose')}</span>
            <span><kbd>↵</kbd> {t('palette.keyOpen')}</span>
            <span><kbd>Esc</kbd> {t('palette.keyClose')}</span>
          </p>
        </div>
      )}
    </dialog>
  );
}
