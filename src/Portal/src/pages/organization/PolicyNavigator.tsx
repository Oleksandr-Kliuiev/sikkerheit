import { useLayoutEffect, useRef, useState, type RefObject } from 'react';
import type { PolicyConfiguration } from '../../api/types';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { policyChanges, type PolicyChange } from '../../lib/policy-changes';
import { policyFieldKey } from './PolicyReview';
import { dot } from '../../lib/format';

/** Apply one inverse diff to the current draft. Arrays are single policy values. */
export function undoChange(current: PolicyConfiguration, change: PolicyChange) {
  const result = structuredClone(current);
  let node = result as unknown as Record<string, unknown>;
  for (const name of change.path.slice(0, -1)) node = node[name] as Record<string, unknown>;
  const key = change.path.at(-1)!;
  if (change.before === undefined) delete node[key];
  else node[key] = structuredClone(change.before);
  return result;
}

export function PolicyNavigator({ editedRef, draft, changes, onUndo, formId, defaults, invalid, onlyChanged, toggle }: {
  editedRef: RefObject<HTMLElement | null>;
  defaults: PolicyConfiguration; invalid: HTMLElement[]; onlyChanged: boolean; toggle: () => void;
  draft: PolicyConfiguration; changes: PolicyChange[]; onUndo: (change: PolicyChange) => void; formId: string;
}) {
  const { t } = useI18n();
  const previous = useRef(draft);
  const [showDefaults, setShowDefaults] = useState(false);
  const compared = policyChanges(defaults, draft);
  const labelFor = (change: PolicyChange) => {
    const field = change.path.at(-1)!;
    const key = policyFieldKey(field);
    return [change.path[0] === 'checks' && change.path[1] !== field && change.path[1],
      t(key) === key ? field : t(key)].filter(Boolean).join(dot);
  };
  const fields = useRef(new Map<string, HTMLElement>());
  const index = useRef<HTMLDetailsElement>(null);
  const [sections, setSections] = useState<Array<{ label: string; first: HTMLElement; edits: number; errors: number }>>([]);

  function readSections() {
    const groups = document.getElementById(formId)?.querySelectorAll('fieldset') ?? [];
    setSections(Array.from(groups).flatMap(group => {
      const label = group.querySelector(':scope > legend')?.textContent;
      const first = group.querySelector<HTMLElement>('textarea, input, select');
      if (!label || !first) return [];
      const entry = group.closest('.policy-more') ? `${t('policy.more.title')}${dot}${label}` : label;
      const edits = changes.filter(change => group.contains(fields.current.get(change.path.join('.')) ?? null)).length;
      const errors = invalid.filter(field => group.contains(field)).length;
      return [{ label: entry, first, edits, errors }];
    }));
  }
  // A single form edit can affect more than one setting. Keep its originating control for each path.
  useLayoutEffect(() => {
    const active = editedRef.current ?? document.activeElement;
    if (editedRef.current && index.current) index.current.open = false;
    editedRef.current = null;
    if (active instanceof HTMLElement && document.getElementById(formId)?.contains(active)) {
      for (const change of policyChanges(previous.current, draft)) {
        fields.current.set(change.path.join('.'), active);
      }
    }
    previous.current = draft;
  }, [draft, editedRef, formId]);

  function jump(element?: HTMLElement) {
    if (!element) return;
    if (onlyChanged) {
      toggle();
      requestAnimationFrame(() => reveal(element));
    } else reveal(element);
  }
  function reveal(element: HTMLElement) {
    for (let details = element.closest('details'); details; details = details.parentElement?.closest('details') ?? null) details.open = true;
    element.scrollIntoView?.({ block: 'center' });
    if (element.matches(':disabled')) {
      const legend = element.closest('fieldset')?.querySelector('legend');
      if (legend) { legend.tabIndex = -1; legend.focus({ preventScroll: true }); }
    } else element.focus({ preventScroll: true });
  }
  return <>
    <details ref={index} className="policy-standard policy-index" onToggle={e => { if (e.currentTarget.open) readSections(); }}>
      <summary>{t('ux.jump')}</summary>
      {sections.map(({ label, first, edits, errors }, i) => (
        <button type="button" key={i} className="link-button" onClick={() => jump(first)}>
          <Whole text={[label, edits > 0 && `${t('ux.changed')} ${edits}`, errors > 0 && `${t('ux.invalidFields')} ${errors}`].filter(Boolean).join(dot)} />
        </button>
      ))}
    </details>
    <details className="policy-standard" onToggle={event => setShowDefaults(event.currentTarget.open)}>
      <summary>{t('ux.standard')}{dot}{compared.length}</summary>
      {showDefaults && <ul>{compared.map(change => <li key={change.path.join('.')}><Whole text={labelFor(change)} /></li>)}</ul>}
    </details>
    {invalid.length > 0 && <div role="alert" className="message message-bad">
      <button type="button" className="link-button" onClick={() => jump(invalid[0])}>{t('ux.invalidFields')}{dot}{invalid.length}</button>
    </div>}
    {(changes.length > 0 || onlyChanged) && <label className="check">
      <input type="checkbox" checked={onlyChanged} onChange={toggle} />{t('ux.onlyChanged')}
    </label>}
    {changes.length > 0 && <details className="policy-changes" open>
    <summary>{t('ux.changed')}{dot}{changes.length}</summary>
    {changes.map(change => {
      const path = change.path.join('.');
      const label = labelFor(change);
      return <div className="button-row" key={path}>
        <button type="button" className="link-button" onClick={() => jump(fields.current.get(path))}><Whole text={label} /></button>
        <button type="button" className="button button-secondary" aria-label={`${t('ux.undo')} · ${label}`}
          onClick={() => {
            if (index.current) index.current.open = false;
            const field = fields.current.get(path);
            if (field instanceof HTMLTextAreaElement) field.setCustomValidity('');
            onUndo(change);
          }}>{t('ux.undo')}</button>
      </div>;
    })}
  </details>}
  </>;
}
