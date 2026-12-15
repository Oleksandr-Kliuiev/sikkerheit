import { useState, type ReactNode } from 'react';
import type { FindingFilters } from '../api/hooks';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { readFindingViews } from '../lib/finding-views';
import { Segments } from './Segments';
import { Button, Field, Notice } from './ui';

type Preset = 'open' | 'newCritical';

const presets: Record<Preset, FindingFilters> = {
  open: { technicalState: ['open'] },
  newCritical: { technicalState: ['open'], severity: ['critical'], workflowState: ['new'] },
};

const presetLabels: Record<Preset, string> = { open: 'views.open', newCritical: 'views.newCritical' };

const listKeys = ['technicalState', 'severity', 'freshness', 'workflowState', 'checkId'] as const;

/** The preset a filter set equals. */
export function activePreset(filters: FindingFilters): Preset | null {
  const norm = (value: FindingFilters, key: (typeof listKeys)[number]) => [...(value[key] ?? [])].sort().join(',');
  return (Object.keys(presets) as Preset[]).find((name) => listKeys.every((key) => norm(filters, key) === norm(presets[name], key))) ?? null;
}

/** The ready-made views beside the order of the list (children), and the technician's own views under them. */
export function FindingViews({ filters, onChange, children }: {
  filters: FindingFilters; onChange: (filters: FindingFilters) => void; children?: ReactNode;
}) {
  const { t } = useI18n();
  const { staff } = useAuth();
  const storageKey = `sikkerheit.finding-views.v1.${staff.entraUserId}`;
  const [views, setViews] = useState(() => {
    try { return readFindingViews(localStorage.getItem(storageKey)); } catch { return []; }
  });
  const [name, setName] = useState('');
  const [storageError, setStorageError] = useState(false);
  const current = activePreset(filters);
  function store(next: typeof views) {
    try { localStorage.setItem(storageKey, JSON.stringify(next)); setViews(next); setStorageError(false); }
    catch { setStorageError(true); }
  }
  return <section className="views" aria-label={t('views.title')}>
    <div className="views-row">
      <Segments className="segmented-auto" aria-label={t('views.presets')}>
        {(Object.keys(presets) as Preset[]).map((preset) => (
          <button key={preset} type="button" className="segment" aria-pressed={current === preset}
            onClick={() => onChange(structuredClone(presets[preset]))}>
            {t(presetLabels[preset])}
          </button>
        ))}
      </Segments>
      {children}
    </div>
    <details className="saved-views">
      <summary>{t('views.saved')}{views.length > 0 && <span className="count-pill">{views.length}</span>}</summary>
      {views.length > 0 && <div className="button-row">{views.map((view, index) => <span className="saved-view" key={view.name}>
        <Button onClick={() => onChange(structuredClone(view.filters))}>{view.name}</Button>
        <Button variant="link" aria-label={t('views.delete', { name: view.name })} onClick={() => store(views.filter((_, i) => i !== index))}>×</Button>
      </span>)}</div>}
      <form className="form-row" onSubmit={(event) => {
        event.preventDefault();
        const next = views.filter((view) => view.name !== name.trim());
        if (name.trim() && next.length < 8) store([...next, { name: name.trim(), filters: structuredClone(filters) }]);
      }}>
        <Field label={t('views.name')}>{(id) => <input id={id} maxLength={40} value={name} onChange={(event) => setName(event.target.value)} />}</Field>
        <Button type="submit" disabled={!name.trim() || (views.length >= 8 && !views.some((view) => view.name === name.trim()))}>{t('views.save')}</Button>
      </form>
      {storageError && <Notice tone="warn">{t('views.storageError')}</Notice>}
      <p className="help">{t('views.localHelp')}</p>
    </details>
  </section>;
}
