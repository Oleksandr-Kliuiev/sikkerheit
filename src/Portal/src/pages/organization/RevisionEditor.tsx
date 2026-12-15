import { focusProblem, RevisionNavigation } from './RevisionNavigation';
import { DraftGuard } from '../../components/DraftGuard';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, useOutletContext, useParams } from 'react-router';
import { put, request } from '../../api/client';
import { org, useStaff } from '../../api/hooks';
import type { Organization, Revision, RevisionChecklistItem, RevisionDevice, RevisionMetric, RevisionUpdate } from '../../api/types';
import { Badge, Button, Dialog, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useToast } from '../../components/Toasts';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { formatDate } from '../../lib/format';
import { printRevision } from '../../lib/report-print';
import { useNow } from '../../lib/use-now';
import { useOrganizationId } from './OrganizationLayout';
import { dayEnd, dayOf, Performers, periodText, unbroken } from './RevisionsTab';

type ChecklistKey = RevisionChecklistItem['key'];
type ChecklistStatus = RevisionChecklistItem['status'];
type MetricCheck = RevisionMetric['checkId'];
type RecommendationStatus = Revision['recommendations'][number]['status'];

/** Closed lists of the contract (development-package/scripts/contract_revision.py). */
const CHECKLIST_KEYS: ChecklistKey[] = ['network', 'wifi', 'nas', 'ups', 'servers', 'vpn', 'ad_review', 'm365_review', 'restore_test',
  'response_plan', 'segmentation', 'server_room', 'm365_backup'];
const CHECKLIST_STATES: ChecklistStatus[] = ['ok', 'attention', 'not_checked', 'not_applicable'];
const DEVICE_KINDS: RevisionDevice['kind'][] = ['switch', 'router', 'firewall', 'wifi', 'nas', 'ups', 'server', 'vpn', 'other'];
const DEVICE_ACTIONS: RevisionDevice['action'][] = ['checked', 'updated', 'not_updated', 'not_possible'];
const RECOMMENDATION_STATES: RecommendationStatus[] = ['open', 'in_progress', 'done', 'dropped'];
const METRIC_CHECKS: MetricCheck[] = ['SYS-003', 'SYS-002', 'WIN-002', 'WIN-003', 'WIN-008', 'M365-001', 'M365-003', 'M365-007',
  'DNS-002', 'SYS-004', 'SYS-005', 'SYS-006', 'SYS-010'];
const MAX_WORK = 30;
const MAX_DEVICES = 100;
const MAX_RECOMMENDATIONS = 100;
/** Text the contract refuses (safe_text): control and direction characters and angle brackets. */
function unsafe(text: string): boolean {
  return [...text].some((char) => {
    const code = char.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code <= 0x9f) || (code >= 0x200b && code <= 0x200f) || (code >= 0x202a && code <= 0x202e)
      || (code >= 0x2066 && code <= 0x2069) || char === '<' || char === '>';
  });
}

type DeviceRow = { key: string; kind: RevisionDevice['kind']; name: string; model: string; version: string; action: RevisionDevice['action']; note: string };
type RecommendationRow = { key: string; id: string | null; text: string; status: RecommendationStatus };
type PreviousRow = { pass: string; fail: string; unknown: string };
type Form = {
  periodEnd: string;
  performers: string[];
  work: { key: string; text: string }[];
  checklist: Record<ChecklistKey, { status: ChecklistStatus; note: string }>;
  devices: DeviceRow[];
  recommendations: RecommendationRow[];
  previous: Record<MetricCheck, PreviousRow>;
};

let counter = 0;
const rowKey = () => `row-${++counter}`;

function formOf(revision: Revision): Form {
  const checklist = Object.fromEntries(CHECKLIST_KEYS.map((key) => {
    const item = revision.checklist.find((entry) => entry.key === key);
    return [key, { status: item?.status ?? 'not_checked', note: item?.note ?? '' }];
  })) as Form['checklist'];
  return {
    periodEnd: dayOf(revision.periodEnd),
    performers: [...revision.performerIds],
    work: revision.work.map((text) => ({ key: rowKey(), text })),
    checklist,
    devices: revision.devices.map((device) => ({ key: rowKey(), kind: device.kind, name: device.name, model: device.model ?? '',
      version: device.version ?? '', action: device.action, note: device.note ?? '' })),
    recommendations: revision.recommendations.map((item) => ({ key: rowKey(), id: item.id, text: item.text, status: item.status })),
    previous: Object.fromEntries(METRIC_CHECKS.map((check) => {
      const metric = revision.previousMetrics.find((item) => item.manual && item.checkId === check);
      return [check, metric ? { pass: String(metric.pass), fail: String(metric.fail), unknown: String(metric.unknown) }
        : { pass: '', fail: '', unknown: '' }];
    })) as Form['previous'],
  };
}

/** Comparable content of a form, without the React keys of its rows. */
function contentOf(form: Form): string {
  const strip = <T extends { key: string }>(rows: T[]) => rows.map((row) => Object.fromEntries(Object.entries(row).filter(([name]) => name !== 'key')));
  return JSON.stringify({ ...form, work: strip(form.work), devices: strip(form.devices), recommendations: strip(form.recommendations) });
}

const blank = (text: string) => text.trim() || null;
const count = (text: string) => /^\d{1,6}$/.test(text.trim());
const entered = (row: PreviousRow) => Boolean(row.pass.trim() || row.fail.trim() || row.unknown.trim());

function problemsOf(form: Form, manual: boolean): string[] {
  const problems = new Set<string>();
  const texts = [...form.work.map((row) => row.text), ...CHECKLIST_KEYS.map((key) => form.checklist[key].note),
    ...form.devices.flatMap((row) => [row.name, row.model, row.version, row.note]), ...form.recommendations.map((row) => row.text)];
  if (texts.some((text) => unsafe(text))) problems.add('revision.invalid.characters');
  if (form.performers.length === 0) problems.add('revision.performersRequired');
  if (form.devices.some((row) => !row.name.trim())) problems.add('revision.invalid.deviceName');
  if (form.recommendations.some((row) => row.id && !row.text.trim())) problems.add('revision.invalid.recommendation');
  if (manual && METRIC_CHECKS.some((check) => {
    const row = form.previous[check];
    return !entered(row) ? false : !count(row.pass) || !count(row.fail) || !count(row.unknown);
  })) problems.add('revision.invalid.previous');
  return [...problems];
}

function bodyOf(form: Form, revision: Revision, manual: boolean): RevisionUpdate {
  return {
    // The stored end is kept while its day is unchanged, so saving never moves it.
    periodEnd: form.periodEnd === dayOf(revision.periodEnd) ? revision.periodEnd : dayEnd(form.periodEnd),
    performerIds: form.performers,
    work: form.work.map((row) => row.text.trim()).filter(Boolean),
    checklist: CHECKLIST_KEYS.map((key) => ({ key, status: form.checklist[key].status, note: blank(form.checklist[key].note) })),
    devices: form.devices.map((row) => ({ kind: row.kind, name: row.name.trim(), model: blank(row.model), version: blank(row.version),
      action: row.action, note: blank(row.note) })),
    recommendations: form.recommendations.filter((row) => row.id || row.text.trim())
      .map((row) => ({ id: row.id, text: row.text.trim(), status: row.status })),
    previousMetrics: manual ? METRIC_CHECKS.filter((check) => entered(form.previous[check])).map((check) => ({ checkId: check,
      pass: Number(form.previous[check].pass), fail: Number(form.previous[check].fail), unknown: Number(form.previous[check].unknown) })) : [],
  };
}

/** One revision: the draft the technician fills in, or the final record (read-only). */
export function RevisionEditor() {
  const id = useOrganizationId();
  const { revisionId = '' } = useParams();
  const path = `${org(id)}/revisions/${encodeURIComponent(revisionId)}`;
  const loaded = useQuery({ queryKey: ['revision', id, revisionId], queryFn: () => request<Revision>(path), staleTime: Infinity });
  if (loaded.isPending) return <Loading />;
  if (loaded.error) return <ErrorMessage error={loaded.error} onRetry={() => void loaded.refetch()} />;
  return <RevisionForm key={revisionId} path={path} initial={{ revision: loaded.data.data, etag: loaded.data.etag }} />;
}

function RevisionForm({ path, initial }: { path: string; initial: { revision: Revision; etag: string | null } }) {
  const organization = useOutletContext<Organization>();
  const { t, locale } = useI18n();
  const { canWork } = useAuth();
  const id = useOrganizationId();
  const client = useQueryClient();
  const toast = useToast();
  const now = useNow();
  const [current, setCurrent] = useState(initial);
  const [form, setForm] = useState(() => formOf(initial.revision));
  const [confirming, setConfirming] = useState(false);
  const [printing, setPrinting] = useState(false);
  const [partial, setPartial] = useState(false);
  const print = () => printRevision(id, revision.id).catch(() => toast({ tone: 'warn', text: t('reports.printFailed') }));
  const revision = current.revision;
  const editable = revision.state === 'draft' && canWork && organization.status === 'active';
  const manual = revision.previousNumber === null;
  const showsPrevious = manual && (editable || METRIC_CHECKS.some((check) => entered(form.previous[check])));
  const dirty = contentOf(form) !== contentOf(formOf(revision));
  const problems = problemsOf(form, manual);
  if (!form.periodEnd || form.periodEnd < dayOf(revision.periodStart) || form.periodEnd > dayOf(new Date())) {
    problems.unshift('revision.periodEndHelp');
  }
  const accept = async (next: { data: Revision; etag: string | null }, submitted: Form) => {
    setCurrent({ revision: next.data, etag: next.etag });
    // A late acknowledgement advances the concurrency token but cannot overwrite newer typing.
    setForm(live => live === submitted ? formOf(next.data) : live);
    client.setQueryData(['revision', id, next.data.id], next);
    await client.invalidateQueries({ queryKey: ['revisions', id] });
  };
  const send = (submitted: Form) => put<Revision>(path, bodyOf(submitted, revision, manual), current.etag);
  const save = useMutation({
    mutationFn: send,
    onSuccess: async (next, submitted) => { await accept(next, submitted); },
  });
  const finalize = useMutation({
    mutationFn: async () => {
      let etag = current.etag;
      if (dirty) {
        const draft = await send(form);
        await accept(draft, form);
        setPartial(true);
        etag = draft.etag;
      }
      return request<Revision>(`${path}/finalize`, { method: 'POST', body: {}, ifMatch: etag });
    },
    onSuccess: async (next) => { setConfirming(false); setPartial(false); await accept(next, form); },
  });
  const busy = save.isPending || finalize.isPending;
  const persist = !busy && dirty && !problems.length ? async () => { await save.mutateAsync(form); return true; } : undefined;
  const change = (patch: Partial<Form>) => setForm((value) => ({ ...value, ...patch }));
  const finalEndFuture = !form.periodEnd || new Date(bodyOf(form, revision, manual).periodEnd).getTime() > now;
  return (
    <div className="stack revision-editor">
      <DraftGuard dirty={editable && dirty} save={persist} />
      <RevisionNavigation previous={showsPrevious} />
      <Link className="revision-back" to=".." relative="path">{t('revision.back')}</Link>
      <Section icon="report" title={t('revision.numbered', { number: unbroken(revision.number) })} id="revision-title"
        actions={
          <Button disabled={busy} onClick={() => dirty ? setPrinting(true) : void print()}>
            {t(revision.state === 'draft' ? 'revision.printDraft' : 'revision.print')}
          </Button>
        }>
        <div className="revision-status">
          {revision.state === 'draft'
            ? <Badge tone="warn">{t('revision.state.draft')}</Badge>
            : <Badge tone="good">{t('revision.state.final', { date: formatDate(revision.finalizedAt, locale) })}</Badge>}
          <span>{periodText(revision.periodStart, revision.periodEnd, locale)}</span>
        </div>
        {revision.state === 'final'
          ? <Notice>{t('revision.finalLead')}</Notice>
          : <p className="muted">{t('revision.draftLead')}</p>}
        <div className="revision-fields">
          <Field label={t('revision.periodEnd')} help={editable ? t('revision.periodEndHelp') : undefined}>
            {(fieldId) => <input id={fieldId} type="date" disabled={!editable} min={dayOf(revision.periodStart)} max={dayOf(new Date())}
              aria-invalid={problems.includes('revision.periodEndHelp') || undefined} value={form.periodEnd} onChange={(event) => change({ periodEnd: event.target.value })} />}
          </Field>
        </div>
        <PerformersField revision={revision} selected={form.performers} editable={editable}
          onChange={(performers) => change({ performers })} />
      </Section>
      <MetricsSection revision={revision} />
      {showsPrevious && (
        <PreviousSection rows={form.previous} editable={editable} onChange={(previous) => change({ previous })} />
      )}
      <WorkSection rows={form.work} editable={editable} onChange={(work) => change({ work })} />
      <ChecklistSection checklist={form.checklist} editable={editable} onChange={(checklist) => change({ checklist })} />
      <DevicesSection rows={form.devices} editable={editable} onChange={(devices) => change({ devices })} />
      <RecommendationsSection rows={form.recommendations} editable={editable} onChange={(recommendations) => change({ recommendations })} />
      {editable && (
        <div className="revision-bar">
          <div className="revision-bar-text" role="status">
            {problems.length > 0
              ? <button type="button" className="link-button revision-bar-problem" onClick={focusProblem}><span>{t(problems[0]!)} ({problems.length})</span></button>
              : <span className="muted">{t(dirty ? 'revision.unsaved' : 'revision.allSaved')}</span>}
          </div>
          <div className="revision-bar-actions">
            <Button variant="primary" busy={save.isPending} disabled={!persist} onClick={() => save.mutate(form)}>
              {t('revision.save')}
            </Button>
            <Button disabled={busy || problems.length > 0 || finalEndFuture} onClick={() => setConfirming(true)}>{t('revision.finalize')}</Button>
          </div>
          <ErrorMessage error={save.error} />
        </div>
      )}
      <Dialog open={printing} title={t('revision.printDraft')} onClose={() => { if (!busy) setPrinting(false); }}
        footer={<>
          <Button disabled={busy} onClick={() => { setPrinting(false); void print(); }}>{t('ux.printSaved')}</Button>
          <Button variant="primary" busy={save.isPending} disabled={!persist} onClick={() => {
            void persist?.().then(() => { setPrinting(false); void print(); }).catch(() => undefined);
          }}>{t('ux.printNow')}</Button>
        </>}>
        <p>{t('ux.printLead')}</p><ErrorMessage error={save.error} />
      </Dialog>
      <Dialog open={confirming} title={t('revision.finalizeTitle', { number: unbroken(revision.number) })} onClose={() => { if (!busy) setConfirming(false); }}
        footer={
          <>
            <Button disabled={busy} onClick={() => setConfirming(false)}>{t('common.cancel')}</Button>
            <Button variant="primary" busy={finalize.isPending} onClick={() => finalize.mutate()}>{t('revision.finalizeConfirm')}</Button>
          </>
        }>
        <p>{t('revision.finalizeLead')}</p>
        {dirty && <p>{t('revision.finalizeSaves')}</p>}
        {partial && finalize.error && <Notice>{t('ux.draftSaved')}</Notice>}
        <ErrorMessage error={finalize.error} />
      </Dialog>
    </div>
  );
}

function PerformersField({ revision, selected, editable, onChange }: {
  revision: Revision; selected: string[]; editable: boolean; onChange: (ids: string[]) => void;
}) {
  const { t } = useI18n();
  const members = useStaff();
  if (!editable) {
    const names = revision.performers.map((person) => person.name ?? t('revision.unnamed')).join(', ');
    return <p><strong>{t('revision.performers')}:</strong> {names}</p>;
  }
  const known = new Map(revision.performers.map((person) => [person.id, person.name ?? t('revision.unnamed')]));
  const people = (members.data ?? []).filter((member) => member.active || selected.includes(member.entraUserId))
    .map((member) => ({ id: member.entraUserId, name: member.displayName ?? known.get(member.entraUserId) ?? t('revision.unnamed') }));
  return (
    <>
      <Performers people={people} selected={selected} onChange={onChange} loading={members.isPending} />
      <ErrorMessage error={members.error} />
    </>
  );
}

/** The counts of the period's last day; a draft's are counted again on every read, a final revision keeps its own. */
function MetricsSection({ revision }: { revision: Revision }) {
  const { t, locale } = useI18n();
  const previous = new Map(revision.previousMetrics.map((metric) => [metric.checkId, metric]));
  // «47 av 64 kontrollpunkter i orden»: what is counted, not a share that hides the size and the unknown part.
  const total = (metric: RevisionMetric) => metric.pass + metric.fail + metric.unknown;
  return (
    <Section icon="pulse" title={t('revision.metrics.title')} id="revision-metrics-title">
      <p className="muted">{t(revision.state === 'draft' ? 'revision.metrics.draftLead' : 'revision.metrics.finalLead')}</p>
      {revision.metrics.length === 0
        ? <p className="empty">{t('revision.metrics.empty')}</p>
        : (
          <ul className="revision-metrics">
            {revision.metrics.map((metric) => {
              const before = previous.get(metric.checkId);
              return (
                <li key={metric.checkId} className="revision-metric">
                  <strong>{t(`check.${metric.checkId}`)}</strong>
                  {/* Shown only, never assessed in the customer's policy: its check points are not «Ikke målt». */}
                  {metric.informational ? <span className="muted">{t('revision.metrics.informational', { count: total(metric).toLocaleString(locale) })}</span> : <>
                  <span>{t('revision.metrics.ok', { ok: metric.pass.toLocaleString(locale), all: total(metric).toLocaleString(locale) })}</span>
                  {total(metric) > 0 && (
                    <svg className="revision-breakdown" viewBox={`0 0 ${total(metric)} 1`} preserveAspectRatio="none" aria-hidden="true">
                      <rect width={metric.pass} height="1" fill="var(--good-mark)" />
                      <rect x={metric.pass} width={metric.fail} height="1" fill="var(--bad-mark)" />
                      <rect x={metric.pass + metric.fail} width={metric.unknown} height="1" fill="var(--warn-mark)" />
                    </svg>
                  )}
                  <span className="revision-metric-counts">
                    <span className={metric.fail > 0 ? 'revision-bad' : undefined}>{t('revision.metrics.fail', { count: String(metric.fail) })}</span>
                    <span className={metric.unknown > 0 ? 'revision-warn' : undefined}>{t('revision.metrics.unknown', { count: String(metric.unknown) })}</span>
                  </span>
                  <span className="muted small">
                    {!before || total(before) === 0 || total(metric) === 0 ? t('revision.metrics.noPrevious')
                      : t('revision.metrics.previous', { ok: before.pass.toLocaleString(locale), all: total(before).toLocaleString(locale),
                        number: revision.previousNumber ?? t('revision.metrics.sheet') })}
                  </span>
                  </>}
                </li>
              );
            })}
          </ul>
        )}
      <p className="help">{t('revision.metrics.unknownNote')}</p>
      {revision.backups && (
        <p>
          <strong>{t('revision.backups.title')}:</strong>{' '}
          {t('revision.backups.line', { ok: String(revision.backups.ok), all: String(revision.backups.total),
            failed: String(revision.backups.failed), unknown: String(revision.backups.unknown) })}{' '}
          {revision.backups.lastRestoreTestAt
            ? t('revision.backups.restore', { date: formatDate(revision.backups.lastRestoreTestAt, locale) })
            : t('revision.backups.noRestore')}
        </p>
      )}
      {revision.directory && (
        <p>
          <strong>{t('revision.directory.title')}:</strong>{' '}
          {t('revision.directory.line', { users: String(revision.directory.users), staleUsers: String(revision.directory.staleUsers),
            days: String(revision.directory.inactiveDays), computers: String(revision.directory.computers),
            staleComputers: String(revision.directory.staleComputers), admins: String(revision.directory.admins) })}
        </p>
      )}
    </Section>
  );
}

/** Figures of the last revision from the earlier spreadsheet: only for the customer's first revision in Sikkerheit. */
function PreviousSection({ rows, editable, onChange }: {
  rows: Form['previous']; editable: boolean; onChange: (rows: Form['previous']) => void;
}) {
  const { t } = useI18n();
  // A final revision shows only the figures that were entered.
  const checks = editable ? METRIC_CHECKS : METRIC_CHECKS.filter((check) => entered(rows[check]));
  return (
    <Section icon="history" title={t('revision.previous.title')} id="revision-previous-title">
      <p className="muted">{t('revision.previous.lead')}</p>
      <ul className="revision-items revision-items-wide">
        {checks.map((check) => {
          const row = rows[check];
          return (
            <li key={check} className="revision-item">
              <strong className="revision-item-title">{t(`check.${check}`)}</strong>
              <div className="revision-previous-grid">
                {(['pass', 'fail', 'unknown'] as const).map((part) => (
                  <Field key={part} label={t(`revision.previous.${part}`)}>
                    {(fieldId) => <input id={fieldId} type="number" min={0} max={999999} inputMode="numeric" disabled={!editable}
                      aria-invalid={entered(row) && !count(row[part]) ? true : undefined}
                      value={row[part]} onChange={(event) => onChange({ ...rows, [check]: { ...row, [part]: event.target.value } })} />}
                  </Field>
                ))}
              </div>
            </li>
          );
        })}
      </ul>
      {editable && <p className="help">{t('revision.previous.emptyHelp')}</p>}
    </Section>
  );
}

function WorkSection({ rows, editable, onChange }: { rows: Form['work']; editable: boolean; onChange: (rows: Form['work']) => void }) {
  const { t } = useI18n();
  return (
    <Section icon="check" title={t('revision.work.title')} id="revision-work-title">
      <p className="muted">{t('revision.work.lead')}</p>
      {rows.length === 0 && !editable && <p className="empty">{t('revision.none')}</p>}
      {rows.length > 0 && (
        <ol className={`revision-work${editable ? '' : ' revision-work-done'}`}>
          {rows.map((row, index) => (
            <li key={row.key} className={editable ? 'revision-work-row' : undefined}>
              {editable ? <Field label={t('revision.work.line', { n: String(index + 1) })}>
                {(fieldId) => <input id={fieldId} maxLength={300} value={row.text}
                  aria-invalid={unsafe(row.text) ? true : undefined}
                  onChange={(event) => onChange(rows.map((item) => (item.key === row.key ? { ...item, text: event.target.value } : item)))} />}
              </Field> : row.text}
              {editable && (
                <Button variant="link" aria-label={t('revision.work.removeNamed', { n: String(index + 1) })}
                  onClick={() => onChange(rows.filter((item) => item.key !== row.key))}>{t('revision.remove')}</Button>
              )}
            </li>
          ))}
        </ol>
      )}
      {editable && rows.length < MAX_WORK && (
        <div><Button onClick={() => onChange([...rows, { key: rowKey(), text: '' }])}>{t('revision.work.add')}</Button></div>
      )}
    </Section>
  );
}

function ChecklistSection({ checklist, editable, onChange }: {
  checklist: Form['checklist']; editable: boolean; onChange: (value: Form['checklist']) => void;
}) {
  const { t } = useI18n();
  const update = (key: ChecklistKey, patch: Partial<Form['checklist'][ChecklistKey]>) =>
    onChange({ ...checklist, [key]: { ...checklist[key], ...patch } });
  return (
    <Section icon="shield" title={t('revision.checklist.title')} id="revision-checklist-title">
      <p className="muted">{t('revision.checklist.lead')}</p>
      <ul className="revision-items revision-items-wide">
        {CHECKLIST_KEYS.map((key) => {
          const item = checklist[key];
          const name = t(`revision.item.${key}`);
          return (
            <li key={key} className="revision-item">
              <strong className="revision-item-title">{name}</strong>
              <div className="revision-check-grid">
                <Field label={t('revision.checklist.status')}>
                  {(fieldId) => (
                    <select id={fieldId} disabled={!editable} value={item.status}
                      onChange={(event) => update(key, { status: event.target.value as ChecklistStatus })}>
                      {CHECKLIST_STATES.map((state) => <option key={state} value={state}>{t(`revision.status.${state}`)}</option>)}
                    </select>
                  )}
                </Field>
                <Field label={t('revision.note')}>
                  {(fieldId) => <input id={fieldId} maxLength={1000} disabled={!editable} value={item.note}
                    aria-invalid={unsafe(item.note) ? true : undefined}
                    onChange={(event) => update(key, { note: event.target.value })} />}
                </Field>
              </div>
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

function DevicesSection({ rows, editable, onChange }: { rows: DeviceRow[]; editable: boolean; onChange: (rows: DeviceRow[]) => void }) {
  const { t } = useI18n();
  const update = (key: string, patch: Partial<DeviceRow>) => onChange(rows.map((row) => (row.key === key ? { ...row, ...patch } : row)));
  return (
    <Section icon="laptop" title={t('revision.devices.title')} id="revision-devices-title">
      <p className="muted">{t('revision.devices.lead')}</p>
      {rows.length === 0 && !editable && <p className="empty">{t('revision.none')}</p>}
      {rows.length > 0 && (
        <ul className="revision-items">
          {rows.map((row, index) => {
            const name = row.name.trim() || t('revision.devices.numbered', { n: String(index + 1) });
            return (
              <li key={row.key} className="revision-item">
                <div className="revision-item-head">
                  <strong className="revision-item-title">{name}</strong>
                  {editable && (
                    <Button variant="link" aria-label={t('revision.devices.removeNamed', { name })}
                      onClick={() => onChange(rows.filter((item) => item.key !== row.key))}>{t('revision.remove')}</Button>
                  )}
                </div>
                <div className="revision-item-grid">
                  <Field label={t('revision.devices.kind')}>
                    {(fieldId) => (
                      <select id={fieldId} disabled={!editable} value={row.kind}
                        onChange={(event) => update(row.key, { kind: event.target.value as DeviceRow['kind'] })}>
                        {DEVICE_KINDS.map((kind) => <option key={kind} value={kind}>{t(`revision.kind.${kind}`)}</option>)}
                      </select>
                    )}
                  </Field>
                  <Field label={t('revision.devices.name')}>
                    {(fieldId) => <input id={fieldId} maxLength={120} disabled={!editable} value={row.name} required
                      aria-invalid={!row.name.trim() || unsafe(row.name) ? true : undefined}
                      onChange={(event) => update(row.key, { name: event.target.value })} />}
                  </Field>
                  <Field label={t('revision.devices.model')}>
                    {(fieldId) => <input id={fieldId} maxLength={120} disabled={!editable} aria-invalid={unsafe(row.model) || undefined} value={row.model}
                      onChange={(event) => update(row.key, { model: event.target.value })} />}
                  </Field>
                  <Field label={t('revision.devices.version')}>
                    {(fieldId) => <input id={fieldId} maxLength={120} disabled={!editable} aria-invalid={unsafe(row.version) || undefined} value={row.version}
                      onChange={(event) => update(row.key, { version: event.target.value })} />}
                  </Field>
                  <Field label={t('revision.devices.action')}>
                    {(fieldId) => (
                      <select id={fieldId} disabled={!editable} value={row.action}
                        onChange={(event) => update(row.key, { action: event.target.value as DeviceRow['action'] })}>
                        {DEVICE_ACTIONS.map((action) => <option key={action} value={action}>{t(`revision.action.${action}`)}</option>)}
                      </select>
                    )}
                  </Field>
                  <Field label={t('revision.note')}>
                    {(fieldId) => <input id={fieldId} maxLength={500} disabled={!editable} aria-invalid={unsafe(row.note) || undefined} value={row.note}
                      onChange={(event) => update(row.key, { note: event.target.value })} />}
                  </Field>
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {editable && rows.length < MAX_DEVICES && (
        <div>
          <Button onClick={() => onChange([...rows, { key: rowKey(), kind: 'switch', name: '', model: '', version: '', action: 'checked', note: '' }])}>
            {t('revision.devices.add')}
          </Button>
        </div>
      )}
    </Section>
  );
}

/** Suggestions belong to the customer and carry over until a technician closes them; one is never removed silently. */
function RecommendationsSection({ rows, editable, onChange }: {
  rows: RecommendationRow[]; editable: boolean; onChange: (rows: RecommendationRow[]) => void;
}) {
  const { t } = useI18n();
  const update = (key: string, patch: Partial<RecommendationRow>) =>
    onChange(rows.map((row) => (row.key === key ? { ...row, ...patch } : row)));
  return (
    <Section icon="info" title={t('revision.recommendations.title')} id="revision-recommendations-title">
      <p className="muted">{t('revision.recommendations.lead')}</p>
      {rows.length === 0 && !editable && <p className="empty">{t('revision.none')}</p>}
      {rows.length > 0 && (
        <ul className="revision-items">
          {rows.map((row, index) => (
            <li key={row.key} className="revision-item">
              <div className="revision-recommendation-grid">
                <Field label={t('revision.recommendations.text', { n: String(index + 1) })}>
                  {(fieldId) => <input id={fieldId} maxLength={500} disabled={!editable} value={row.text}
                    aria-invalid={(row.id !== null && !row.text.trim()) || unsafe(row.text) ? true : undefined}
                    onChange={(event) => update(row.key, { text: event.target.value })} />}
                </Field>
                <Field label={t('revision.checklist.status')}>
                  {(fieldId) => (
                    <select id={fieldId} disabled={!editable} value={row.status}
                      onChange={(event) => update(row.key, { status: event.target.value as RecommendationStatus })}>
                      {RECOMMENDATION_STATES.map((state) => <option key={state} value={state}>{t(`revision.rec.${state}`)}</option>)}
                    </select>
                  )}
                </Field>
              </div>
              {editable && row.id === null && (
                <div>
                  <Button variant="link" aria-label={t('revision.recommendations.removeNamed', { n: String(index + 1) })}
                    onClick={() => onChange(rows.filter((item) => item.key !== row.key))}>{t('revision.remove')}</Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {editable && rows.some((row) => row.id !== null) && <p className="help">{t('revision.recommendations.carried')}</p>}
      {editable && rows.length < MAX_RECOMMENDATIONS && (
        <div>
          <Button onClick={() => onChange([...rows, { key: rowKey(), id: null, text: '', status: 'open' }])}>{t('revision.recommendations.add')}</Button>
        </div>
      )}
    </Section>
  );
}
