import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useOutletContext } from 'react-router';
import { get, post } from '../../api/client';
import { all, org, usePolicyRevisions } from '../../api/hooks';
import type { BackupUploadKey, BackupUploadKeySummary, BackupWorkload, Organization, PolicyConfiguration, PolicyRevision } from '../../api/types';
import { Badge, Button, Dialog, Empty, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { useAuth } from '../../lib/auth';
import { formatDateTime } from '../../lib/format';
import { useOrganizationId } from './OrganizationLayout';

type UploadKey = BackupUploadKey;
type UploadKeySummary = BackupUploadKeySummary;
type Workload = BackupWorkload;
type Declared = { id: string; retentionDays: number; immutable: boolean | null };

const MAX_KEYS = 20;
/** Below this width the rows are cards: a table would hide each row's controls behind a sideways scroll. */
const CARDS = '(max-width: 900px)';

function useCards(): boolean {
  const query = () => typeof window.matchMedia === 'function' && window.matchMedia(CARDS).matches;
  const [cards, setCards] = useState(query);
  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return;
    const media = window.matchMedia(CARDS);
    const change = () => setCards(media.matches);
    media.addEventListener('change', change);
    return () => media.removeEventListener('change', change);
  }, []);
  return cards;
}
/** Product names of the collector's workload prefixes (tools/assurance/Collect-BackupEvidence.ps1). */
const products: Record<string, string> = { 'veeam-vbr': 'Veeam B&R', 'veeam-agent': 'Veeam Agent', wsb: 'Windows Server Backup' };
const statusTone = { success: 'good', failed: 'bad', running: 'neutral', unknown: 'warn' } as const;

/** Backups without signing in to the servers (docs/dev/revision-report-plan.md, stage 1). */
export function BackupsTab() {
  const organization = useOutletContext<Organization>();
  const { isAdmin, canWork } = useAuth();
  const { t } = useI18n();
  return (
    <div className="stack">
      <p className="muted">{t('backup.lead')}</p>
      {isAdmin && <UploadKeysCard organization={organization} />}
      <WorkloadsCard canEditPolicy={isAdmin} canRecord={canWork && organization.status === 'active'} />
    </div>
  );
}

function UploadKeysCard({ organization }: { organization: Organization }) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const client = useQueryClient();
  const keys = useQuery({ queryKey: ['backup-keys', id], queryFn: () => all<UploadKeySummary>(`${org(id)}/backup-upload-keys`, 5) });
  const [label, setLabel] = useState('');
  const [created, setCreated] = useState<UploadKey | null>(null);
  const [confirm, setConfirm] = useState<UploadKeySummary | null>(null);
  const refresh = async () => {
    await client.invalidateQueries({ queryKey: ['backup-keys', id] });
    await client.invalidateQueries({ queryKey: ['backup-workloads', id] });
  };
  const create = useMutation({
    mutationFn: () => post<UploadKey>(`${org(id)}/backup-upload-keys`, { label: label.trim() }),
    onSuccess: async (key) => { setCreated(key); setLabel(''); await refresh(); },
  });
  const revoke = useMutation({
    mutationFn: (key: UploadKeySummary) => post<void>(`${org(id)}/backup-upload-keys/${key.id}/revoke`, {}),
    onSuccess: async () => { setConfirm(null); await refresh(); },
  });
  const items = keys.data ?? [];
  const activeCount = items.filter((key) => !key.revokedAt).length;
  const cards = useCards();
  const status = (key: UploadKeySummary) =>
    <Badge tone={key.revokedAt ? 'neutral' : 'good'}>{t(key.revokedAt ? 'keys.revoked' : 'keys.active')}</Badge>;
  const lastUpload = (key: UploadKeySummary) => key.lastObservedAt ? formatDateTime(key.lastObservedAt, locale) : t('backup.keys.never');
  return (
    <Section title={t('backup.keys.title')} id="backup-keys-title">
      <p className="muted">{t('backup.keys.lead')}</p>
      {organization.status === 'active' && (
        <div className="form-row align-end">
          <Field label={t('backup.keys.label')}>
            {(fieldId) => <input id={fieldId} value={label} maxLength={120} placeholder="K3-HV01" onChange={(event) => setLabel(event.target.value)} />}
          </Field>
          <Button variant="primary" busy={create.isPending} disabled={!label.trim() || activeCount >= MAX_KEYS} onClick={() => create.mutate()}>
            {t('backup.keys.create')}
          </Button>
        </div>
      )}
      {activeCount >= MAX_KEYS && <p className="help">{t('backup.keys.limit')}</p>}
      <ErrorMessage error={create.error} />
      {keys.isPending && <Loading />}
      <ErrorMessage error={keys.error} onRetry={() => void keys.refetch()} />
      {keys.data && items.length === 0 && <Empty>{t('backup.keys.empty')}</Empty>}
      {items.length > 0 && cards && (
        <ul className="backup-cards">
          {items.map((key) => (
            <li key={key.id} className="backup-card">
              <div className="backup-card-head">
                <strong className="backup-card-title">{key.label}</strong>
                {status(key)}
              </div>
              <dl className="backup-card-facts">
                <div><dt>{t('backup.keys.lastUpload')}</dt><dd>{lastUpload(key)}</dd></div>
                <div><dt>{t('backup.keys.workloads')}</dt><dd>{key.workloads}</dd></div>
                <div><dt>{t('keys.prefix')}</dt><dd><span className="id">{key.keyPrefix}…</span></dd></div>
              </dl>
              {!key.revokedAt && (
                <div><Button variant="danger" onClick={() => setConfirm(key)}>{t('keys.revoke')}</Button></div>
              )}
            </li>
          ))}
        </ul>
      )}
      {items.length > 0 && !cards && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('backup.keys.label')}</th>
                <th scope="col">{t('keys.prefix')}</th>
                <th scope="col">{t('backup.keys.lastUpload')}</th>
                <th scope="col">{t('backup.keys.workloads')}</th>
                <th scope="col">{t('devices.status')}</th>
                <th scope="col"><span className="visually-hidden">{t('common.actions')}</span></th>
              </tr>
            </thead>
            <tbody>
              {items.map((key) => (
                <tr key={key.id}>
                  <th scope="row" className="wrap">{key.label}</th>
                  <td><span className="id">{key.keyPrefix}…</span></td>
                  <td>{lastUpload(key)}</td>
                  <td className="num">{key.workloads}</td>
                  <td>{status(key)}</td>
                  <td className="actions">
                    {key.revokedAt
                      ? <span className="muted" aria-hidden="true">–</span>
                      : <Button variant="danger" onClick={() => setConfirm(key)}>{t('keys.revoke')}</Button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Dialog open={created !== null} title={t('keys.secretTitle')} onClose={() => setCreated(null)}
        footer={<Button variant="primary" onClick={() => setCreated(null)}>{t('common.close')}</Button>}>
        {created && (
          <>
            <Notice tone="warn">{t('keys.secretLead')}</Notice>
            <p><code className="secret" data-testid="backup-secret">{created.uploadKey}</code></p>
            <Button onClick={() => void navigator.clipboard?.writeText(created.uploadKey)}>{t('common.copy')}</Button>
            <p className="help">{t('backup.keys.atera')}</p>
            <p><code className="wrap">Collect-BackupEvidence.ps1 -OrganizationId {id} -Upload</code></p>
          </>
        )}
      </Dialog>
      <Dialog open={confirm !== null} title={t('keys.revokeTitle')} onClose={() => setConfirm(null)}
        footer={
          <>
            <Button onClick={() => setConfirm(null)}>{t('common.cancel')}</Button>
            <Button variant="danger" busy={revoke.isPending} onClick={() => confirm && revoke.mutate(confirm)}>{t('keys.revokeConfirm')}</Button>
          </>
        }>
        <p>{t('backup.keys.revokeLead', { label: confirm?.label ?? '' })}</p>
        <ErrorMessage error={revoke.error} />
      </Dialog>
    </Section>
  );
}

function parametersOf(configuration: PolicyConfiguration, checkId: 'SYS-005' | 'SYS-006') {
  return (configuration.checks[checkId]?.parameters ?? defaults.checks[checkId].parameters) as Record<string, unknown>;
}

function WorkloadsCard({ canEditPolicy, canRecord }: { canEditPolicy: boolean; canRecord: boolean }) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const client = useQueryClient();
  const workloads = useQuery({
    queryKey: ['backup-workloads', id],
    queryFn: () => get<{ items: Workload[] }>(`${org(id)}/backup-workloads`).then((page) => page.items),
  });
  const policies = usePolicyRevisions(id);
  const revision: PolicyRevision | undefined = policies.data?.items[0];
  const expected = new Set(revision ? (parametersOf(revision.configuration, 'SYS-005').expectedWorkloadIds as string[]) : []);
  const declared = new Map((revision ? (parametersOf(revision.configuration, 'SYS-005').declaredWorkloads as Declared[] | undefined) ?? [] : [])
    .map((item) => [item.id, item] as const));
  const [draft, setDraft] = useState<Record<string, { expected: boolean; retention: string; immutable: string }>>({});
  const [selected, setSelected] = useState<string[]>([]);
  const [recording, setRecording] = useState(false);
  const rowState = (workload: Workload) => draft[workload.id] ?? {
    expected: expected.has(workload.id),
    retention: declared.get(workload.id)?.retentionDays?.toString() ?? '',
    immutable: declared.get(workload.id)?.immutable == null ? '' : String(declared.get(workload.id)!.immutable),
  };
  const items = workloads.data ?? [];
  const invalid = items.some((workload) => {
    const state = rowState(workload);
    return state.expected && !/^\d{1,5}$/.test(state.retention);
  });
  const save = useMutation({
    mutationFn: async () => {
      if (!revision) throw new Error('policy');
      const next = structuredClone(revision.configuration);
      for (const checkId of ['SYS-005', 'SYS-006'] as const) {
        if (!next.checks[checkId]) Object.assign(next.checks, { [checkId]: structuredClone(defaults.checks[checkId]) });
      }
      const sys005 = next.checks['SYS-005']!.parameters as Record<string, unknown>;
      const sys006 = next.checks['SYS-006']!.parameters as Record<string, unknown>;
      const shown = new Set(items.map((workload) => workload.id));
      // Workloads that are not shown (another source or a revoked key) keep their policy entries.
      const keep = (sys005.expectedWorkloadIds as string[]).filter((value) => !shown.has(value));
      const keepDeclared = ((sys005.declaredWorkloads as Declared[] | undefined) ?? []).filter((value) => !shown.has(value.id));
      const chosen = items.filter((workload) => rowState(workload).expected);
      sys005.expectedWorkloadIds = [...keep, ...chosen.map((workload) => workload.id)];
      sys006.expectedWorkloadIds = Array.from(new Set([...(sys006.expectedWorkloadIds as string[]).filter((v) => !shown.has(v)),
        ...chosen.map((workload) => workload.id)]));
      sys005.declaredWorkloads = [...keepDeclared, ...chosen.map((workload) => {
        const state = rowState(workload);
        return { id: workload.id, retentionDays: Number(state.retention), immutable: state.immutable === '' ? null : state.immutable === 'true' };
      })];
      return post<PolicyRevision>(`${org(id)}/policy-revisions`, { configuration: next }, `"${revision.version}"`);
    },
    onSuccess: async () => { setDraft({}); await client.invalidateQueries({ queryKey: ['policies', id] }); },
  });
  const change = (workload: Workload, patch: Partial<{ expected: boolean; retention: string; immutable: string }>) =>
    setDraft((current) => ({ ...current, [workload.id]: { ...rowState(workload), ...patch } }));
  const cards = useCards();
  // One set of controls for a row, laid out as a table row or, on narrow screens, as a card.
  const rowParts = (workload: Workload) => {
    const state = rowState(workload);
    const name = workload.id.split(':').slice(2).join(':') || workload.id;
    return {
      name,
      source: <span className="backup-source"><span>{workload.keyLabel}</span>
        <span>{products[workload.id.split(':')[0] ?? ''] ?? workload.id.split(':')[0]}</span></span>,
      status: <Badge tone={statusTone[workload.lastAttemptStatus]}>{t(`backup.status.${workload.lastAttemptStatus}`)}</Badge>,
      restore: workload.lastRestoreTestAt
        ? <><Badge tone={workload.lastRestoreTestResult === 'success' ? 'good' : 'bad'}>{t(`backup.restore.${workload.lastRestoreTestResult}`)}</Badge>
          <div className="muted small">{formatDateTime(workload.lastRestoreTestAt, locale)}</div></>
        : <span className="muted">{t('backup.restore.none')}</span>,
      select: <input type="checkbox" aria-label={t('backup.restore.selectRow', { job: name })} checked={selected.includes(workload.id)}
        onChange={(event) => setSelected((current) => event.target.checked
          ? [...current, workload.id] : current.filter((value) => value !== workload.id))} />,
      expected: <input type="checkbox" aria-label={t('backup.workloads.expectedRow', { job: name })} disabled={!canEditPolicy}
        checked={state.expected} onChange={(event) => change(workload, { expected: event.target.checked })} />,
      retention: (fieldId?: string) => <input id={fieldId} type="number" min={0} max={36500} inputMode="numeric" className="input-narrow"
        aria-label={fieldId ? undefined : t('backup.workloads.retentionRow', { job: name })} disabled={!canEditPolicy || !state.expected}
        value={state.retention} onChange={(event) => change(workload, { retention: event.target.value })} />,
      immutable: (fieldId?: string) => <select id={fieldId}
        aria-label={fieldId ? undefined : t('backup.workloads.immutableRow', { job: name })} disabled={!canEditPolicy || !state.expected}
        value={state.immutable} onChange={(event) => change(workload, { immutable: event.target.value })}>
        <option value="">{t('backup.immutable.unknown')}</option>
        <option value="true">{t('backup.immutable.yes')}</option>
        <option value="false">{t('backup.immutable.no')}</option>
      </select>,
    };
  };
  return (
    <Section title={t('backup.workloads.title')} id="backup-workloads-title">
      <p className="muted">{t('backup.workloads.lead')}</p>
      {(workloads.isPending || policies.isPending) && <Loading />}
      <ErrorMessage error={workloads.error ?? policies.error} onRetry={() => void workloads.refetch()} />
      {workloads.data && items.length === 0 && <Empty>{t('backup.workloads.empty')}</Empty>}
      {items.length > 0 && cards && (
        <ul className="backup-cards">
          {items.map((workload) => {
            const parts = rowParts(workload);
            return (
              <li key={workload.id} className="backup-card">
                <div className="backup-card-head">
                  {canRecord ? <label className="backup-check">{parts.select}<strong>{parts.name}</strong></label>
                    : <strong className="backup-card-title">{parts.name}</strong>}
                  {parts.status}
                </div>
                <div className="muted small">{parts.source}</div>
                <dl className="backup-card-facts">
                  <div><dt>{t('backup.workloads.lastAttempt')}</dt><dd>{formatDateTime(workload.lastAttemptAt, locale)}</dd></div>
                  <div><dt>{t('backup.workloads.lastSuccess')}</dt><dd>{formatDateTime(workload.lastSuccessAt, locale)}</dd></div>
                  <div><dt>{t('backup.workloads.restore')}</dt><dd>{parts.restore}</dd></div>
                </dl>
                <div className="backup-card-controls">
                  <label className="backup-check">{parts.expected}{t('backup.workloads.expected')}</label>
                  <Field label={t('backup.workloads.retention')}>{(fieldId) => parts.retention(fieldId)}</Field>
                  <Field label={t('backup.workloads.immutable')}>{(fieldId) => parts.immutable(fieldId)}</Field>
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {items.length > 0 && !cards && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                {canRecord && <th scope="col"><span className="visually-hidden">{t('backup.restore.select')}</span></th>}
                <th scope="col">{t('backup.workloads.job')}</th>
                <th scope="col">{t('backup.workloads.lastAttempt')}</th>
                <th scope="col">{t('backup.workloads.lastSuccess')}</th>
                <th scope="col">{t('backup.workloads.restore')}</th>
                <th scope="col">{t('backup.workloads.expected')}</th>
                <th scope="col">{t('backup.workloads.retention')}</th>
                <th scope="col">{t('backup.workloads.immutable')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((workload) => {
                const parts = rowParts(workload);
                return (
                  <tr key={workload.id}>
                    {canRecord && <td>{parts.select}</td>}
                    <th scope="row" className="wrap">
                      {parts.name}
                      <div className="muted small">{parts.source}</div>
                    </th>
                    <td>
                      {parts.status}
                      <div className="muted small">{formatDateTime(workload.lastAttemptAt, locale)}</div>
                    </td>
                    <td>{formatDateTime(workload.lastSuccessAt, locale)}</td>
                    <td>{parts.restore}</td>
                    <td>{parts.expected}</td>
                    <td>{parts.retention()}</td>
                    <td>{parts.immutable()}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <div className="form-row">
        {canEditPolicy && items.length > 0 && (
          <Button variant="primary" busy={save.isPending} disabled={invalid || Object.keys(draft).length === 0 || !revision}
            onClick={() => save.mutate()}>{t('backup.workloads.save')}</Button>
        )}
        {canRecord && items.length > 0 && (
          <Button disabled={selected.length === 0} onClick={() => setRecording(true)}>{t('backup.restore.record')}</Button>
        )}
      </div>
      {invalid && <p className="help">{t('backup.workloads.retentionRequired')}</p>}
      <ErrorMessage error={save.error} />
      <RestoreTestDialog open={recording} workloadIds={selected} onClose={() => setRecording(false)}
        onSaved={async () => { setRecording(false); setSelected([]); await client.invalidateQueries({ queryKey: ['backup-workloads', id] }); }} />
    </Section>
  );
}

function today(): string {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
}

function RestoreTestDialog({ open, workloadIds, onClose, onSaved }: {
  open: boolean; workloadIds: string[]; onClose: () => void; onSaved: () => Promise<void>;
}) {
  const { t } = useI18n();
  const id = useOrganizationId();
  const [date, setDate] = useState(today());
  const [result, setResult] = useState<'success' | 'failed'>('success');
  const [note, setNote] = useState('');
  // A day without a time: noon in the browser's zone, never later than now.
  const testedAt = () => {
    const at = new Date(`${date}T12:00:00`);
    return new Date(Math.min(at.getTime(), Date.now() - 1000)).toISOString().replace(/\.\d{3}Z$/, 'Z');
  };
  const save = useMutation({
    mutationFn: () => post(`${org(id)}/backup-restore-tests`, { workloadIds, testedAt: testedAt(), result, note: note.trim() || null }),
    onSuccess: async () => { setNote(''); setResult('success'); setDate(today()); await onSaved(); },
  });
  return (
    <Dialog open={open} title={t('backup.restore.title')} onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={save.isPending} disabled={!date || date > today()} onClick={() => save.mutate()}>
            {t('backup.restore.save')}
          </Button>
        </>
      }>
      <p>{workloadIds.length === 1 ? t('backup.restore.leadOne') : t('backup.restore.lead', { count: String(workloadIds.length) })}</p>
      <Field label={t('backup.restore.date')}>
        {(fieldId) => <input id={fieldId} type="date" max={today()} value={date} onChange={(event) => setDate(event.target.value)} />}
      </Field>
      <fieldset className="backup-choice">
        <legend>{t('backup.restore.result')}</legend>
        <label className="backup-check"><input type="radio" name="restore-result" checked={result === 'success'} onChange={() => setResult('success')} />{t('backup.restore.success')}</label>
        <label className="backup-check"><input type="radio" name="restore-result" checked={result === 'failed'} onChange={() => setResult('failed')} />{t('backup.restore.failed')}</label>
      </fieldset>
      <Field label={t('backup.restore.note')}>
        {(fieldId) => <textarea id={fieldId} maxLength={1000} rows={3} value={note} onChange={(event) => setNote(event.target.value)} />}
      </Field>
      <ErrorMessage error={save.error} />
    </Dialog>
  );
}
