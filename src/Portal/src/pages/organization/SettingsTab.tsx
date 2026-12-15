import { DraftGuard } from '../../components/DraftGuard';
import type { InfiniteData } from '@tanstack/react-query';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useOutletContext } from 'react-router';
import { idempotencyKey, patch, post } from '../../api/client';
import { org, useAudit, useExport, useStaff } from '../../api/hooks';
import type { Device, Organization, OrganizationExport, Page, Report } from '../../api/types';
import { Badge, Button, Dialog, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n, type Language } from '../../i18n/i18n';
import { auditActionText, auditTargetText, shortId } from '../../lib/audit';
import { useAuth } from '../../lib/auth';
import { dot, formatDateTime } from '../../lib/format';
import { useOrganizationId } from './OrganizationLayout';

export function SettingsTab() {
  const { isAdmin } = useAuth();
  const { t } = useI18n();
  if (!isAdmin) {
    return <Notice>{t('problem.forbidden')}</Notice>;
  }
  return <AdminSettings />;
}

function AdminSettings() {
  const { t, locale } = useI18n();
  const client = useQueryClient();
  const [history, setHistory] = useState(false);
  const id = useOrganizationId();
  // Remember only this customer's latest request during the current portal session.
  const [exportId, setExportId] = useState(() => client.getQueryData<string>(['latest-export', id]) ?? null);
  const status = useExport(id, exportId);
  return (
    <div className="stack">
      <nav className="jump-links" aria-label={t('ux.jump')}>
        <a href="#export-title">{t('settings.export')}
          {status.data && <>{dot}{t(`exportState.${status.data.state}`)}
            {status.data.expiresAt && <>{dot}{t('settings.exportExpires', { time: formatDateTime(status.data.expiresAt, locale) })}</>}
          </>}
        </a>
        <a href="#audit-title" onClick={() => setHistory(true)}>{t('settings.audit')}</a>
        <a href="#lifecycle-title">{t('settings.lifecycle')}</a>
      </nav>
      <div className="grid-2">
        <DetailsCard />
        <ExportCard status={status} setExportId={setExportId} />
      </div>
      <AuditCard open={history} setOpen={setHistory} />
      <LifecycleCard current={status.data} />
    </div>
  );
}

function useOrganizationRefresh() {
  const client = useQueryClient();
  const id = useOrganizationId();
  return async () => {
    await client.invalidateQueries({ queryKey: ['organization', id] });
    await client.invalidateQueries({ queryKey: ['organizations'] });
    await client.invalidateQueries({ queryKey: ['audit', id] });
  };
}

function DetailsCard() {
  const { t } = useI18n();
  const organization = useOutletContext<Organization>();
  const refresh = useOrganizationRefresh();
  const [name, setName] = useState(organization.name);
  const [timezone, setTimezone] = useState(organization.timezone);
  const [reportLanguage, setReportLanguage] = useState<Language>(organization.reportLanguage);
  const [saved, setSaved] = useState<Pick<Organization, 'name' | 'timezone' | 'reportLanguage'>>(organization);
  const fields = { name: name.trim(), timezone: timezone.trim(), reportLanguage };
  const dirty = fields.name !== saved.name || fields.timezone !== saved.timezone || reportLanguage !== saved.reportLanguage;
  const valid = !!fields.name && !!fields.timezone && organization.status === 'active';
  const save = useMutation({
    mutationFn: (submitted: typeof fields) => patch<Organization>(org(organization.id), submitted),
    onSuccess: async (_, submitted) => {
      setSaved(submitted);
      await refresh();
    },
  });
  return (
    <Section icon="customers" title={t('settings.details')} id="details-title">
      <ErrorMessage error={save.error} />
      <DraftGuard dirty={dirty} save={valid && !save.isPending ? async () => { await save.mutateAsync(fields); return true; } : undefined} />
      {dirty && <p role="status">{t('ux.unsaved')}</p>}
      {!dirty && save.isSuccess && <Notice tone="good">{t('settings.saved')}</Notice>}
      <fieldset disabled={organization.status !== 'active'}>
        <Field label={t('orgs.name')}>
          {(id) => <input id={id} value={name} maxLength={120} onChange={(event) => setName(event.target.value)} />}
        </Field>
        <Field label={t('orgs.timezone')}>
          {(id) => <input id={id} value={timezone} maxLength={80} onChange={(event) => setTimezone(event.target.value)} />}
        </Field>
        <Field label={t('orgs.reportLanguage')}>
          {(id) => (
            <select id={id} value={reportLanguage} onChange={(event) => setReportLanguage(event.target.value as Language)}>
              {(['nb', 'nn', 'en'] as const).map((value) => (
                <option key={value} value={value}>
                  {t(`language.${value}`)}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Button variant="primary" busy={save.isPending} disabled={!valid || !dirty} onClick={() => save.mutate(fields)}>
          {t('common.save')}
        </Button>
      </fieldset>
    </Section>
  );
}

const transitions: Record<Organization['status'], ('disable' | 'enable' | 'schedule_deletion' | 'cancel_deletion')[]> = {
  active: ['disable'],
  disabled: ['enable', 'schedule_deletion'],
  deletion_scheduled: ['cancel_deletion'],
};

function LifecycleCard({ current }: { current: OrganizationExport | undefined }) {
  const [action, setAction] = useState<string | null>(null);
  const { t, locale } = useI18n();
  const organization = useOutletContext<Organization>();
  const refresh = useOrganizationRefresh();
  const [reason, setReason] = useState('');
  const [exportWaived, setExportWaived] = useState(false);
  const change = useMutation({
    mutationFn: (action: string) => post<Organization>(`${org(organization.id)}/lifecycle`, {
      action, reason: reason.trim(), idempotencyKey: idempotencyKey(),
      ...(action === 'schedule_deletion' ? { exportWaived } : {}),
    }),
    onSuccess: async () => {
      setAction(null);
      setReason('');
      setExportWaived(false);
      await refresh();
    },
  });
  return (
    <Section icon="shield" title={t('settings.lifecycle')} id="lifecycle-title"
      actions={<Badge tone={organization.status === 'active' ? 'good' : 'warn'}>{t(`orgStatus.${organization.status}`)}</Badge>}>
      <p className="muted">{t('settings.lifecycleLead')}</p>
      {organization.deletionDueAt && (
        <Notice tone="warn">{t('settings.deletionDue', { time: formatDateTime(organization.deletionDueAt, locale) })}</Notice>
      )}
      {action && <Dialog open title={t('ux.confirmLifecycle', { name: organization.name })}
        onClose={() => { if (!change.isPending) setAction(null); }}
        footer={<>
          <Button disabled={change.isPending} onClick={() => setAction(null)}>{t('common.cancel')}</Button>
          <Button variant="danger" busy={change.isPending} onClick={() => change.mutate(action)}>{t(`settings.action.${action}`)}</Button>
        </>}>
        <p>{t('settings.reason')}{'\u00a0— '}{reason}</p>
        {action === 'disable' && <Notice tone="warn">{t('ux.stop')}</Notice>}
        {action === 'schedule_deletion' && <>
          <Notice tone="warn">{t('settings.lifecycleLead')} {t('ux.cancelPeriod')}</Notice>
          <p>{t('settings.export')}{'\u00a0— '}{exportWaived ? t('settings.exportWaived') : current
            ? t(`exportState.${current.state}`) : t('ux.noExport')}</p>
          {!exportWaived && current?.expiresAt && <p>{t('settings.exportExpires', { time: formatDateTime(current.expiresAt, locale) })}</p>}
        </>}
        <ErrorMessage error={change.error} />
      </Dialog>}
      <Field label={t('settings.reason')}>
        {(id) => <textarea id={id} rows={2} maxLength={1000} value={reason} onChange={(event) => setReason(event.target.value)} />}
      </Field>
      {organization.status === 'disabled' && (
        <div className="checks">
          <label className="check">
            <input type="checkbox" checked={exportWaived} onChange={(event) => setExportWaived(event.target.checked)} />
            {t('settings.exportWaived')}
          </label>
        </div>
      )}
      <div className="button-row">
        {transitions[organization.status].map((action) => (
          <Button key={action} variant={action === 'schedule_deletion' || action === 'disable' ? 'danger' : 'primary'}
            busy={change.isPending} disabled={!reason.trim()} onClick={() => { change.reset(); setAction(action); }}>
            {t(`settings.action.${action}`)}
          </Button>
        ))}
      </div>
    </Section>
  );
}

function ExportCard({ status, setExportId }: { status: ReturnType<typeof useExport>; setExportId: (id: string) => void }) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const client = useQueryClient();
  const create = useMutation({
    mutationFn: () => post<OrganizationExport>(`${org(id)}/exports`, { idempotencyKey: idempotencyKey() }),
    onSuccess: (created) => {
      client.setQueryData(['latest-export', id], created.id);
      client.setQueryData(['export', id, created.id], created);
      setExportId(created.id);
    },
  });
  const current = status.data;
  return (
    <Section icon="download" title={t('settings.export')} id="export-title">
      <p className="muted">{t('settings.exportLead')}</p>
      <ErrorMessage error={create.error ?? status.error} />
      {current && (
        <Notice tone={current.state === 'ready' ? 'good' : current.state === 'queued' ? 'info' : 'bad'}>
          {t(`exportState.${current.state}`)}{' '}
          {current.state === 'ready' && current.expiresAt && t('settings.exportExpires', { time: formatDateTime(current.expiresAt, locale) })}
        </Notice>
      )}
      <div className="button-row">
        <Button variant="primary" busy={create.isPending || current?.state === 'queued'} onClick={() => create.mutate()}>
          {t('settings.createExport')}
        </Button>
        {current?.state === 'ready' && (
          <a className="button button-secondary" href={`${org(id)}/exports/${current.id}/download`} download>
            {t('settings.downloadExport')}
          </a>
        )}
      </div>
    </Section>
  );
}

/** A long id, shortened; the whole id is in the title for when it has to be traced. */
function AuditId({ id }: { id: string }) {
  const { t } = useI18n();
  return id ? <code className="muted" title={t('audit.idTitle', { id })}>{shortId(id)}</code> : null;
}

function AuditCard({ open, setOpen }: { open: boolean; setOpen: (open: boolean) => void }) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const audit = useAudit(id, open);
  const staff = useStaff();
  const names = new Map((staff.data ?? []).map((member) => [member.entraUserId, member.displayName ?? member.entraUserId]));
  const rows = audit.data?.pages.flatMap((page) => page.items) ?? [];
  const [action, setAction] = useState('');
  const [outcome, setOutcome] = useState('');
  const [since, setSince] = useState('');
  const [until, setUntil] = useState('');
  const cache = useQueryClient();
  const devices = new Map<string, string>();
  for (const [, data] of cache.getQueriesData<InfiniteData<Page<Device>> | Device[]>({ queryKey: ['devices', id] })) {
    for (const pc of Array.isArray(data) ? data : data?.pages?.flatMap(page => page.items) ?? []) devices.set(pc.id, pc.displayName);
  }
  const reports = cache.getQueryData<Page<Report>>(['reports', id])?.items ?? [];
  const items = rows.filter(row => {
    const date = new Date(row.occurredAt).toLocaleDateString('sv-SE');
    return (!action || row.action === action) && (!outcome || row.outcome === outcome)
      && (!since || date >= since) && (!until || date <= until);
  });
  return (
    <Section icon="history" title={t('settings.audit')} id="audit-title">
      <details open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>{t('common.details')}</summary>
        {audit.isPending && open && <Loading />}
        <ErrorMessage error={audit.error} />
        <div className="tool-filters">
          <label>{t('audit.action')}<select value={action} onChange={e => setAction(e.target.value)}>
            <option value="">{t('common.all')}</option>
            {[...new Set(rows.map(row => row.action))].sort().map(key =>
              <option key={key} value={key}>{auditActionText(key, t) ?? key}</option>)}
          </select></label>
          <label>{t('audit.outcome')}<select value={outcome} onChange={e => setOutcome(e.target.value)}>
            <option value="">{t('common.all')}</option>
            {[...new Set(rows.map(row => row.outcome))].map(key =>
              <option key={key} value={key}>{t(`audit.outcome.${key}`)}</option>)}
          </select></label>
          <label>{t('ux.since')}<input type="date" value={since} max={until} onChange={e => setSince(e.target.value)} /></label>
          <label>{t('ux.until')}<input type="date" value={until} min={since} onChange={e => setUntil(e.target.value)} /></label>
          <Button onClick={() => { setAction(''); setOutcome(''); setSince(''); setUntil(''); }}>{t('ux.clear')}</Button>
        </div>
        {audit.hasNextPage && <p role="status">{t('ux.part')}</p>}
        {!audit.hasNextPage && !audit.isPending && !audit.error && items.length === 0 && <p>{t('ux.none')}</p>}
        {items.length > 0 && (
          <div className="table-wrap record-table audit-table">
            <table className="table compact">
              <thead>
                <tr>
                  <th scope="col">{t('audit.time')}</th>
                  <th scope="col">{t('audit.actor')}</th>
                  <th scope="col">{t('audit.action')}</th>
                  <th scope="col">{t('audit.target')}</th>
                  <th scope="col">{t('audit.outcome')}</th>
                </tr>
              </thead>
              <tbody>
                {items.map((event) => {
                  const action = auditActionText(event.action, t);
                  const target = auditTargetText(event.targetType, t);
                  const title = event.targetType === 'device' ? devices.get(event.targetId) ?? t('ux.unknownName')
                    : event.targetType === 'report' ? reports.find(r => r.id === event.targetId)?.periodStart.slice(0, 10) ?? t('ux.unknownName') : '';
                  const staffName = event.actorId ? names.get(event.actorId) : undefined;
                  return (
                    <tr key={event.id}>
                      <td data-label={t('audit.time')}>{formatDateTime(event.occurredAt, locale)}</td>
                      <td data-label={t('audit.actor')}>
                        {event.actorType === 'system' ? t('audit.system')
                          : event.actorType === 'device' ? [t('audit.actorDevice'), devices.get(event.actorId ?? '') ?? t('ux.unknownName')].join(dot)
                          : staffName ?? <>{t('audit.actorStaff')} <AuditId id={event.actorId ?? ''} />{dot}{t('ux.unknownName')}</>}
                      </td>
                      <td data-label={t('audit.action')} className="wrap">{action ?? <code>{event.action}</code>}</td>
                      <td data-label={t('audit.target')} className="wrap">
                        {target ?? <code>{event.targetType}</code>}
                        {/* The customer is the one on this page; other objects keep a short id to tell rows apart. */}
                        {event.targetType !== 'organization' && <> <AuditId id={event.targetId} /> {title}</>}
                      </td>
                      <td data-label={t('audit.outcome')}>{t(`audit.outcome.${event.outcome}`)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {audit.hasNextPage && (
          <Button busy={audit.isFetchingNextPage} onClick={() => void audit.fetchNextPage()}>
            {t('common.loadMore')}
          </Button>
        )}
      </details>
    </Section>
  );
}
