import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useOutletContext } from 'react-router';
import { idempotencyKey, patch, post, put } from '../../api/client';
import { org, useAudit, useExport, useReportSettings, useReportTemplates, useStaff } from '../../api/hooks';
import type { Organization, OrganizationExport, OrganizationReportSettings } from '../../api/types';
import { Badge, Button, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n, type Language } from '../../i18n/i18n';
import { auditActionText, auditTargetText, shortId } from '../../lib/audit';
import { useAuth } from '../../lib/auth';
import { formatDateTime } from '../../lib/format';
import { useOrganizationId } from './OrganizationLayout';

export function SettingsTab() {
  const { isAdmin } = useAuth();
  const { t } = useI18n();
  if (!isAdmin) {
    return <Notice>{t('problem.forbidden')}</Notice>;
  }
  return (
    <div className="stack">
      <div className="grid-2">
        <DetailsCard />
        <LifecycleCard />
      </div>
      <div className="grid-2">
        <WeeklyTemplateCard />
        <ExportCard />
      </div>
      <AuditCard />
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
  const [saved, setSaved] = useState(false);
  const save = useMutation({
    mutationFn: () => patch<Organization>(org(organization.id), { name: name.trim(), timezone, reportLanguage }),
    onSuccess: async () => {
      setSaved(true);
      await refresh();
    },
  });
  return (
    <Section title={t('settings.details')} id="details-title">
      <ErrorMessage error={save.error} />
      {saved && <Notice tone="good">{t('settings.saved')}</Notice>}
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
        <Button variant="primary" busy={save.isPending} disabled={!name.trim()} onClick={() => save.mutate()}>
          {t('common.save')}
        </Button>
      </fieldset>
    </Section>
  );
}

/** Which template the automatic weekly report of this customer uses. An archived choice is shown, and says the default is used instead. */
function WeeklyTemplateCard() {
  const { t } = useI18n();
  const organization = useOutletContext<Organization>();
  const client = useQueryClient();
  const settings = useReportSettings(organization.id);
  const templates = useReportTemplates('weekly', true);
  const builtIn = templates.data?.find((template) => template.builtIn);
  const stored = settings.data ? settings.data.weeklyTemplateId ?? builtIn?.id ?? '' : '';
  const [picked, setPicked] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const value = picked ?? stored;
  const current = templates.data?.find((template) => template.id === stored);
  const options = (templates.data ?? []).filter((template) => !template.archived || template.id === stored);
  const save = useMutation({
    mutationFn: () => put<OrganizationReportSettings>(`${org(organization.id)}/report-settings`, { weeklyTemplateId: value === builtIn?.id ? null : value }),
    onSuccess: async () => {
      setSaved(true);
      await client.invalidateQueries({ queryKey: ['report-settings', organization.id] });
      setPicked(null);
    },
  });
  return (
    <Section title={t('settings.weeklyTemplate')} id="weekly-template-title">
      <ErrorMessage error={settings.error ?? templates.error ?? save.error} />
      {saved && <Notice tone="good">{t('settings.saved')}</Notice>}
      {current?.archived && <Notice tone="warn">{t('settings.weeklyTemplateArchived')}</Notice>}
      {(settings.isPending || templates.isPending) && <Loading />}
      {settings.data && templates.data && (
        <fieldset disabled={organization.status !== 'active'}>
          <Field label={t('settings.weeklyTemplateField')} help={t('settings.weeklyTemplateHelp')}>
            {(id) => (
              <select id={id} value={value} onChange={(event) => { setPicked(event.target.value); setSaved(false); }}>
                {options.map((template) => (
                  <option key={template.id} value={template.id}>
                    {template.archived ? t('settings.weeklyTemplateArchivedOption', { name: template.name }) : template.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Button variant="primary" busy={save.isPending} disabled={value === stored || !value} onClick={() => save.mutate()}>
            {t('common.save')}
          </Button>
        </fieldset>
      )}
    </Section>
  );
}

const transitions: Record<Organization['status'], ('disable' | 'enable' | 'schedule_deletion' | 'cancel_deletion')[]> = {
  active: ['disable'],
  disabled: ['enable', 'schedule_deletion'],
  deletion_scheduled: ['cancel_deletion'],
};

function LifecycleCard() {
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
      setReason('');
      setExportWaived(false);
      await refresh();
    },
  });
  return (
    <Section title={t('settings.lifecycle')} id="lifecycle-title"
      actions={<Badge tone={organization.status === 'active' ? 'good' : 'warn'}>{t(`orgStatus.${organization.status}`)}</Badge>}>
      <p className="muted">{t('settings.lifecycleLead')}</p>
      {organization.deletionDueAt && (
        <Notice tone="warn">{t('settings.deletionDue', { time: formatDateTime(organization.deletionDueAt, locale) })}</Notice>
      )}
      <ErrorMessage error={change.error} />
      <Field label={t('settings.reason')}>
        {(id) => <textarea id={id} rows={2} maxLength={1000} value={reason} onChange={(event) => setReason(event.target.value)} />}
      </Field>
      {organization.status === 'disabled' && (
        <label className="check">
          <input type="checkbox" checked={exportWaived} onChange={(event) => setExportWaived(event.target.checked)} />
          {t('settings.exportWaived')}
        </label>
      )}
      <div className="button-row">
        {transitions[organization.status].map((action) => (
          <Button key={action} variant={action === 'schedule_deletion' || action === 'disable' ? 'danger' : 'primary'}
            busy={change.isPending} disabled={!reason.trim()} onClick={() => change.mutate(action)}>
            {t(`settings.action.${action}`)}
          </Button>
        ))}
      </div>
    </Section>
  );
}

function ExportCard() {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const [exportId, setExportId] = useState<string | null>(null);
  const status = useExport(id, exportId);
  const create = useMutation({
    mutationFn: () => post<OrganizationExport>(`${org(id)}/exports`, { idempotencyKey: idempotencyKey() }),
    onSuccess: (created) => setExportId(created.id),
  });
  const current = status.data;
  return (
    <Section title={t('settings.export')} id="export-title">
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

function AuditCard() {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const [open, setOpen] = useState(false);
  const audit = useAudit(id, open);
  const staff = useStaff();
  const names = new Map((staff.data ?? []).map((member) => [member.entraUserId, member.displayName ?? member.entraUserId]));
  const items = audit.data?.pages.flatMap((page) => page.items) ?? [];
  return (
    <Section title={t('settings.audit')} id="audit-title">
      <details onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary>{t('common.details')}</summary>
        {audit.isPending && open && <Loading />}
        <ErrorMessage error={audit.error} />
        {items.length > 0 && (
          <div className="table-wrap">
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
                  const staffName = event.actorId ? names.get(event.actorId) : undefined;
                  return (
                    <tr key={event.id}>
                      <td>{formatDateTime(event.occurredAt, locale)}</td>
                      <td>
                        {event.actorType === 'system' ? t('audit.system')
                          : event.actorType === 'device' ? t('audit.actorDevice')
                          : staffName ?? <>{t('audit.actorStaff')} <AuditId id={event.actorId ?? ''} /></>}
                      </td>
                      <td className="wrap">{action ?? <code>{event.action}</code>}</td>
                      <td className="wrap">
                        {target ?? <code>{event.targetType}</code>}
                        {/* The customer is the one on this page; other objects keep a short id to tell rows apart. */}
                        {event.targetType !== 'organization' && <> <AuditId id={event.targetId} /></>}
                      </td>
                      <td>{t(`audit.outcome.${event.outcome}`)}</td>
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
