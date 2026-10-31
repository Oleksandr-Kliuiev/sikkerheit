import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { useOutletContext } from 'react-router';
import { post } from '../../api/client';
import { org, useReports } from '../../api/hooks';
import type { Organization, Report } from '../../api/types';
import { ReportDownload } from '../../components/ReportDownload';
import { Badge, Button, Empty, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { formatDate } from '../../lib/format';
import { completedWeeks } from '../../lib/weeks';
import { completedMonths, monthLabel } from '../../lib/months';
import { useOrganizationId } from './OrganizationLayout';

export function ReportsTab() {
  const { t, locale } = useI18n();
  const { canWork, staff } = useAuth();
  const automation = staff.reportAutomation;
  const processing = automation?.processingEnabled === true;
  const id = useOrganizationId();
  const organization = useOutletContext<Organization>();
  const client = useQueryClient();
  const reports = useReports(id);
  const weeks = useMemo(() => completedWeeks(organization.timezone, new Date(), 8), [organization.timezone]);
  const months = useMemo(() => completedMonths(organization.timezone, new Date(), 12), [organization.timezone]);
  const [kind, setKind] = useState<'weekly' | 'monthly'>('weekly');
  const [month, setMonth] = useState(0);
  const [week, setWeek] = useState(0);
  const [queued, setQueued] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => {
      const selected = kind === 'monthly' ? months[month]! : weeks[week]!;
      return post<Report>(`${org(id)}/reports`, { kind, periodStart: selected.periodStart, periodEnd: selected.periodEnd, format: 'html' });
    },
    onSuccess: async () => {
      const selected = weeks[week]!;
      setQueued(kind === 'monthly' ? monthLabel(months[month]!.periodStart, organization.timezone, locale)
        : t('reports.weekLabel', { week: selected.week, year: selected.year }));
      await client.invalidateQueries({ queryKey: ['reports', id] });
    },
  });
  return (
    <Section title={t('reports.title')} id="reports-title">
      <p className="muted">{t('reports.lead')}</p>
      <Notice>{t(kind === 'monthly' ? 'reports.monthlyManual' : !automation ? 'reports.automationUnknown' : automation.scheduledReportsEnabled
        ? 'reports.automationScheduled' : 'reports.automationManual')}</Notice>
      {automation && !processing && <Notice>{t('reports.processingPaused')}</Notice>}
      {canWork && organization.status === 'active' && (
        <div className="form-row align-end report-create-form">
          <Field label={t('reports.kind')}>
            {(fieldId) => <select id={fieldId} value={kind} disabled={create.isPending}
              onChange={event => setKind(event.target.value as 'weekly' | 'monthly')}>
              <option value="weekly">{t('reports.weekly')}</option>
              <option value="monthly">{t('reports.monthly')}</option>
            </select>}
          </Field>
          {kind === 'monthly' ? <Field label={t('reports.month')}>
            {(fieldId) => <select id={fieldId} value={month} disabled={create.isPending}
              onChange={event => setMonth(Number(event.target.value))}>
              {months.map((item, index) => <option key={item.key} value={index}>
                {monthLabel(item.periodStart, organization.timezone, locale)}
              </option>)}
            </select>}
          </Field> : <Field label={t('reports.week')}>
            {(fieldId) => (
              <select id={fieldId} value={week} disabled={create.isPending} onChange={(event) => setWeek(Number(event.target.value))}>
                {weeks.map((item, index) => (
                  <option key={item.periodStart} value={index}>
                    {t('reports.weekLabel', { week: item.week, year: item.year })}
                  </option>
                ))}
              </select>
            )}
          </Field>}
          <Button variant="primary" disabled={!processing} busy={create.isPending} onClick={() => create.mutate()}>
            {t('reports.create')}
          </Button>
        </div>
      )}
      <ErrorMessage error={create.error} />
      {queued && <Notice tone="good">{t('reports.queued', { week: queued })}</Notice>}
      {reports.isPending && <Loading />}
      <ErrorMessage error={reports.error} />
      {reports.data && reports.data.items.length === 0 && <Empty>{t('reports.empty')}</Empty>}
      {reports.data && reports.data.items.length > 0 && (
        <div className="table-wrap reports-table">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('reports.period')}</th>
                <th scope="col">{t('reports.kind')}</th>
                <th scope="col">{t('reports.language')}</th>
                <th scope="col">{t('reports.state')}</th>
                <th scope="col">
                  <span className="visually-hidden">{t('common.actions')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {reports.data.items.map((report) => (
                <tr key={report.id}>
                  <td>
                    {report.kind === 'monthly' ? monthLabel(report.periodStart, report.timezone, locale)
                      : <>{formatDate(report.periodStart, locale)} – {formatDate(new Date(new Date(report.periodEnd).getTime() - 1).toISOString(), locale)}</>}
                  </td>
                  <td>{t(report.kind === 'monthly' ? 'reports.monthly' : 'reports.weekly')}</td>
                  <td>{t(`language.${report.language}`)}</td>
                  <td>
                    <Badge tone={report.state === 'ready' ? 'good' : report.state === 'failed' ? 'bad' : 'info'}>
                      {t(`reportState.${report.state}`)}
                    </Badge>
                    {report.failureCode && <span className="muted"> · {t(`reportFailure.${report.failureCode}`)}</span>}
                  </td>
                  <td className="actions">
                    {report.state === 'ready' && (
                      <ReportDownload variant="secondary" href={`${org(id)}/reports/${report.id}/download`} />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Section>
  );
}
