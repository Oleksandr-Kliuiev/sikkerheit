import { useId } from 'react';
import { Link } from 'react-router';
import { useI18n } from '../i18n/i18n';
import { matchesReportStatus, reportStates, type ReportCategory, type ReportFilter } from '../lib/report-categories';
import { useNarrow } from '../lib/use-narrow';
import type { WeekReportStatus } from '../lib/weekly';
import { Icon, type IconName } from './Icon';
import '../styles/report-categories.css';

const names = { all: 'reportNav.both', weekly: 'reports.week', monthly: 'reports.month', revision: 'tabs.revisions' };
const glyphs: Record<ReportCategory, IconName> = { all: 'overview', weekly: 'report', monthly: 'pulse', revision: 'history' };
const categories: ReportCategory[] = ['all', 'weekly', 'monthly', 'revision'];

type Props = {
  active: ReportCategory;
  organizationId?: string;
  onChoose?: (category: ReportCategory) => void;
};

/** Revision stays in the dedicated workspace with its own permissions, drafts and review process. */
export function ReportCategories({ active, organizationId, onChoose }: Props) {
  const { t } = useI18n();
  const uid = useId();
  return <div className={'report-categories' + (organizationId ? ' report-categories-client' : '')}
    role="group" aria-label={t('reportNav.category')}>
    {categories.filter(category => category !== 'all' || organizationId).map(category => {
      const current = active === category;
      const label = uid + category;
      const detail = label + '-detail';
      const content = <>
        <Icon name={glyphs[category]} />
        <span><strong id={label}>{t(names[category])}</strong>
          <span className="report-category-hint" aria-hidden="true" id={detail}>{t(`reportNav.hint.${category}`)}</span>
        </span>
      </>;
      if (organizationId && (category === 'revision' || !onChoose)) {
        const path = '/organizations/' + encodeURIComponent(organizationId);
        const suffix = category === 'revision' ? '/revisions' : '/reports' + (category === 'all' ? '' : '?kind=' + category);
        return <Link key={category} to={path + suffix} aria-current={current ? 'page' : undefined}
          aria-describedby={detail}>{content}</Link>;
      }
      return <button type="button" key={category} aria-describedby={detail}
        aria-pressed={current} onClick={() => { if (!current) onChoose?.(category); }}>{content}</button>;
    })}
  </div>;
}

const statusLook: Record<WeekReportStatus, { tone: string; icon: IconName }> = {
  ready: { tone: 'good', icon: 'ok' },
  reserved: { tone: 'warn', icon: 'unknown' },
  queued: { tone: 'info', icon: 'clock' },
  failed: { tone: 'bad', icon: 'warning' },
  missing: { tone: 'neutral', icon: 'report' },
  ongoing: { tone: 'neutral', icon: 'clock' },
  notYet: { tone: 'neutral', icon: 'clock' },
};

export function ReportStatusBadge({ status }: { status: WeekReportStatus }) {
  const { t } = useI18n();
  const look = statusLook[status];
  return <span className={'badge badge-' + look.tone + ' badge-icon'}><Icon name={look.icon} />{t(`weekly.state.${status}`)}</span>;
}

/** The count of a choice is unknown until the list has been read: the button then stands without a number. */
type Choice<T extends string> = { value: T; label: string; count: number | undefined };
const counted = (label: string, count: number | undefined) => count === undefined ? label : `${label} · ${count}`;

export function ReportFilterOptions<T extends string>({ choices, filter, onChange }: {
  choices: Choice<T>[]; filter: T; onChange: (next: T) => void;
}) {
  const { t } = useI18n();
  const narrow = useNarrow();
  const label = t('reportNav.filter');
  if (narrow) return <div className="report-filters">
    <select aria-label={label} value={filter} onChange={event => onChange(event.target.value as T)}>
      {choices.map(({ value, label, count }, index) =>
        <option key={value} value={value}>{counted(index === 0 ? t('reportNav.allStates') : label, count)}</option>)}
    </select>
  </div>;
  return <div className="report-filters" role="group" aria-label={label}>
    {choices.map(({ value, label, count }) =>
      <button type="button" key={value} aria-pressed={filter === value}
        onClick={() => onChange(value)}>{counted(label, count)}</button>)}
  </div>;
}

export function ReportFilters({ statuses, filter, onChange }: {
  statuses: WeekReportStatus[] | undefined; filter: ReportFilter; onChange: (next: ReportFilter) => void;
}) {
  const { t } = useI18n();
  const values: ReportFilter[] = ['', 'attention', ...reportStates];
  const choices = values.map(value => ({
    value,
    count: statuses?.filter(status => matchesReportStatus(status, value)).length,
    label: t(!value ? 'common.all' : value === 'attention' ? 'ux.attention' : 'weekly.state.' + value),
  })).filter(({ value, count }) => count || !value || value === filter || value === 'attention');
  return <ReportFilterOptions choices={choices} filter={filter} onChange={value => onChange(value === filter ? '' : value)} />;
}
