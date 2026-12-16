import { useQuery } from '@tanstack/react-query';
import { post } from '../../api/client';
import { org } from '../../api/hooks';
import type { PolicyConfiguration, PolicyImpact } from '../../api/types';
import { ErrorMessage, Loading, Notice } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { arrow, formatDateTime } from '../../lib/format';
import './quality.css';

export function PolicyImpactPreview({ organizationId, version, configuration }: {
  organizationId: string; version: number; configuration: PolicyConfiguration;
}) {
  const { t, locale } = useI18n();
  const impact = useQuery({ queryKey: ['policy-impact', organizationId, version, configuration], retry: false,
    queryFn: () => post<PolicyImpact>(`${org(organizationId)}/policy-impact`, { configuration }, `"${version}"`) });
  return <section className="policy-impact" aria-label={t('impact.title')}>
    <h3>{t('impact.title')}</h3><p className="help">{t('impact.help')}</p>
    {impact.isPending && <Loading />}<ErrorMessage error={impact.error} onRetry={() => void impact.refetch()} />
    {impact.data && <>
      <p className="help">{t('impact.basis', { count: impact.data.pairs, subjects: impact.data.subjects,
        version: impact.data.policyVersion, time: formatDateTime(impact.data.evaluatedAt, locale) })}</p>
      {impact.data.stalePairs > 0 && <Notice tone="warn">{t('impact.stale', { count: impact.data.stalePairs })}</Notice>}
      <div className="quality-grid">{(['critical', 'warning', 'unknown', 'pass', 'informational', 'notApplicable', 'inactive'] as const)
        .map(state => <div className="quality-stat" key={state}><span>{t(`impact.state.${state}`)}</span>
          <strong>{impact.data.before[state]}{arrow}{impact.data.after[state]}</strong></div>)}</div>
      <details><summary>{t('impact.transitions')}</summary><ul className="quality-list">
        {impact.data.transitions.filter(row => row.before !== row.after).map(row => <li key={`${row.checkId}-${row.before}-${row.after}`}>
          <code>{row.checkId}</code> {t(`impact.state.${row.before}`)}{arrow}{t(`impact.state.${row.after}`)}:{'\u00a0'}<strong>{row.count}</strong>
        </li>)}
      </ul></details>
    </>}
  </section>;
}
