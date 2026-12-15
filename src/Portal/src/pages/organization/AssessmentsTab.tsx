import { sourceOf } from '../../lib/check-sources';
import { useLocation, useSearchParams } from 'react-router';
import { Segments } from '../../components/Segments';
import { useEffect, useRef, useState } from 'react';
import { useAssessments } from '../../api/hooks';
import { subjectText } from '../../components/Findings';
import { Reason } from '../../components/Hint';
import { Badge, Button, Empty, ErrorMessage, Loading, resultTone } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { dot, formatDateTime } from '../../lib/format';
import { useOrganizationId } from './OrganizationLayout';

export function AssessmentsTab() {
  const { t, locale, language } = useI18n();
  const id = useOrganizationId();
  const [params] = useSearchParams();
  const location = useLocation();
  const initial = params.get('check') ?? '';
  const [scope, setScope] = useState<'current' | 'all'>(initial ? 'all' : 'current');
  const [query, setQuery] = useState(initial);
  const [subject, setSubject] = useState((location.state as { subject?: string } | null)?.subject ?? '');
  const [result, setResult] = useState('');
  const [source, setSource] = useState('');
  const [freshness, setFreshness] = useState('');
  const [since, setSince] = useState('');
  const [loadingAll, setLoadingAll] = useState(false);
  const generation = useRef(0);
  useEffect(() => () => { generation.current++; }, [id, scope, language]);
  const assessments = useAssessments(id, scope, language);
  const rows = assessments.data?.pages.flatMap((page) => page.items) ?? [];
  const items = rows.filter(row => (!subject || row.subject.key === subject)
    && (!source || sourceOf(row.checkId) === source)
    && (!result || (row.assessmentMode === 'informational' ? 'informational' : row.result ?? 'unknown') === result)
    && (!freshness || row.freshness === freshness)
    && (!since || new Date(row.observedAt).toLocaleDateString('sv-SE') >= since)
    && [row.checkId, t(`check.${row.checkId}`), subjectText(row, t)].some(text =>
      text.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase())));
  async function loadRest() {
    const run = generation.current;
    setLoadingAll(true);
    try {
      let page = await assessments.fetchNextPage();
      while (run === generation.current && !page.isError && page.hasNextPage) {
        const previous = page.data?.pages.length;
        page = await page.fetchNextPage();
        if (page.data?.pages.length === previous) break;
      }
    } finally { setLoadingAll(false); }
  }
  return (
    <>
      <Segments className="segmented-auto assessment-scope" aria-label={t('tabs.assessments')}>
        {(['current', 'all'] as const).map((value) => (
          <button type="button" className="segment" key={value} disabled={loadingAll} aria-pressed={scope === value} onClick={() => setScope(value)}>
            {t(value === 'current' ? 'assessments.scopeCurrent' : 'assessments.scopeAll')}
          </button>
        ))}
      </Segments>
      <div className="tool-filters">
        <label>{t('ux.search')}<input type="search" value={query} onChange={e => setQuery(e.target.value)} /></label>
        <label>{t('ux.source')}<select value={source} onChange={e => setSource(e.target.value)}>
          <option value="">{t('common.all')}</option>
          {['agent', 'm365', 'atera', 'backup', 'directory', 'open'].map(key =>
            <option key={key} value={key}>{t(`how.source.${key}.name`)}</option>)}
        </select></label>
        <label>{t('ux.result')}<select value={result} onChange={e => setResult(e.target.value)}>
          <option value="">{t('common.all')}</option>
          {['pass', 'fail', 'unknown', 'not_applicable', 'informational'].map(key =>
            <option key={key} value={key}>{t(`result.${key}`)}</option>)}
        </select></label>
        <label>{t('findings.freshness')}<select value={freshness} onChange={e => setFreshness(e.target.value)}>
          <option value="">{t('common.all')}</option>
          {['fresh', 'stale'].map(key => <option key={key} value={key}>{t(`freshness.${key}`)}</option>)}
        </select></label>
        <label>{t('ux.since')}<input type="date" value={since} onChange={e => setSince(e.target.value)} /></label>
        <Button onClick={() => { setQuery(''); setResult(''); setSource(''); setSubject(''); setFreshness(''); setSince(''); }}>{t('ux.clear')}</Button>
      </div>
      {subject && <button type="button" className="link-button" onClick={() => setSubject('')}>{t('ux.compare')}{dot}{t('ux.clear')}</button>}
      {assessments.hasNextPage && <div className="button-row"><span role="status">{t('ux.part')}</span>
        <Button busy={loadingAll || assessments.isFetchingNextPage} onClick={() => void loadRest()}>{t('ux.loadRest')}</Button></div>}
      {assessments.isPending && <Loading />}
      <ErrorMessage error={assessments.error} onRetry={() => void assessments.refetch()} />
      {assessments.data && !assessments.hasNextPage && !assessments.error && items.length === 0 && <Empty>{t('assessments.empty')}</Empty>}
      {items.length > 0 && (
        <div className="table-wrap record-table assessment-table">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('findings.check')}</th>
                <th scope="col">{t('findings.subject')}</th>
                <th scope="col">{t('assessments.result')}</th>
                <th scope="col">{t('assessments.explanation')}</th>
                <th scope="col">{t('assessments.observedAt')}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((assessment) => (
                <tr key={assessment.id}>
                  <th scope="row">
                    {t(`check.${assessment.checkId}`)}
                    <span className="id">{assessment.checkId}</span>
                  </th>
                  <td data-label={t('findings.subject')} className="wrap"><Whole text={subjectText(assessment, t)} />
                    {!subject && <button type="button" className="link-button compare-link" disabled={loadingAll} onClick={() => {
                      setSubject(assessment.subject.key); setQuery(assessment.checkId); setScope('all');
                      setResult(''); setSince(''); setFreshness('');
                    }}>{t('ux.compare')}</button>}
                  </td>
                  <td data-label={t('assessments.result')}>
                    {assessment.freshness === 'stale' && assessment.result !== null ? (
                      <Badge tone="warn">{t('freshness.stale')}</Badge>
                    ) : assessment.assessmentMode === 'informational' ? (
                      <Badge>{t('result.informational')}</Badge>
                    ) : (
                      <Badge tone={resultTone(assessment.result)}>{t(`result.${assessment.result ?? 'unknown'}`)}</Badge>
                    )}
                    {assessment.severity && <span className="muted result-severity">{t(`severity.${assessment.severity}`)}</span>}
                    {assessment.freshness === 'stale' && assessment.result !== null && (
                      <div className="muted small">{t('agentReport.stale', { result: t(`result.${assessment.result}`) })}</div>
                    )}
                    {assessment.reasonCode && <div className="muted small"><Reason code={assessment.reasonCode} /></div>}
                  </td>
                  <td data-label={t('assessments.explanation')} className="wrap">
                    <Whole text={assessment.explanation} />
                    {assessment.evidenceAvailability === 'expired' && <div className="muted small">{t('assessments.evidenceExpired')}</div>}
                  </td>
                  <td data-label={t('assessments.observedAt')}>
                    {formatDateTime(assessment.observedAt, locale)}
                    <div className="muted small">{t('policy.version', { version: assessment.evaluatedPolicyVersion })}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {assessments.hasNextPage && (
        <Button busy={assessments.isFetchingNextPage} onClick={() => void assessments.fetchNextPage()}>
          {t('common.loadMore')}
        </Button>
      )}
    </>
  );
}
