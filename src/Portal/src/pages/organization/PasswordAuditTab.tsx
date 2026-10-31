import { useEffect, useRef, useState } from 'react';
import { Badge, Button, Notice, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { formatDateTime } from '../../lib/format';
import { parsePasswordAudit, PasswordAuditError, passwordSources, readPasswordAudit, type PasswordAuditResult } from '../../lib/password-audit';
import demo from '../../../../../tools/password_audit/examples/multi-browser-demo.json';
import { useOrganizationId } from './OrganizationLayout';
import { PasswordAuditSetup } from './PasswordAuditSetup';
import './password-audit.css';

export function PasswordAuditTab() {
  const organizationId = useOrganizationId();
  // No result survives customer navigation, including a slow local file read finishing afterwards.
  return <LocalAudit key={organizationId} organizationId={organizationId} />;
}

function LocalAudit({ organizationId }: { organizationId: string }) {
  const { t, locale } = useI18n();
  const input = useRef<HTMLInputElement>(null);
  const sequence = useRef(0);
  const [result, setResult] = useState<PasswordAuditResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [page, setPage] = useState(0);
  useEffect(() => () => { sequence.current++; }, []);
  function clear() {
    sequence.current++;
    setResult(null); setError(null); setBusy(false); setPage(0);
    if (input.current) input.current.value = '';
  }
  async function open(file: File) {
    clear();
    const current = sequence.current;
    setBusy(true);
    try {
      const next = await readPasswordAudit(file, organizationId);
      if (current === sequence.current) setResult(next);
    } catch (error) {
      if (current === sequence.current) setError(error instanceof PasswordAuditError ? error.code : 'unreadable');
    } finally {
      if (current === sequence.current) setBusy(false);
    }
  }
  function showDemo() {
    clear();
    setResult(parsePasswordAudit(JSON.stringify({ ...demo, organizationId,
      observedAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') }), organizationId));
  }
  const attention = result?.entries.filter(row => row.policyFlags.length || row.otherAccountsSharingPassword
    || row.breachStatus === 'found_in_supplied_corpus' || !row.passwordAvailable) ?? [];
  const pageCount = Math.max(1, Math.ceil(attention.length / 20));
  const applicationName = (application: keyof typeof passwordSources) => application === 'other_browser' || application === 'other_manager'
    ? t(`passwordAudit.application.${application}`) : passwordSources[application].name;
  return <div className="stack password-audit">
    <div className="password-audit-start">
    <PasswordAuditSetup organizationId={organizationId} />
    <Section title={t('passwordAudit.title')}>
      <p className="password-audit-copy">{t('passwordAudit.intro')}</p>
      <Notice>{t('passwordAudit.localOnly')}</Notice>
      <div className="password-audit-actions">
        <Button variant="primary" busy={busy} onClick={() => input.current?.click()}>{t('passwordAudit.open')}</Button>
        <Button onClick={showDemo}>{t('passwordAudit.demo')}</Button>
        {(result || error || busy) && <Button onClick={clear}>{t('passwordAudit.clear')}</Button>}
      </div>
      <input ref={input} type="file" accept=".json,application/json" hidden aria-label={t('passwordAudit.open')}
        onChange={event => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = '';
          if (file) void open(file);
        }} />
      {error && <Notice tone="bad">{t(`passwordAudit.error.${error}`)}</Notice>}
      <details className="password-audit-help"><summary>{t('passwordAudit.coverageHelp')}</summary>
        <p className="password-audit-copy">{t('passwordAudit.browserHelp')}</p>
        <p className="password-audit-copy">{t('passwordAudit.qualification')}</p>
      </details>
    </Section>
    </div>
    {result && <>
      <Section title={t('passwordAudit.summary')}>
        <div className="password-audit-meta">
          <Badge tone={result.mode === 'synthetic_demo' ? 'info' : 'neutral'}>
            {t(`passwordAudit.mode.${result.mode}`)}</Badge>
          <Badge tone="neutral">{t(`passwordAudit.status.${result.assessmentStatus}`)}</Badge>
          <span className="help">{t('passwordAudit.analyzedAt', { time: formatDateTime(result.observedAt, locale) })}</span>
        </div>
        <dl className="password-audit-metrics">{[
          ['selected', result.scope.selectedEntries], ['checked', result.scope.checkedEntries],
          ['flagged', result.summary.policyFlaggedEntries], ['reused', result.summary.reusedEntries],
          ['exposed', result.summary.exposedEntries ?? t('passwordAudit.notChecked')],
          ['unavailable', result.scope.passwordUnavailableEntries],
        ].map(([label, count]) => <div key={label}><dt>{t(`passwordAudit.metric.${label}`)}</dt><dd>{count}</dd></div>)}</dl>
        <p className="password-audit-copy help">{t('passwordAudit.countHelp')}</p>
        <p className="password-audit-copy">{t('passwordAudit.policy', { minimum: result.policy.minimumLength })}
          {' '}{t(result.policy.blocklistProvided ? 'passwordAudit.blocklist.yes' : 'passwordAudit.blocklist.no')}</p>
        <Notice tone="warn">{t('passwordAudit.evidenceLimit')}</Notice>
      </Section>
      <Section title={t('passwordAudit.sources')}>
        <p className="password-audit-copy">{t('passwordAudit.scopeLimit')}</p>
        <div className="password-audit-sources" role="region" aria-label={t('passwordAudit.sources')} tabIndex={0}>
          {result.sources.map(source => <article className="password-audit-source" key={source.sourceId}>
          <h3>{applicationName(source.application)}</h3>
          <p className="help">{t('passwordAudit.sourceNumber', { number: source.sourceId.slice(7) })}</p>
          <Badge tone={['not_provided', 'unsupported', 'partial'].includes(source.status) ? 'warn' : 'neutral'}>
            {t(`passwordAudit.status.${source.status}`)}</Badge>
          <p>{t('passwordAudit.sourceCounts', { selected: source.coverage.selectedEntries, checked: source.coverage.checkedEntries })}</p>
          <p className="help">{t('passwordAudit.exclusions', { excluded: source.coverage.excludedRows, unmapped: source.coverage.unmappedRows })}</p>
        </article>)}</div>
      </Section>
      <Section title={t('passwordAudit.review')}>
        <p className="password-audit-copy">{t('passwordAudit.reviewHelp')}</p>
        {!attention.length && <Notice>{t(result.scope.selectedEntries ? 'passwordAudit.noFlags' : 'passwordAudit.noEntries')}</Notice>}
        <div className="password-audit-entries" role="region" aria-label={t('passwordAudit.review')} tabIndex={0}>
          {attention.slice(page * 20, (page + 1) * 20).map(row => {
          const source = result.sources.find(source => source.sourceId === row.sourceId)!;
          return <article className="password-audit-entry" key={`${row.sourceId}:${row.entry}`}>
            <h3 data-raw="service-hostname">{row.service}</h3>
            <p className="help">{applicationName(source.application)} · {t('passwordAudit.entryLabel', {
              source: row.sourceId.slice(7), account: row.accountRef.slice(14), entry: row.entry })}</p>
            <ul>
              {!row.passwordAvailable && <li>{t('passwordAudit.passwordMissing')}</li>}
              {row.policyFlags.map(flag => <li key={flag}>{t(`passwordAudit.flag.${flag}`)}</li>)}
              {row.otherAccountsSharingPassword > 0 && <li>{t('passwordAudit.reuse', { count: row.otherAccountsSharingPassword })}</li>}
              {row.passwordAvailable && <li>{t(`passwordAudit.breach.${row.breachStatus}`)}</li>}
            </ul>
            <p className="help">{t('passwordAudit.mfaUnknown')}</p>
          </article>;
        })}</div>
        {pageCount > 1 && <div className="password-audit-actions">
          <Button disabled={!page} onClick={() => setPage(page - 1)}>{t('passwordAudit.previous')}</Button>
          <span>{t('passwordAudit.page', { page: page + 1, pages: pageCount })}</span>
          <Button disabled={page + 1 === pageCount} onClick={() => setPage(page + 1)}>{t('passwordAudit.next')}</Button>
        </div>}
      </Section>
    </>}
  </div>;
}
