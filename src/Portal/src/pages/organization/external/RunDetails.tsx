import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { get } from '../../../api/client';
import { Button, Dialog, ErrorMessage, Notice } from '../../../components/ui';
import { useI18n } from '../../../i18n/i18n';
import { useAuth } from '../../../lib/auth';
import { formatDateTime } from '../../../lib/format';
import { useNow } from '../../../lib/use-now';
import { externalPath, useExternalItem } from './api';
import { bindingTemplate, ImportFileError, readImport, scopeState, type Asset, type Execution, type Profile, type Run, type Scope } from './model';
import { CheckNames, ProfileName, ScopeName, State, type Review } from './shared';

export function RunDetails({ id, runId, active, review, onClose }: { id: string; runId: string; active: boolean; review: Review; onClose: () => void }) {
  const { t, locale } = useI18n(); const { canWork } = useAuth();
  const now = useNow();
  const run = useQuery({ queryKey: ['external', id, `runs/${runId}`], queryFn: () => get<Run>(`${externalPath(id)}/runs/${runId}`),
    refetchInterval: q => q.state.data && ['queued', 'running'].includes(q.state.data.state) ? 5000 : false });
  const value = run.data;
  const scope = useExternalItem<Scope>(id, `scopes/${value?.scopeId}/revisions/${value?.scopeRevision}`, undefined, !!value);
  const profile = useExternalItem<Profile>(id, `profiles/${scope.data?.profileId}/revisions/${scope.data?.profileRevision}`, undefined, !!scope.data);
  const asset = useExternalItem<Asset>(id, `assets/${scope.data?.assetId}`, undefined, !!scope.data);
  const execution = useQuery({ queryKey: ['external', id, `runs/${runId}/execution`], enabled: value?.executionMode === 'managed',
    queryFn: () => get<Execution>(`${externalPath(id)}/runs/${runId}/execution`),
    refetchInterval: q => q.state.data && ['queued', 'running'].includes(q.state.data.state) ? 5000 : false });
  const input = useRef<HTMLInputElement>(null), sequence = useRef(0);
  const [fileError, setFileError] = useState<string | null>(null), [reading, setReading] = useState(false);
  useEffect(() => () => { sequence.current++; }, []);
  async function open(file: File) {
    if (!canWork || !importAllowed) return;
    const current = ++sequence.current; setFileError(null); setReading(true);
    try {
      const rawJson = await readImport(file, id, runId);
      if (current !== sequence.current) return;
      review({ title: t('external.importReport'), summary: <><p>{t('external.fileSelected', { name: file.name })}</p>
        {value && <p><ScopeName id={id} scopeId={value.scopeId} revision={value.scopeRevision} known={scope.data} /></p>}
        <Notice tone="warn">{t('external.operatorUnverified')}</Notice></>, success: t('external.reportImported'),
        path: `runs/${runId}/operator-report`, rawJson, imported: true });
    } catch (error) { if (current === sequence.current) setFileError(error instanceof ImportFileError ? error.message : 'json'); }
    finally { if (current === sequence.current) setReading(false); }
  }
  function template() {
    if (!value || !scope.data || !profile.data) return;
    const blob = new Blob([JSON.stringify(bindingTemplate(id, value, scope.data, profile.data, Date.now()), null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob), link = document.createElement('a'); link.href = url; link.download = 'external-import-template.json';
    link.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const cancellable = value?.executionMode === 'managed' && ['queued', 'running'].includes(value.state);
  const importAllowed = active && scope.data && scopeState(scope.data, now) === 'active'
    && asset.data?.status === 'active' && asset.data.revision === scope.data.assetRevision;
  return <Dialog open title={t('external.runDetails')} onClose={onClose} variant="drawer" footer={<Button onClick={onClose}>{t('common.close')}</Button>}>
    <div className="external-checks external-detail-body"><ErrorMessage error={run.error || scope.error || profile.error || asset.error || execution.error} />
      {value && <>
        <h3><ScopeName id={id} scopeId={value.scopeId} revision={value.scopeRevision} known={scope.data} /></h3>
        <State state={value.state} /><p>{t(`external.source.${value.sourceKind ?? 'none'}`)}</p>
        <dl className="external-facts"><dt>{t('external.created')}</dt><dd>{formatDateTime(value.createdAt, locale)}</dd>
          <dt>{t('external.completed')}</dt><dd>{formatDateTime(value.completedAt, locale)}</dd>
          <dt>{t('external.received')}</dt><dd>{formatDateTime(value.receivedAt, locale)}</dd></dl>
        {profile.data && <><p><ProfileName profile={profile.data} /></p><p><CheckNames checks={profile.data.checks} /></p></>}
        <p className="external-copy">{t('external.resultBoundary')}</p>
        {execution.data && <><h3>{t('external.execution')}</h3>
          <dl className="external-facts"><dt>{t('external.deadline')}</dt><dd>{formatDateTime(execution.data.deadlineAt, locale)}</dd>
            <dt>{t('external.dnsRequests')}</dt><dd>{execution.data.dnsRequests}</dd>
            <dt>{t('external.policyRequests')}</dt><dd>{execution.data.policyRequests}</dd>
            <dt>{t('external.normalizations')}</dt><dd>{execution.data.normalizations}</dd>
          </dl>{execution.data.reasonCode && <Notice tone="warn">{t(`external.reason.${execution.data.reasonCode}`)}</Notice>}
          {execution.data.cancelRequestedAt && <Notice tone="warn">{t('external.cancelRequested')}</Notice>}
        </>}
        {canWork && active && cancellable && <Button disabled={!!execution.data?.cancelRequestedAt} onClick={() => review({ title: t('external.cancelRun'),
          summary: <><p><ScopeName id={id} scopeId={value.scopeId} revision={value.scopeRevision} known={scope.data} /></p><p>{t('external.cancelHelp')}</p></>,
          success: t('external.cancellationSaved'), path: `runs/${runId}/cancel` })}>{t('external.cancelRun')}</Button>}
        {canWork && active && value.executionMode === 'operator' && value.state === 'awaiting_report' && <>
          <Notice tone="warn">{t('external.operatorUnverified')}</Notice><p>{t('external.importHelp')}</p>
          <div className="external-actions"><Button disabled={!profile.data || !importAllowed} onClick={template}>{t('external.templateDownload')}</Button>
            <Button variant="primary" disabled={!importAllowed} busy={reading} onClick={() => input.current?.click()}>{t('external.importReport')}</Button></div>
          {!asset.isPending && !scope.isPending && !importAllowed && <Notice tone="warn">{t('external.authorizationInactive')}</Notice>}
          <p className="help">{t('external.templateHelp')}</p>
          <input ref={input} type="file" hidden accept=".json,application/json" aria-label={t('external.importReport')}
            onChange={event => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ''; if (file) void open(file); }} />
          {fileError && <Notice tone="bad">{t(`external.fileError.${fileError}`)}</Notice>}
        </>}
      </>}
    </div>
  </Dialog>;
}
