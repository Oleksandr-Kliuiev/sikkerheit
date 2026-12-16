import { useEffect } from 'react';
import { useIsMutating, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { idempotencyKey, post, query } from '../api/client';
import { all, org, useRuns } from '../api/hooks';
import type { Assessment, CollectionRun, Finding, FindingEvent } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { collectionVerdict, type CollectionVerdict, type SubjectVerdict } from '../lib/collection-outcomes';
import type { FindingGroup } from '../lib/finding-groups';
import { runFinished } from '../lib/verification';
import { subjectText } from './FindingDrawer';
import { RunTrail } from './RunTrail';
import { useToast } from './Toasts';
import { ErrorMessage, Loading, Notice } from './ui';
import { Whole } from './Whole';
import { dot } from '../lib/format';

async function readVerdicts(run: CollectionRun, targets: Finding[], signal: AbortSignal) {
  const { organizationId, checkId } = targets[0]!;
  const path = org(organizationId);
  const [findings, assessments] = await Promise.all([
    all<Finding>(path + '/findings' + query({ checkId, technicalState: ['open', 'resolved'] }), signal),
    all<Assessment>(path + '/assessments' + query({ checkId, scope: 'current' }), signal),
  ]);
  const byId = new Map(findings.map(f => [f.id, f]));
  const bySubject = new Map(assessments.map(a => [a.subject.type + ':' + a.subject.key, a]));
  return Promise.all(targets.map(async finding => {
    const current = byId.get(finding.id);
    const assessment = bySubject.get(finding.subject.type + ':' + finding.subject.key);
    const closed = current?.technicalState === 'resolved';
    const events = closed ? await all<FindingEvent>(path + '/findings/' + encodeURIComponent(finding.id) + '/events', signal) : [];
    return { finding, closed, verdict: collectionVerdict(run, current, assessment, events) };
  }));
}

function byVerdict(rows: SubjectVerdict[]) {
  const groups = new Map<CollectionVerdict, SubjectVerdict[]>();
  for (const row of rows) groups.set(row.verdict, [...(groups.get(row.verdict) ?? []), row]);
  return [...groups];
}

export function useGroupCollection(group: FindingGroup, enabled: boolean) {
  const { t, language } = useI18n();
  const client = useQueryClient();
  const toast = useToast();
  const key = ['group-collection', group.organizationId, group.checkId];
  const pendingKey = ['start-run', group.organizationId];
  const starting = useIsMutating({ mutationKey: pendingKey });
  const request = useMutation({
    mutationKey: pendingKey,
    mutationFn: async () => ({
      targets: group.findings.slice(),
      run: await post<CollectionRun>(org(group.organizationId) + '/collection-runs', { idempotencyKey: idempotencyKey() }),
    }),
    onSuccess: async data => {
      client.setQueryData(key, data);
      await client.invalidateQueries({ queryKey: ['runs', group.organizationId] });
    },
  });
  const runs = useRuns(group.organizationId, enabled);
  const stored = client.getQueryData<{ run: CollectionRun; targets: Finding[] }>(key);
  const active = enabled ? runs.data?.items.find(item => !runFinished(item)) : undefined;
  const started = !active || stored?.run.id === active.id ? stored :
    { run: active, targets: group.findings };
  const run = runs.data?.items.find(item => item.id === started?.run.id) ?? started?.run;
  useEffect(() => {
    if (active && active.id !== stored?.run.id) client.setQueryData(['group-collection', group.organizationId, group.checkId],
      { run: active, targets: group.findings });
  }, [active, stored, client, group]);
  const finished = runFinished(run);
  const verdicts = useQuery({
    queryKey: ['group-verification', group.organizationId, group.checkId, run?.id, started?.targets.map(f => f.id), language],
    enabled: Boolean(started && finished && run?.state !== 'failed'),
    queryFn: ({ signal }) => readVerdicts(run!, started!.targets, signal),
    staleTime: Infinity,
  });
  useEffect(() => {
    const notice = ['group-run-shown', group.organizationId, group.checkId, run?.id];
    if (!run || !verdicts.data || client.getQueryData(notice)) return;
    client.setQueryData(notice, true);
    const rows = verdicts.data;
    if (rows.every(row => row.closed)) {
      const verified = rows.every(row => row.verdict === 'verified');
      const text = verified ? t('verify.toastVerified', { title: group.title }) : byVerdict(rows).map(([outcome, items]) =>
        t(`verdict.${outcome}`) + ' (' + items.length + ') ' + items.map(row => subjectText(row.finding, t)).join(', ')).join(dot);
      toast({ tone: verified ? 'good' : 'info', text });
    }
    void client.invalidateQueries({ queryKey: ['assessments-check', group.organizationId, group.checkId] });
    void client.invalidateQueries({ queryKey: ['findings'] });
    void client.invalidateQueries({ queryKey: ['organizations'] });
    void client.invalidateQueries({ queryKey: ['weekly-summary'] });
    void client.invalidateQueries({ queryKey: ['finding-events', group.organizationId] });
    void client.invalidateQueries({ queryKey: ['finding', group.organizationId] });
  }, [run, verdicts.data, group.organizationId, group.checkId, group.title, t, toast, client]);
  return { request, run, runs, verdicts, checking: Boolean(starting || runs.isError || !runs.isFetchedAfterMount), collecting: Boolean(run && !finished) };
}

export function GroupCollectionResult({ collection, name }: { collection: ReturnType<typeof useGroupCollection>; name: string }) {
  const { t } = useI18n();
  const { run, request, runs, verdicts, collecting } = collection;
  if (request.error) return <ErrorMessage error={request.error} />;
  if (runs.error) return <ErrorMessage error={runs.error} onRetry={() => void runs.refetch()} />;
  if (!run) return null;
  if (collecting) return <RunTrail run={run} name={name} />;
  if (run.state === 'failed') return <Notice tone="warn">{t('verify.failed', { reason: run.failureCode ? t(`runFailure.${run.failureCode}`) : t('runState.failed') })}</Notice>;
  if (verdicts.error) return <ErrorMessage error={verdicts.error} onRetry={() => void verdicts.refetch()} />;
  if (!verdicts.data) return <Loading />;
  return <div className="verify-card" role="status"><div>{byVerdict(verdicts.data).map(([verdict, rows]) =>
    <p key={verdict}><strong>{t(`verdict.${verdict}`)} ({rows.length})</strong>{' '}
      <Whole text={rows.map(row => subjectText(row.finding, t)).join(', ')} /></p>)}</div></div>;
}
