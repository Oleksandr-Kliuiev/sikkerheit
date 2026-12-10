import { useEffect, useRef } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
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

async function readVerdicts(run: CollectionRun, targets: Finding[]) {
  const { organizationId, checkId } = targets[0]!;
  const path = org(organizationId);
  const [findings, assessments] = await Promise.all([
    all<Finding>(path + '/findings' + query({ checkId, technicalState: ['open', 'resolved'] })),
    all<Assessment>(path + '/assessments' + query({ checkId, scope: 'current' })),
  ]);
  const byId = new Map(findings.map(f => [f.id, f]));
  const bySubject = new Map(assessments.map(a => [a.subject.type + ':' + a.subject.key, a]));
  return Promise.all(targets.map(async finding => {
    const current = byId.get(finding.id);
    const assessment = bySubject.get(finding.subject.type + ':' + finding.subject.key);
    const closed = current?.technicalState === 'resolved';
    const events = closed ? await all<FindingEvent>(path + '/findings/' + encodeURIComponent(finding.id) + '/events', 5) : [];
    return { finding, closed, verdict: collectionVerdict(run, current, assessment, events) };
  }));
}

function byVerdict(rows: SubjectVerdict[]) {
  const groups = new Map<CollectionVerdict, SubjectVerdict[]>();
  for (const row of rows) groups.set(row.verdict, [...(groups.get(row.verdict) ?? []), row]);
  return [...groups];
}

export function useGroupCollection(group: FindingGroup) {
  const { t, language } = useI18n();
  const client = useQueryClient();
  const toast = useToast();
  const request = useMutation({
    mutationFn: async () => ({
      targets: group.findings.slice(),
      run: await post<CollectionRun>(org(group.organizationId) + '/collection-runs', { idempotencyKey: idempotencyKey() }),
    }),
    onSuccess: () => client.invalidateQueries({ queryKey: ['runs', group.organizationId] }),
  });
  const started = request.data;
  const runs = useRuns(group.organizationId, Boolean(started));
  const run = runs.data?.items.find(item => item.id === started?.run.id) ?? started?.run;
  const finished = runFinished(run);
  const verdicts = useQuery({
    queryKey: ['group-verification', group.organizationId, group.checkId, run?.id, started?.targets.map(f => f.id), language],
    enabled: Boolean(started && finished && run?.state !== 'failed'),
    queryFn: () => readVerdicts(run!, started!.targets),
    staleTime: Infinity,
  });
  const shown = useRef<string | null>(null);
  useEffect(() => {
    if (!run || !verdicts.data || shown.current === run.id) return;
    shown.current = run.id;
    const rows = verdicts.data;
    if (rows.every(row => row.closed)) {
      const verified = rows.every(row => row.verdict === 'verified');
      const text = verified ? t('verify.toastVerified', { title: group.title }) : byVerdict(rows).map(([outcome, items]) =>
        t(`verdict.${outcome}`) + ' (' + items.length + ') · ' + items.map(row => subjectText(row.finding, t)).join(', ')).join(' · ');
      toast({ tone: verified ? 'good' : 'info', text });
    }
    void client.invalidateQueries({ queryKey: ['assessments-check', group.organizationId, group.checkId] });
    void client.invalidateQueries({ queryKey: ['findings'] });
    void client.invalidateQueries({ queryKey: ['finding-events', group.organizationId] });
    void client.invalidateQueries({ queryKey: ['finding', group.organizationId] });
  }, [run, verdicts.data, group.organizationId, group.checkId, group.title, t, toast, client]);
  return { request, run, runs, verdicts, collecting: Boolean(run && !finished) };
}

export function GroupCollectionResult({ collection, name }: { collection: ReturnType<typeof useGroupCollection>; name: string }) {
  const { t } = useI18n();
  const { run, request, runs, verdicts, collecting } = collection;
  if (request.error) return <ErrorMessage error={request.error} />;
  if (!run) return null;
  if (runs.error) return <ErrorMessage error={runs.error} onRetry={() => void runs.refetch()} />;
  if (collecting) return <RunTrail run={run} name={name} />;
  if (run.state === 'failed') return <Notice tone="warn">{t('verify.failed', { reason: run.failureCode ? t(`runFailure.${run.failureCode}`) : t('runState.failed') })}</Notice>;
  if (verdicts.error) return <ErrorMessage error={verdicts.error} onRetry={() => void verdicts.refetch()} />;
  if (!verdicts.data) return <Loading />;
  return <div className="verify-card" role="status"><div>{byVerdict(verdicts.data).map(([verdict, rows]) =>
    <p key={verdict}><strong>{t(verdict === 'failed' ? 'verify.still' : `verdict.${verdict}`)}</strong>{' '}
      {rows.length} · {rows.map(row => subjectText(row.finding, t)).join(', ')}</p>)}</div></div>;
}
