import { useInfiniteQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { get, post } from '../api/client';
import { useStaff } from '../api/hooks';
import type { components } from '../api/schema';
import { Button, Empty, ErrorMessage, Field, Loading, Notice } from './ui';
import { useI18n } from '../i18n/i18n';
import { formatDateTime } from '../lib/format';

type BranchPage = components['schemas']['PatchBranchAttestationPage'];
type EsuPage = components['schemas']['PatchEsuEvidencePage'];
type Receipt = components['schemas']['PatchProofReceipt'];
const formatUtc = (value: string, locale: string) => `${new Intl.DateTimeFormat(locale, {
  dateStyle: 'short', timeStyle: 'short', timeZone: 'UTC',
}).format(new Date(value))} UTC`;

function useProofs<T extends { nextAfter: string | null }>(key: string[], path: string) {
  return useInfiniteQuery({
    queryKey: key,
    initialPageParam: '',
    queryFn: ({ pageParam }) => get<T>(path + (pageParam ? `?after=${encodeURIComponent(pageParam)}` : '')),
    getNextPageParam: (page) => page.nextAfter ?? undefined,
  });
}

export function BranchAttestations() {
  const { t, locale } = useI18n();
  const client = useQueryClient();
  const staff = useStaff();
  const staffName = (id: string) => staff.data?.find(person => person.entraUserId === id)?.displayName ?? t('patchProof.unknownReviewer');
  const key = ['patch-branch-attestations'];
  const path = '/api/v1/windows-releases/attestations';
  const proofs = useProofs<BranchPage>(key, path);
  const [build, setBuild] = useState('');
  const [month, setMonth] = useState('');
  const [kb, setKb] = useState('');
  const [noRelease, setNoRelease] = useState(false);
  const [esu, setEsu] = useState(false);
  const [source, setSource] = useState('');
  const [reviewed, setReviewed] = useState(false);
  const [pendingRevoke, setPendingRevoke] = useState<string | null>(null);
  const refresh = () => client.invalidateQueries({ queryKey: key });
  const create = useMutation({
    mutationFn: () => post<Receipt>(path, { branchBuild: Number(build), securityMonth: month, monthlyKb: noRelease ? null : kb,
      requiresEsu: esu, source: source.trim(), reviewed }),
    onSuccess: async () => { setReviewed(false); setSource(''); await refresh(); },
  });
  const revoke = useMutation({ mutationFn: (id: string) => post<void>(`${path}/${encodeURIComponent(id)}/revoke`, {}),
    onSuccess: async () => { setPendingRevoke(null); await refresh(); } });
  const rows = proofs.data?.pages.flatMap((page) => page.items) ?? [];
  const valid = /^\d{1,9}$/.test(build) && Number(build) > 0 && /^\d{4}-(0[1-9]|1[0-2])$/.test(month)
    && (noRelease || /^\d{5,12}$/.test(kb)) && source.trim().length > 0 && reviewed;
  return <div className="patch-proofs stack">
    <h3>{t('patchProof.branchTitle')}</h3><p className="muted">{t('patchProof.branchLead')}</p>
    <div className="patch-proof-form stack">
      <div className="form-row"><Field label={t('patchProof.build')}>{id => <input id={id} inputMode="numeric" value={build} onChange={e => { setBuild(e.target.value); setReviewed(false); }} />}</Field>
        <Field label={t('patchProof.month')}>{id => <input id={id} type="month" value={month} onChange={e => { setMonth(e.target.value); setReviewed(false); }} />}</Field></div>
      <label className="patch-proof-check"><input type="checkbox" checked={noRelease} onChange={e => { setNoRelease(e.target.checked); setReviewed(false); }} />{t('patchProof.noRelease')}</label>
      {!noRelease && <Field label={t('patchProof.kb')}>{id => <input id={id} inputMode="numeric" value={kb} onChange={e => { setKb(e.target.value); setReviewed(false); }} />}</Field>}
      <label className="patch-proof-check"><input type="checkbox" checked={esu} onChange={e => { setEsu(e.target.checked); setReviewed(false); }} />{t('patchProof.requiresEsu')}</label>
      <Field label={t('patchProof.source')} help={t('patchProof.sourceHelp')}>{id => <input id={id} maxLength={1000} value={source} onChange={e => { setSource(e.target.value); setReviewed(false); }} />}</Field>
      <label className="patch-proof-check"><input type="checkbox" checked={reviewed} onChange={e => setReviewed(e.target.checked)} />{t('patchProof.reviewedBranch')}</label>
      <div><Button variant="primary" disabled={!valid} busy={create.isPending} onClick={() => create.mutate()}>{t('patchProof.save')}</Button></div>
      <ErrorMessage error={create.error} />{create.isSuccess && <Notice tone="good">{t('patchProof.saved')}</Notice>}
    </div>
    {proofs.isPending && <Loading />}<ErrorMessage error={proofs.error} onRetry={() => void proofs.refetch()} />
    {proofs.data && rows.length === 0 && <Empty>{t('patchProof.empty')}</Empty>}
    <div className="patch-proof-list">{rows.map(row => <article className="patch-proof-item" key={row.id}>
      <div><strong>{row.branchBuild} · {row.securityMonth}</strong> · {row.monthlyKb ? `KB${row.monthlyKb}` : t('patchProof.noReleaseShort')} · {t(row.requiresEsu ? 'patchProof.esuRequired' : 'patchProof.esuNotRequired')}</div>
      <div className="muted">{row.source} · {formatDateTime(row.verifiedAt, locale)} · {t('patchProof.by', { name: staffName(row.verifiedBy) })}</div>
      {row.revokedAt ? <span>{t('patchProof.revoked', { time: formatDateTime(row.revokedAt, locale) })}</span> : pendingRevoke === row.id
        ? <div className="actions-row"><span>{t('patchProof.confirmRevoke')}</span><Button variant="danger" busy={revoke.isPending} onClick={() => revoke.mutate(row.id)}>{t('patchProof.revokeConfirm')}</Button><Button onClick={() => setPendingRevoke(null)}>{t('common.cancel')}</Button></div>
        : <Button onClick={() => setPendingRevoke(row.id)}>{t('patchProof.revoke')}</Button>}
    </article>)}</div>
    <ErrorMessage error={revoke.error} />{proofs.hasNextPage && <Button busy={proofs.isFetchingNextPage} onClick={() => void proofs.fetchNextPage()}>{t('common.loadMore')}</Button>}
  </div>;
}

export function DeviceEsuEvidence({ organizationId, deviceId }: { organizationId: string; deviceId: string }) {
  const { t, locale } = useI18n();
  const client = useQueryClient();
  const staff = useStaff();
  const staffName = (id: string) => staff.data?.find(person => person.entraUserId === id)?.displayName ?? t('patchProof.unknownReviewer');
  const key = ['patch-esu-evidence', organizationId, deviceId];
  const path = `/api/v1/organizations/${encodeURIComponent(organizationId)}/devices/${encodeURIComponent(deviceId)}/esu-evidence`;
  const proofs = useProofs<EsuPage>(key, path);
  const [from, setFrom] = useState(''); const [until, setUntil] = useState('');
  const [source, setSource] = useState(''); const [reviewed, setReviewed] = useState(false);
  const [pendingRevoke, setPendingRevoke] = useState<string | null>(null);
  const refresh = () => client.invalidateQueries({ queryKey: key });
  const create = useMutation({ mutationFn: () => post<Receipt>(path, { validFrom: `${from}T00:00:00Z`, validUntil: `${until}T00:00:00Z`, source: source.trim(), reviewed }),
    onSuccess: async () => { setReviewed(false); setSource(''); await refresh(); } });
  const revoke = useMutation({ mutationFn: (id: string) => post<void>(`${path}/${encodeURIComponent(id)}/revoke`, {}),
    onSuccess: async () => { setPendingRevoke(null); await refresh(); } });
  const rows = proofs.data?.pages.flatMap(page => page.items) ?? [];
  const valid = /^\d{4}-\d{2}-\d{2}$/.test(from) && /^\d{4}-\d{2}-\d{2}$/.test(until) && from < until && source.trim().length > 0 && reviewed;
  return <details className="patch-proofs"><summary>{t('patchProof.esuTitle')}</summary><div className="stack">
    <p className="muted">{t('patchProof.esuLead')}</p><div className="patch-proof-form stack">
      <div className="form-row"><Field label={t('patchProof.from')}>{id => <input id={id} type="date" value={from} onChange={e => { setFrom(e.target.value); setReviewed(false); }} />}</Field>
        <Field label={t('patchProof.until')}>{id => <input id={id} type="date" value={until} onChange={e => { setUntil(e.target.value); setReviewed(false); }} />}</Field></div>
      <Field label={t('patchProof.source')} help={t('patchProof.sourceHelp')}>{id => <input id={id} maxLength={1000} value={source} onChange={e => { setSource(e.target.value); setReviewed(false); }} />}</Field>
      <label className="patch-proof-check"><input type="checkbox" checked={reviewed} onChange={e => setReviewed(e.target.checked)} />{t('patchProof.reviewedEsu')}</label>
      <div><Button variant="primary" disabled={!valid} busy={create.isPending} onClick={() => create.mutate()}>{t('patchProof.save')}</Button></div>
      <ErrorMessage error={create.error} />{create.isSuccess && <Notice tone="good">{t('patchProof.saved')}</Notice>}
    </div>
    {proofs.isPending && <Loading />}<ErrorMessage error={proofs.error} onRetry={() => void proofs.refetch()} />
    {proofs.data && rows.length === 0 && <Empty>{t('patchProof.empty')}</Empty>}
    <div className="patch-proof-list">{rows.map(row => <article className="patch-proof-item" key={row.id}>
      <div><strong>{formatUtc(row.validFrom, locale)} – {formatUtc(row.validUntil, locale)}</strong></div><div className="muted">{row.source} · {t('patchProof.by', { name: staffName(row.verifiedBy) })}</div>
      {row.revokedAt ? <span>{t('patchProof.revoked', { time: formatDateTime(row.revokedAt, locale) })}</span> : pendingRevoke === row.id
        ? <div className="actions-row"><span>{t('patchProof.confirmRevoke')}</span><Button variant="danger" busy={revoke.isPending} onClick={() => revoke.mutate(row.id)}>{t('patchProof.revokeConfirm')}</Button><Button onClick={() => setPendingRevoke(null)}>{t('common.cancel')}</Button></div>
        : <Button onClick={() => setPendingRevoke(row.id)}>{t('patchProof.revoke')}</Button>}
    </article>)}</div><ErrorMessage error={revoke.error} />
    {proofs.hasNextPage && <Button busy={proofs.isFetchingNextPage} onClick={() => void proofs.fetchNextPage()}>{t('common.loadMore')}</Button>}
  </div></details>;
}
