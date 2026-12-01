import type { ReactNode } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { request } from '../../../api/client';
import { Badge, Button, Dialog, ErrorMessage, Loading } from '../../../components/ui';
import { useI18n } from '../../../i18n/i18n';
import { externalPath, useExternalItem } from './api';
import { targetName, type Asset, type Profile, type Scope } from './model';

export interface Action {
  title: string; summary: ReactNode; success: string; path: string; body?: unknown; ifMatch?: string;
  imported?: boolean;
  rawJson?: string;
}
export type Review = (action: Action) => void;

export function ConfirmAction({ id, action, onClose, onSaved }: {
  id: string; action: Action; onClose: () => void; onSaved: (message: string, result: unknown, imported: boolean) => void;
}) {
  const { t } = useI18n(); const client = useQueryClient();
  const save = useMutation({ mutationFn: async () => (await request<unknown>(`${externalPath(id)}/${action.path}`,
    { method: 'POST', body: action.body, rawJson: action.rawJson, ifMatch: action.ifMatch })).data,
    onSuccess: async result => {
      onSaved(action.success, result, action.imported === true);
      await Promise.all([client.invalidateQueries({ queryKey: ['external', id] }),
        client.invalidateQueries({ queryKey: ['coverage', id] }), client.invalidateQueries({ queryKey: ['findings'] }),
        client.invalidateQueries({ queryKey: ['assessments', id] })]);
      onClose();
    } });
  return <Dialog open title={action.title} onClose={() => { if (!save.isPending) onClose(); }} footer={<>
    <ErrorMessage error={save.error} />
    <Button disabled={save.isPending} onClick={onClose}>{t('common.cancel')}</Button>
    <Button variant="primary" busy={save.isPending} onClick={() => save.mutate()}>{t('external.confirm')}</Button>
  </>}><div className="external-confirm">{action.summary}</div></Dialog>;
}

export function PageFooter({ page }: { page: { hasNextPage: boolean; isFetchingNextPage: boolean; fetchNextPage: () => unknown } }) {
  const { t } = useI18n();
  return page.hasNextPage ? <Button busy={page.isFetchingNextPage} onClick={() => void page.fetchNextPage()}>{t('external.more')}</Button> : null;
}

export function AssetName({ id, assetId, known }: { id: string; assetId: string; known?: Asset }) {
  const { t } = useI18n(); const asset = useExternalItem<Asset>(id, `assets/${encodeURIComponent(assetId)}`, known);
  return asset.data ? <span data-raw="canonical-external-target">{targetName(asset.data.target)}</span>
    : asset.isPending ? <span>{t('common.loading')}</span> : <span>{t('external.referenceUnavailable')}</span>;
}
export function ProfileName({ profile }: { profile: Profile }) {
  const { t } = useI18n();
  return <span>{t(`external.adapter.${profile.adapter}`)} · {profile.toolVersion} · {t('external.revision', { revision: profile.revision })}</span>;
}
export function ProfileReference({ id, profileId, revision, known }: { id: string; profileId: string; revision: number; known?: Profile }) {
  const { t } = useI18n();
  const profile = useExternalItem<Profile>(id, `profiles/${encodeURIComponent(profileId)}/revisions/${revision}`, known);
  return profile.data ? <ProfileName profile={profile.data} /> : <span>{t(profile.isPending ? 'common.loading' : 'external.referenceUnavailable')}</span>;
}
export function ScopeName({ id, scopeId, revision, known }: { id: string; scopeId: string; revision: number; known?: Scope }) {
  const { t } = useI18n();
  const scope = useExternalItem<Scope>(id, `scopes/${encodeURIComponent(scopeId)}/revisions/${revision}`, known);
  return scope.data ? <><AssetName id={id} assetId={scope.data.assetId} /> · <span>{scope.data.authorityReference}</span></>
    : scope.isPending ? <span>{t('common.loading')}</span> : <span>{t('external.referenceUnavailable')}</span>;
}
export function CheckNames({ checks }: { checks: string[] }) {
  const { t } = useI18n();
  const reviewedWeb: Record<string, string> = { 'sikkerheit-directory-index': 'WEB-001', 'sikkerheit-git-head': 'WEB-002', 'sikkerheit-docker-catalog': 'WEB-003' };
  return <span>{checks.map(check => {
    if (Object.hasOwn(reviewedWeb, check)) return t(`check.${reviewedWeb[check]}`);
    const name = t(`external.check.${check}`); return name === `external.check.${check}` ? t('external.template') : name;
  }).join(', ')}</span>;
}
export function ProfileDetails({ profile }: { profile: Profile }) {
  const { t } = useI18n();
  return <details className="external-details"><summary>{t('external.technical')}</summary><dl>
    <dt>{t('external.toolHash')}</dt><dd><code>{profile.toolSha256}</code></dd>
    <dt>{t('external.rulesRevision')}</dt><dd><code>{profile.rulesRevision}</code></dd>
    <dt>{t('external.checks')}</dt><dd><code>{profile.checks.join(', ')}</code></dd>
  </dl></details>;
}
export function ListState({ pending, error, empty }: { pending: boolean; error: unknown; empty: boolean }) {
  const { t } = useI18n();
  return <>{pending && <Loading />}<ErrorMessage error={error} />{!pending && !error && empty && <p className="muted">{t('external.empty')}</p>}</>;
}
export function State({ state }: { state: string }) {
  const { t } = useI18n();
  return <Badge tone={['failed', 'cancelled', 'revoked', 'quarantined', 'expired', 'partial'].includes(state) ? 'warn' : 'neutral'}>{t(`external.state.${state}`)}</Badge>;
}
