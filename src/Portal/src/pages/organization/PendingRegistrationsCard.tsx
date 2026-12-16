import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { post } from '../../api/client';
import { org, usePendingRegistrations, type PendingRegistration } from '../../api/hooks';
import type { Organization } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Button, Empty, ErrorMessage, Field, Loading, Notice, Section } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { formatDateTime } from '../../lib/format';
import { useOrganizationId } from './OrganizationLayout';

/** Admin assigns only a verified Atera computer to this organization. */
export function PendingRegistrationsCard({ organization }: { organization: Organization }) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const client = useQueryClient();
  const [selected, setSelected] = useState<PendingRegistration | null>(null);
  const [proof, setProof] = useState('');
  const [approved, setApproved] = useState<string | null>(null);
  const pending = usePendingRegistrations();
  const items = Array.isArray(pending.data?.items) ? pending.data.items : [];
  const approve = useMutation({
    mutationFn: (item: PendingRegistration) => post<void>(`${org(id)}/pending-registrations/${item.requestId}/approve`, { verificationCode: proof }),
    onSuccess: async (_, item) => {
      setApproved(item.displayName);
      setSelected(null);
      setProof('');
      await client.invalidateQueries({ queryKey: ['pending-registrations'] });
      await client.invalidateQueries({ queryKey: ['devices', id] });
    },
  });
  if (pending.isSuccess && items.length === 0 && !approved && !selected) {
    return (
      <details className="registration-idle">
        <summary><Icon name="laptop" />{t('pendingRegistration.empty')}<Icon name="chevron" /></summary>
        <p className="help">{t('pendingRegistration.lead')}</p>
      </details>
    );
  }
  return (
    <Section icon="laptop" title={t('pendingRegistration.title')} id="pending-registration-title">
      <p className="muted">{t('pendingRegistration.lead')}</p>
      {pending.isPending && <Loading />}
      <ErrorMessage error={pending.error} onRetry={() => void pending.refetch()} />
      {pending.data && items.length === 0 && <Empty>{t('pendingRegistration.empty')}</Empty>}
      {items.length > 0 && <div className="pending-registration-list">
        {items.map((item) => <div className="pending-registration-item" key={item.requestId}>
          <strong>{item.displayName}</strong>
          <div><span className="muted">{t('pendingRegistration.code')}</span><br /><code>{item.requestId.replaceAll('-', '').slice(0, 8)}</code></div>
          <div><span className="muted">{t('pendingRegistration.expires')}</span><br />{formatDateTime(item.expiresAt, locale)}</div>
          <Button disabled={organization.status !== 'active'} onClick={() => { setSelected(item); setProof(''); }}>
            {t('pendingRegistration.action')}
          </Button>
        </div>)}
      </div>}
      {selected && <div className="stack">
        <Notice tone="warn">
          <div>
            <Whole text={t('pendingRegistration.verify', { name: selected.displayName })} />
            <code className="pending-registration-proof">{selected.requestId.replaceAll('-', '').slice(0, 8)}</code>
          </div>
        </Notice>
        <Field label={t('pendingRegistration.enterCode')}>
          {(fieldId) => <input id={fieldId} value={proof} autoComplete="off" spellCheck={false}
            onChange={(event) => setProof(event.target.value.trim())} />}
        </Field>
        <div className="actions-row">
          <Button variant="primary" busy={approve.isPending} disabled={!new RegExp(`^${selected.requestId.replaceAll('-', '').slice(0, 8)}-[A-Za-z0-9_-]{16}$`).test(proof)}
            onClick={() => approve.mutate(selected)}>{t('pendingRegistration.confirm')}</Button>
          <Button onClick={() => { setSelected(null); setProof(''); }}>{t('common.cancel')}</Button>
        </div>
        <ErrorMessage error={approve.error} />
      </div>}
      {approved && <Notice tone="good">{t('pendingRegistration.approved', { name: approved })}</Notice>}
    </Section>
  );
}
