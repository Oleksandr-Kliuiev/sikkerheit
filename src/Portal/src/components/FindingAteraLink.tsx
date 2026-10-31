import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { post } from '../api/client';
import { org } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { formatDateTime } from '../lib/format';
import { Button, ErrorMessage, Field } from './ui';

/** A technician-reviewed reference; never a ticket status or proof of remediation. */
export function FindingAteraLink({ finding, etag }: { finding: Finding; etag: string | null }) {
  const { t, locale } = useI18n();
  const { canWork } = useAuth();
  const client = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [url, setUrl] = useState(finding.ateraTicket?.url ?? '');
  const [confirmed, setConfirmed] = useState(false);
  const change = useMutation({
    mutationFn: (value: string | null) => post(`${org(finding.organizationId)}/findings/${finding.id}/atera-link`,
      { url: value, customerAndFindingConfirmed: value !== null && confirmed }, etag),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['finding', finding.organizationId, finding.id] });
      await client.invalidateQueries({ queryKey: ['findings'] });
      setEditing(false);
      setConfirmed(false);
    },
  });
  const edit = () => {
    setUrl(finding.ateraTicket?.url ?? '');
    setConfirmed(false);
    change.reset();
    setEditing(true);
  };
  return <section className="drawer-section atera-finding-link">
    <h3>{t('ateraLink.title')}</h3>
    <p className="help">{t('ateraLink.help')}</p>
    {finding.ateraTicket ? <div className="atera-link-reference">
      <a href={finding.ateraTicket.url} target="_blank" rel="noopener noreferrer">{t('ateraLink.open')}</a>
      <p className="help">{t('ateraLink.recorded', { time: formatDateTime(finding.ateraTicket.linkedAt, locale) })}</p>
      <p className="help">{t('ateraLink.recurrence')}</p>
    </div> : <p className="muted">{t('ateraLink.none')}</p>}
    {canWork && !editing && <Button variant="secondary" onClick={edit}>
      {t(finding.ateraTicket ? 'ateraLink.edit' : 'ateraLink.add')}
    </Button>}
    {canWork && editing && <form className="atera-link-form" onSubmit={event => {
      event.preventDefault();
      if (confirmed && url.trim()) change.mutate(url.trim());
    }}>
      <Field label={t('ateraLink.url')} help={t('ateraLink.urlHelp')}>{id => <input id={id} type="url" required
        maxLength={1000} value={url} onChange={event => setUrl(event.target.value)} disabled={change.isPending} />}</Field>
      <label className="atera-link-confirm"><input type="checkbox" checked={confirmed} disabled={change.isPending}
        onChange={event => setConfirmed(event.target.checked)} /><span>{t('ateraLink.confirm')}</span></label>
      <div className="atera-link-actions">
        <Button type="submit" disabled={!confirmed || !url.trim() || !etag || change.isPending}>{t('ateraLink.save')}</Button>
        {finding.ateraTicket && <Button variant="secondary" disabled={!etag || change.isPending}
          onClick={() => change.mutate(null)}>{t('ateraLink.remove')}</Button>}
        <Button variant="secondary" disabled={change.isPending} onClick={() => setEditing(false)}>{t('common.cancel')}</Button>
      </div>
    </form>}
    <ErrorMessage error={change.error} />
  </section>;
}
