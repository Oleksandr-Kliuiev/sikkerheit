import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { post, request } from '../api/client';
import { org, useOrganization } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { ATERA_HOME, ateraTicketNumber, groupTicketText, parseAteraLink } from '../lib/atera-ticket';
import type { FindingGroup } from '../lib/finding-groups';
import type { FindingHelp } from '../lib/finding-help';
import { Rich } from './Hint';
import { Icon } from './Icon';
import { useToast } from './Toasts';
import { Button, Dialog, ErrorMessage, Field } from './ui';

/**
 * «Opprett sak i Atera» for a whole deviation: one text for every PC or account, one ticket, and its link saved on each
 * finding of the group that has none yet. The ticket itself is made in Atera, as for a single finding.
 */
export function GroupTicketDialog({ group, findings, subjects, help, organizationName, onClose }: {
  group: FindingGroup;
  /** The findings that still need a ticket; the link is saved on these. */
  findings: Finding[];
  subjects: string[];
  help: FindingHelp;
  organizationName?: string;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const client = useQueryClient();
  const toast = useToast();
  const organization = useOrganization(group.organizationId, !organizationName);
  const customer = organizationName ?? organization.data?.name;
  const text = groupTicketText({
    organizationId: group.organizationId, checkId: group.checkId, title: group.title, customer, subjects,
    risk: help.risk, steps: help.steps, route: group.findings[0]!, origin: window.location.origin,
  }, t);

  const box = useRef<HTMLTextAreaElement>(null);
  const copyButton = useRef<HTMLButtonElement>(null);
  const [copy, setCopy] = useState<'idle' | 'copied' | 'manual'>('idle');
  useEffect(() => {
    if (copy !== 'copied') return;
    const timer = window.setTimeout(() => setCopy('idle'), 2500);
    return () => window.clearTimeout(timer);
  }, [copy]);
  useEffect(() => copyButton.current?.focus({ preventScroll: true }), []);
  async function copyText() {
    try {
      await navigator.clipboard.writeText(text);
      setCopy('copied');
    } catch {
      box.current?.focus();
      box.current?.select();
      setCopy('manual');
    }
  }

  const [link, setLink] = useState('');
  const [invalid, setInvalid] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  const formId = useId();
  const textId = useId();
  const errorId = useId();
  const save = useMutation({
    mutationFn: async (url: string) => {
      // Each finding has its own revision; it is read just before the link is saved on it.
      for (const finding of findings) {
        const path = `${org(finding.organizationId)}/findings/${encodeURIComponent(finding.id)}`;
        const current = await request<Finding>(path);
        if (current.data.ateraTicket || current.data.technicalState !== 'open') continue;
        await post(`${path}/atera-link`, { url, customerAndFindingConfirmed: true }, current.etag);
      }
    },
    onSuccess: async (_, url) => {
      await client.invalidateQueries({ queryKey: ['findings'] });
      await client.invalidateQueries({ queryKey: ['finding'] });
      const number = ateraTicketNumber(url);
      toast({ tone: 'good', text: t('groupTicket.linked', { ticket: number ? t('ateraLink.ticket', { number }) : t('ateraLink.ticketUnnumbered'), count: findings.length }) });
      onClose();
    },
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    const parsed = parseAteraLink(link);
    if (parsed.kind !== 'ok') {
      setInvalid(true);
      field.current?.focus();
      return;
    }
    setInvalid(false);
    save.mutate(parsed.url);
  }

  return (
    <Dialog open title={t('groupDialog.ticket')} onClose={onClose} footer={<>
      <Button disabled={save.isPending} onClick={onClose}>{t('common.cancel')}</Button>
      <Button variant="primary" type="submit" form={formId} busy={save.isPending} disabled={!link.trim()}>{t('ateraLink.save')}</Button>
    </>}>
      <form id={formId} className="atera-ticket-form" noValidate onSubmit={submit}>
        <ol className="atera-steps">
          <li>{t('ateraLink.step1')}</li>
          <li><Rich text={t('ateraLink.step2')} parts={{ atera: (
            <a className="inline-link" href={ATERA_HOME} target="_blank" rel="noopener noreferrer">{t('ateraLink.openAtera')}<Icon name="external" /></a>
          ) }} /></li>
          <li>{t('ateraLink.step3')}</li>
        </ol>
        <div className="field">
          <div className="atera-text-head">
            <label htmlFor={textId}>{t('ateraLink.textLabel')}</label>
            <Button ref={copyButton} onClick={() => void copyText()}>
              <Icon name={copy === 'copied' ? 'check' : 'copy'} />
              {t(copy === 'copied' ? 'ateraLink.copied' : 'ateraLink.copy')}
            </Button>
          </div>
          <textarea id={textId} ref={box} className="atera-ticket-text" readOnly value={text}
            rows={text.split('\n').reduce((rows, line) => rows + Math.max(1, Math.ceil(line.length / 64)), 0)} />
          <span role="status" className={copy === 'manual' ? 'help' : 'visually-hidden'}>
            {copy === 'copied' ? t('ateraLink.copiedStatus') : copy === 'manual' ? t('ateraLink.copyManual') : ''}
          </span>
        </div>
        <Field label={t('ateraLink.field')} help={t('groupTicket.fieldHelp', { count: findings.length })}>
          {(id) => (
            <input id={id} ref={field} type="text" inputMode="url" autoComplete="off" maxLength={1000} value={link}
              disabled={save.isPending} aria-invalid={invalid || undefined} aria-describedby={invalid ? errorId : undefined}
              onChange={(event) => { setLink(event.target.value); setInvalid(false); }} />
          )}
        </Field>
        {invalid && <p className="atera-link-error" id={errorId} role="alert">{t('ateraLink.invalid')}</p>}
        <ErrorMessage error={save.error} />
      </form>
    </Dialog>
  );
}
