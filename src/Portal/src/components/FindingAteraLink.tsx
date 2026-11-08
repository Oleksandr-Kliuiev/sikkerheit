import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useRef, useState, type FormEvent, type MouseEvent, type Ref } from 'react';
import { ApiError, post } from '../api/client';
import { org, useCurrentAssessment, useOrganization } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { ATERA_HOME, ateraTicketNumber, isDecided, needsTicket, parseAteraLink, ticketText } from '../lib/atera-ticket';
import { useAuth } from '../lib/auth';
import { formatDateTime } from '../lib/format';
import { Rich } from './Hint';
import { Icon } from './Icon';
import { useToast } from './Toasts';
import { Badge, Button, Dialog, ErrorMessage, Field } from './ui';

function useTicketName() {
  const { t } = useI18n();
  return (url: string) => {
    const number = ateraTicketNumber(url);
    return number ? t('ateraLink.ticket', { number }) : t('ateraLink.ticketUnnumbered');
  };
}

/** The ticket opens in Atera, in a new tab. The row around it may be clickable: this link does not open the panel. */
export function AteraTicketLink({ url }: { url: string }) {
  const { t } = useI18n();
  const name = useTicketName()(url);
  return (
    <a className="inline-link atera-ticket-link" href={url} target="_blank" rel="noopener noreferrer"
      aria-label={t('ateraLink.open', { ticket: name })} onClick={(event) => event.stopPropagation()}>
      {name}<Icon name="external" />
    </a>
  );
}

/** «Arbeid» in the queue: the ticket that follows the work, a decision of the team, or the word for its state. */
export function FindingWork({ finding }: { finding: Finding }) {
  const { t } = useI18n();
  const decided = isDecided(finding);
  return (
    <span className="finding-work">
      {(decided || !finding.ateraTicket) && (
        <Badge tone={decided || finding.workflowState === 'in_progress' ? 'info' : 'neutral'}>
          {finding.workflowState === 'new' ? t('ateraLink.noTicketShort') : t(`workflow.${finding.workflowState}`)}
        </Badge>
      )}
      {finding.ateraTicket && <AteraTicketLink url={finding.ateraTicket.url} />}
    </span>
  );
}

/** The panel's place for the ticket. A reference a technician reviewed; never a ticket status or proof of a fix. */
export function FindingAteraLink({ finding, onManage, headingRef }: {
  finding: Finding;
  onManage: (event: MouseEvent<HTMLElement>) => void;
  /** Focus lands here when the dialog closes and the button that opened it is gone. */
  headingRef?: Ref<HTMLHeadingElement>;
}) {
  const { t, locale } = useI18n();
  const { canWork } = useAuth();
  const ticket = finding.ateraTicket;
  if (!ticket && !needsTicket(finding)) return null;
  const closed = finding.technicalState !== 'open';
  // The link stays when a finding comes back; whether the old ticket still applies is for the technician to say.
  const returned = ticket && finding.reopenedAt && Date.parse(finding.reopenedAt) > Date.parse(ticket.linkedAt);
  return (
    <section className="drawer-section atera-finding-link">
      <h3 tabIndex={-1} ref={headingRef}>{t('ateraLink.title')}</h3>
      {ticket ? (
        <>
          <p className="atera-following">
            <Rich text={t(closed ? 'ateraLink.followed' : 'ateraLink.following')} parts={{ link: <AteraTicketLink url={ticket.url} /> }} />
          </p>
          <p className="help">{t('ateraLink.where')}</p>
          <p className="help">{t('ateraLink.recorded', { time: formatDateTime(ticket.linkedAt, locale) })}</p>
          {returned && <p className="help">{t('ateraLink.recurrence')}</p>}
          {canWork && <div className="actions-row"><Button onClick={onManage}>{t('ateraLink.change')}</Button></div>}
        </>
      ) : (
        <>
          <p>{t('ateraLink.none')}</p>
          <p className="help">{t('ateraLink.help')}</p>
        </>
      )}
    </section>
  );
}

/**
 * «Lag sak i Atera». Sikkerheit writes the text and keeps the link; the ticket itself is made in Atera, and there the
 * responsible person, deadline and status live. With a ticket already linked the same dialog changes or removes the link.
 */
export function AteraTicketDialog({ finding, etag, subject, organizationName, onClose }: {
  finding: Finding;
  etag: string | null;
  /** The PC, account or tenant in words (subjectText). */
  subject: string;
  organizationName?: string;
  onClose: () => void;
}) {
  const { t, language } = useI18n();
  const client = useQueryClient();
  const toast = useToast();
  const ticketName = useTicketName();
  const creating = !finding.ateraTicket;
  // The name is in the confirmation also when the link changes; what is wrong is needed only for a new text.
  const organization = useOrganization(finding.organizationId, !organizationName);
  const assessment = useCurrentAssessment(finding, language, creating);
  const customer = organizationName ?? organization.data?.name;
  const text = ticketText({
    finding, customer, subject, explanation: assessment.data?.explanation, origin: window.location.origin,
  }, t);

  const box = useRef<HTMLTextAreaElement>(null);
  const copyButton = useRef<HTMLButtonElement>(null);
  const [copy, setCopy] = useState<'idle' | 'copied' | 'manual'>('idle');
  useEffect(() => {
    if (copy !== 'copied') return;
    const timer = window.setTimeout(() => setCopy('idle'), 2500);
    return () => window.clearTimeout(timer);
  }, [copy]);
  async function copyText() {
    try {
      await navigator.clipboard.writeText(text);
      setCopy('copied');
    } catch {
      // No clipboard access (blocked, or not HTTPS): the text is ready to be copied by hand.
      box.current?.focus();
      box.current?.select();
      setCopy('manual');
    }
  }

  const [link, setLink] = useState(finding.ateraTicket?.url ?? '');
  const [confirmed, setConfirmed] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  // Runs after Dialog's own effect: showModal() starts on the close button, and the first step here is the text, or the link when it changes.
  useEffect(() => {
    (copyButton.current ?? field.current)?.focus({ preventScroll: true });
  }, []);
  const formId = useId();
  const errorId = useId();
  const textId = useId();
  const change = useMutation({
    mutationFn: (url: string | null) => post(`${org(finding.organizationId)}/findings/${finding.id}/atera-link`,
      { url, customerAndFindingConfirmed: url !== null && confirmed }, etag),
    onSuccess: async (_, url) => {
      await client.invalidateQueries({ queryKey: ['finding', finding.organizationId, finding.id] });
      await client.invalidateQueries({ queryKey: ['findings'] });
      toast({ tone: 'good', text: url ? t('ateraLink.linked', { ticket: ticketName(url) }) : t('ateraLink.removed') });
      onClose();
    },
    onError: (error) => {
      // Someone else changed the finding: the next try needs its new revision.
      if (error instanceof ApiError && error.code === 'revision_mismatch') {
        void client.invalidateQueries({ queryKey: ['finding', finding.organizationId, finding.id] });
      }
    },
  });
  const busy = change.isPending;

  function save(event: FormEvent) {
    event.preventDefault();
    const parsed = parseAteraLink(link);
    if (parsed.kind !== 'ok') {
      setInvalid(true);
      field.current?.focus();
      return;
    }
    setInvalid(false);
    if (confirmed && etag) change.mutate(parsed.url);
  }

  return (
    <Dialog open title={t(creating ? 'ateraLink.create' : 'ateraLink.changeTitle')} onClose={onClose} footer={<>
      {!creating && <Button className="atera-remove" disabled={!etag || busy} onClick={() => change.mutate(null)}>{t('ateraLink.remove')}</Button>}
      <Button disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
      <Button variant="primary" type="submit" form={formId} busy={busy} disabled={!confirmed || !link.trim() || !etag}>
        {t(creating ? 'ateraLink.save' : 'ateraLink.saveChange')}
      </Button>
    </>}>
      <form id={formId} className="atera-ticket-form" noValidate onSubmit={save}>
        {creating && (
          <>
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
              {/* The box grows with the text (field-sizing); the rows are for browsers without it. */}
              <textarea id={textId} ref={box} className="atera-ticket-text" readOnly value={text}
                rows={text.split('\n').reduce((rows, line) => rows + Math.max(1, Math.ceil(line.length / 64)), 0)} />
              <span role="status" className={copy === 'manual' ? 'help' : 'visually-hidden'}>
                {copy === 'copied' ? t('ateraLink.copiedStatus') : copy === 'manual' ? t('ateraLink.copyManual') : ''}
              </span>
            </div>
          </>
        )}
        <Field label={t('ateraLink.field')} help={t('ateraLink.fieldHelp')}>
          {(id) => (
            <input id={id} ref={field} type="text" inputMode="url" autoComplete="off"
              maxLength={1000} value={link} disabled={busy} aria-invalid={invalid || undefined} aria-describedby={invalid ? errorId : undefined}
              onChange={(event) => { setLink(event.target.value); setInvalid(false); }} />
          )}
        </Field>
        {invalid && <p className="atera-link-error" id={errorId} role="alert">{t('ateraLink.invalid')}</p>}
        <label className="atera-link-confirm">
          <input type="checkbox" checked={confirmed} disabled={busy} onChange={(event) => setConfirmed(event.target.checked)} />
          <span>{t('ateraLink.confirm', { customer: customer ?? t('verify.theCustomer') })}</span>
        </label>
        <p className="help">{t('ateraLink.note')}</p>
        <ErrorMessage error={change.error} />
      </form>
    </Dialog>
  );
}
