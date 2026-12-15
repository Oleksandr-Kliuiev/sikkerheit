import { DraftGuard, useDraftAction } from './DraftGuard';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { complete, writeGroup } from '../lib/finding-batch';
import { BatchStatus } from './BatchStatus';
import { useOrganization } from '../api/hooks';
import type { Finding } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { ateraTicketNumber, groupTicketText, needsTicket, parseAteraLink, previousTicket } from '../lib/atera-ticket';
import type { FindingGroup } from '../lib/finding-groups';
import type { FindingHelp } from '../lib/finding-help';
import { scopeLine, type TicketLine } from '../lib/group-follow-up';
import { subjectText } from './FindingDrawer';
import { TicketDraft } from './TicketDraft';
import { useToast } from './Toasts';
import { Button, Dialog, ErrorMessage, Field } from './ui';
import { dot } from '../lib/format';
import { Whole } from './Whole';

/**
 * «Lag sak i Atera» for a whole deviation: one text for every PC or account, one ticket, and its link saved on each
 * finding of the group that has none yet. The ticket itself is made in Atera, as for a single finding.
 */
export function GroupTicketDialog({ group, findings: initial, subjects: names, facts: evidence, help: guidance, organizationName, onClose }: {
  group: FindingGroup;
  /** The findings that still need a ticket; the link is saved on these. */
  findings: Finding[];
  subjects: string[];
  facts: string[];
  help: FindingHelp;
  organizationName?: string;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const client = useQueryClient();
  const toast = useToast();
  const [{ findings, subjects, facts, help }] = useState(() => ({ findings: initial, subjects: names, facts: evidence, help: guidance }));
  const organization = useOrganization(group.organizationId, !organizationName);
  const customer = organizationName ?? organization.data?.name;
  const text = groupTicketText({
    organizationId: group.organizationId, checkId: group.checkId, title: findings[0]?.title ?? group.title, customer, subjects, facts,
    links: findings.map(finding => ({ finding, subject: subjectText(finding, t) })),
    risk: help.risk, steps: help.steps, requirement: group.checkId === 'M365-002' ? help.note : null, route: findings[0] ?? group.findings[0]!, origin: window.location.origin,
  }, t);

  const copyButton = useRef<HTMLButtonElement>(null);
  useEffect(() => copyButton.current?.focus({ preventScroll: true }), []);
  const [link, setLink] = useState('');
  const guard = useDraftAction(!!link);
  const [invalid, setInvalid] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  const formId = useId();
  const errorId = useId();
  const [saved, setSaved] = useState<Awaited<ReturnType<typeof writeGroup>>>();
  const save = useMutation({
    mutationFn: (url: string) => writeGroup(findings, 'atera-link', { url, customerAndFindingConfirmed: true }, needsTicket, saved),
    onSettled: async () => {
      await client.invalidateQueries({ queryKey: ['findings'] });
      await client.invalidateQueries({ queryKey: ['finding'] });
    },
    onSuccess: (result, url) => {
      setSaved(result);
      if (!complete(result)) return;
      const linked = result.saved.length;
      const number = ateraTicketNumber(url);
      toast(linked ? { tone: 'good', text: t('groupTicket.linked', { ticket: number ? t('ateraLink.ticket', { number }) : t('ateraLink.ticketUnnumbered'), count: linked }) }
        : { tone: 'info', text: t('groupTicket.noneEligible') });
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
    <Dialog open title={t('ateraLink.create')} onClose={() => { if (!save.isPending) guard.ask(onClose); }} footer={<>
      <Button disabled={save.isPending} onClick={() => guard.ask(onClose)}>{t('common.cancel')}</Button>
      <Button variant="primary" type="submit" form={formId} busy={save.isPending} disabled={!link.trim()}>{t('ateraLink.save')}</Button>
    </>}>
      {guard.question}
      <DraftGuard dirty={!!link} />
      <form id={formId} className="atera-ticket-form" noValidate onSubmit={submit}>
        <p className="ticket-summary"><strong>{customer}</strong>{dot}<Whole text={scopeLine(group.area, findings, finding => subjectText(finding, t), t)} /></p>
        <TicketDraft key={text} text={text} field={field} copyButton={copyButton} />
        <Field label={t('ateraLink.field')} help={t('groupTicket.fieldHelp', { count: findings.length })}>
          {(id) => (
            <input id={id} ref={field} type="text" inputMode="url" autoComplete="off" maxLength={1000} value={link}
              disabled={save.isPending || Boolean(saved?.saved.length)} aria-invalid={invalid || undefined} aria-describedby={invalid ? errorId : undefined}
              onChange={(event) => { setLink(event.target.value); setInvalid(false); }} />
          )}
        </Field>
        {invalid && <p className="atera-link-error" id={errorId} role="alert">{t('ateraLink.invalid')}</p>}
        <BatchStatus result={saved} />
        <ErrorMessage error={save.error} />
      </form>
    </Dialog>
  );
}

/**
 * «Endre eller fjern lenken» for one ticket of a deviation: the new link, or none, is saved on every finding the ticket
 * follows. A finding that got another ticket meanwhile, or closed, is left as it is.
 */
export function GroupTicketChangeDialog({ line, onClose }: { line: TicketLine; onClose: () => void }) {
  const { t } = useI18n();
  const client = useQueryClient();
  const toast = useToast();
  const [link, setLink] = useState(line.url);
  const guard = useDraftAction(link !== line.url);
  const previous = line.findings.some(previousTicket);
  const [invalid, setInvalid] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  useEffect(() => field.current?.focus({ preventScroll: true }), []);
  const formId = useId();
  const errorId = useId();
  const count = line.findings.length;
  const [written, setWritten] = useState<Awaited<ReturnType<typeof writeGroup>>>();
  const change = useMutation({
    mutationFn: async (url: string | null) => {
      try {
        return await writeGroup(line.findings, 'atera-link', { url, customerAndFindingConfirmed: url !== null },
          row => row.ateraTicket?.url === line.url, written);
      } finally {
        await client.invalidateQueries({ queryKey: ['findings'] });
        await client.invalidateQueries({ queryKey: ['finding'] });
      }
    },
    onSuccess: (result, url) => {
      setWritten(result);
      if (!complete(result)) return;
      const saved = result.saved.length;
      const number = url ? ateraTicketNumber(url) : null;
      toast({ tone: 'good', text: url
        ? t('groupTicket.linked', { ticket: number ? t('ateraLink.ticket', { number }) : t('ateraLink.ticketUnnumbered'), count: saved })
        : t('groupTicket.removed', { count: saved }) });
      onClose();
    },
  });
  const busy = change.isPending;

  function submit(event: FormEvent) {
    event.preventDefault();
    const parsed = parseAteraLink(link);
    if (parsed.kind !== 'ok') {
      setInvalid(true);
      field.current?.focus();
      return;
    }
    setInvalid(false);
    change.mutate(parsed.url);
  }

  return (
    <Dialog open title={t('ateraLink.changeTitle')} onClose={() => { if (!busy) guard.ask(onClose); }} footer={<>
      <Button className="atera-remove" disabled={busy || Boolean(written?.saved.length && change.variables !== null)} onClick={() => change.mutate(null)}>{t('ateraLink.remove')}</Button>
      <Button disabled={busy} onClick={() => guard.ask(onClose)}>{t('common.cancel')}</Button>
      <Button variant="primary" type="submit" form={formId} busy={busy} disabled={!link.trim() || Boolean(written?.saved.length && change.variables === null)}>{previous && link === line.url ? t('batch.confirmTicket') : t('ateraLink.saveChange')}</Button>
    </>}>
      {guard.question}
      <DraftGuard dirty={link !== line.url} />
      <form id={formId} className="atera-ticket-form" noValidate onSubmit={submit}>
        <Field label={t('ateraLink.field')} help={t(`groupTicket.changeHelp.${count === 1 ? 'one' : 'other'}`, { count })}>
          {(id) => (
            <input id={id} ref={field} type="text" inputMode="url" autoComplete="off" maxLength={1000} value={link}
              disabled={busy || Boolean(written?.saved.length)} aria-invalid={invalid || undefined} aria-describedby={invalid ? errorId : undefined}
              onChange={(event) => { setLink(event.target.value); setInvalid(false); }} />
          )}
        </Field>
        {invalid && <p className="atera-link-error" id={errorId} role="alert">{t('ateraLink.invalid')}</p>}
        <p className="help">{t('ateraLink.note')}</p>
        <BatchStatus result={written} />
        <ErrorMessage error={change.error} />
      </form>
    </Dialog>
  );
}
