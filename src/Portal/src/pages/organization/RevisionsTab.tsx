import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, useNavigate, useOutletContext } from 'react-router';
import { post } from '../../api/client';
import { all, org, useStaff } from '../../api/hooks';
import type { Organization, Revision, RevisionSummary } from '../../api/types';
import { ReportCategories } from '../../components/ReportCategories';
import { Badge, Button, Dialog, Empty, ErrorMessage, Field, Loading, Section } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { dash, formatDate } from '../../lib/format';
import { useOrganizationId } from './OrganizationLayout';

/** A revision number such as 2-2026 never breaks at its hyphen (a non-breaking hyphen). */
export function unbroken(number: string): string {
  return number.replace('-', '\u2011');
}

/** A day of a date field as yyyy-mm-dd in the browser's zone. */
export function dayOf(value: string | Date): string {
  const date = typeof value === 'string' ? new Date(value) : value;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

/** The start of a day in the browser's zone. */
export function dayStart(day: string): string {
  return new Date(`${day}T00:00:00`).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** The end of a day, never later than now: a revision is finalized only after its period has ended. */
export function dayEnd(day: string): string {
  const end = new Date(`${day}T23:59:59`).getTime();
  return new Date(Math.min(end, Date.now() - 1000)).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function periodText(start: string, end: string, locale: string): string {
  return formatDate(start, locale) + dash + formatDate(end, locale);
}

/** Half-yearly security revisions of the customer (docs/dev/revision-report-plan.md, stage 2). */
export function RevisionsTab() {
  const organization = useOutletContext<Organization>();
  const { t, locale } = useI18n();
  const { canWork } = useAuth();
  const id = useOrganizationId();
  const revisions = useQuery({ queryKey: ['revisions', id], queryFn: ({ signal }) => all<RevisionSummary>(`${org(id)}/revisions`, signal) });
  const [creating, setCreating] = useState(false);
  const items = revisions.data ?? [];
  const draft = items.find((item) => item.state === 'draft');
  const previous = items.find((item) => item.state === 'final');
  const canCreate = canWork && organization.status === 'active' && revisions.isSuccess && !draft;
  return (
    <div className="stack">
      <ReportCategories active="revision" organizationId={id} />
      <p className="muted">{t('revision.lead')}</p>
      <Section icon="history" title={t('revision.list.title')} id="revision-list-title"
        actions={canCreate && <Button variant="primary" onClick={() => setCreating(true)}>{t('revision.new')}</Button>}>
        {draft && canWork && <p className="help">{t('revision.draftExists')}</p>}
        {revisions.isPending && <Loading />}
        <ErrorMessage error={revisions.error} onRetry={() => void revisions.refetch()} />
        {revisions.isSuccess && items.length === 0 && <Empty>{t('revision.list.empty')}</Empty>}
        {items.length > 0 && (
          <ul className="revision-list">
            {items.map((item) => (
              <li key={item.id} className="revision-row">
                <Link className="revision-link" to={item.id}>{t('revision.numbered', { number: unbroken(item.number) })}</Link>
                <span className="revision-period">{periodText(item.periodStart, item.periodEnd, locale)}</span>
                <span className="revision-state">
                  {item.state === 'draft'
                    ? <Badge tone="warn">{t('revision.state.draft')}</Badge>
                    : <Badge tone="good">{t('revision.state.final', { date: formatDate(item.finalizedAt, locale) })}</Badge>}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>
      <CreateDialog open={creating} previousEnd={previous?.periodEnd ?? null} onClose={() => setCreating(false)} />
    </div>
  );
}

function CreateDialog({ open, previousEnd, onClose }: { open: boolean; previousEnd: string | null; onClose: () => void }) {
  const { t, locale } = useI18n();
  const { staff } = useAuth();
  const id = useOrganizationId();
  const client = useQueryClient();
  const navigate = useNavigate();
  const members = useStaff();
  const today = dayOf(new Date());
  const [start, setStart] = useState('');
  const [end, setEnd] = useState(today);
  const [performers, setPerformers] = useState<string[]>([staff.entraUserId]);
  const people = (members.data ?? []).filter((member) => member.active || performers.includes(member.entraUserId));
  const startDay = previousEnd ? dayOf(previousEnd) : start;
  const valid = Boolean(startDay) && Boolean(end) && end <= today && end >= startDay && performers.length > 0;
  const create = useMutation({
    mutationFn: () => post<Revision>(`${org(id)}/revisions`, {
      periodStart: previousEnd ? null : dayStart(start), periodEnd: dayEnd(end), performerIds: performers,
    }),
    onSuccess: async (revision) => {
      await client.invalidateQueries({ queryKey: ['revisions', id] });
      onClose();
      void navigate(revision.id);
    },
  });
  return (
    <Dialog open={open} title={t('revision.new')} onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={create.isPending} disabled={!valid} onClick={() => create.mutate()}>{t('revision.create')}</Button>
        </>
      }>
      {previousEnd
        ? <p>{t('revision.startsAfter', { date: formatDate(previousEnd, locale) })}</p>
        : (
          <Field label={t('revision.periodStart')} help={t('revision.periodStartHelp')}>
            {(fieldId) => <input id={fieldId} type="date" max={end || today} value={start} onChange={(event) => setStart(event.target.value)} />}
          </Field>
        )}
      <Field label={t('revision.periodEnd')} help={t('revision.periodEndHelp')}>
        {(fieldId) => <input id={fieldId} type="date" min={startDay || undefined} max={today} value={end} onChange={(event) => setEnd(event.target.value)} />}
      </Field>
      <Performers people={people.map((member) => ({ id: member.entraUserId, name: member.displayName ?? t('revision.unnamed') }))}
        selected={performers} onChange={setPerformers} loading={members.isPending} />
      <ErrorMessage error={members.error ?? create.error} />
    </Dialog>
  );
}

/** Staff members who carried out the revision (decision 8): chosen by the technician, at least one. */
export function Performers({ people, selected, onChange, loading, disabled = false }: {
  people: { id: string; name: string }[]; selected: string[]; onChange: (ids: string[]) => void; loading: boolean; disabled?: boolean;
}) {
  const { t } = useI18n();
  return (
    <fieldset className="revision-choice">
      <legend>{t('revision.performers')}</legend>
      {loading && <Loading />}
      {people.map((person) => (
        <label key={person.id} className="backup-check">
          <input type="checkbox" disabled={disabled} checked={selected.includes(person.id)}
            onChange={(event) => onChange(event.target.checked
              ? [...selected, person.id] : selected.filter((value) => value !== person.id))} />
          {person.name}
        </label>
      ))}
      {!loading && selected.length === 0 && <p className="help">{t('revision.performersRequired')}</p>}
    </fieldset>
  );
}
