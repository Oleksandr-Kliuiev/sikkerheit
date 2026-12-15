import { DraftGuard, useDraftAction } from '../components/DraftGuard';
import { CopyButton } from '../components/CopyButton';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import { del, get, post } from '../api/client';
import { PageHeading, Badge, Button, Dialog, ErrorMessage, Field, Loading, Notice } from '../components/ui';
import { useI18n } from '../i18n/i18n';
import { CustomerMark } from '../components/CustomerMark';
import { useAuth } from '../lib/auth';
import { dot, formatDate, formatDateTime } from '../lib/format';

/** Install invitations of an Atera customer (2026-12-02); the service API is outside the generated contract. */
export interface Invitation {
  id: string;
  displayName: string;
  email: string;
  phone: string | null;
  state: 'draft' | 'sent' | 'opened' | 'downloaded' | 'help' | 'installed' | 'expired' | 'revoked';
  createdAt: string;
  linkIssuedAt: string | null;
  expiresAt: string | null;
  openedAt: string | null;
  downloadedAt: string | null;
  helpRequestedAt: string | null;
  helpReason: 'admin_password' | 'other' | null;
  installedAt: string | null;
  machineName: string | null;
  matchMethod: 'automatic' | 'manual' | null;
}

export interface Campaign {
  key: string;
  name: string;
  ateraCustomerId: number;
  ateraFolderName: string | null;
  linkDays: number;
  checkedAt: string | null;
  checkError: string | null;
  invitations: Invitation[];
  unmatchedAgents: { ateraAgentId: number; machineName: string; registeredAt: string }[];
}

interface Overview { ateraConnected: boolean; campaigns: Campaign[] }
interface Issued { invitation: Invitation; token: string; shortCode: string | null }

const tones: Record<Invitation['state'], 'neutral' | 'good' | 'warn' | 'bad' | 'info'> = {
  draft: 'neutral', sent: 'neutral', opened: 'info', downloaded: 'info', help: 'bad', installed: 'good', expired: 'warn', revoked: 'neutral',
};

/** The e-mail the technician sends from their own mailbox; always Nynorsk, the language of the employee page. */
export function invitationMail(campaign: Campaign, invitation: Invitation, link: string): string {
  const first = invitation.displayName.split(/\s+/)[0] || invitation.displayName;
  const until = invitation.expiresAt
    ? new Intl.DateTimeFormat('nn-NO', { day: 'numeric', month: 'long', year: 'numeric' }).format(new Date(invitation.expiresAt)) : null;
  const subject = `Installer IT-tilsynet på PC-en din – ${campaign.name}`;
  const body = [
    `Hei ${first},`,
    '',
    `${campaign.name} har avtale med Vardahei IT om IT-drift og tryggleik. For at vi skal kunne halde jobb-PC-en din oppdatert og hjelpe deg når noko går gale, treng vi eit lite program på maskina.`,
    '',
    'Opne denne lenkja på PC-en og følg dei tre stega på sida. Det tek nokre minutt:',
    link,
    '',
    until ? `Lenkja er personleg og gjeld til ${until}.` : 'Lenkja er personleg.',
    '',
    'Venleg helsing',
    'Vardahei IT',
  ].join('\r\n');
  return `mailto:${encodeURIComponent(invitation.email).replace('%40', '@')}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

/** The SMS for typing the short address on the work PC; Nynorsk like the page, short enough for one message. */
export function invitationSms(invitation: Invitation, shortAddress: string): string {
  const first = invitation.displayName.split(/\s+/)[0] || invitation.displayName;
  const until = invitation.expiresAt
    ? new Intl.DateTimeFormat('nn-NO', { day: 'numeric', month: 'long' }).format(new Date(invitation.expiresAt)) : null;
  return `Hei ${first}! Vardahei IT: skriv ${shortAddress} i nettlesaren på jobb-PC-en for å installere IT-tilsynet.`
    + (until ? ` Gjeld til ${until}.` : '');
}

/** Why the last read from Atera failed: the service keeps a code per failure, the page says it in words. */
function ateraReason(code: string): string {
  if (/^credential_|^atera_http_40[13]$/.test(code)) return 'install.atera.reason.access';
  return /^atera_(unreachable|http_(429|5\d\d))$/.test(code) ? 'install.atera.reason.noAnswer' : 'install.atera.reason.invalid';
}

export function InstallationPage() {
  const { t } = useI18n();
  const overview = useQuery({ queryKey: ['installation'], queryFn: () => get<Overview>('/api/v1/installation'), refetchInterval: 30_000 });
  const [selected, setSelected] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [pasting, setPasting] = useState(false);
  const dirty = adding || pasting;
  const guard = useDraftAction(dirty);
  const campaigns = overview.data?.campaigns ?? [];
  const campaign = campaigns.find((c) => c.key === selected) ?? campaigns[0];
  return (
    <>
      <DraftGuard dirty={dirty} />
      {guard.question}
      <PageHeading title={t('install.title')} lead={t('install.lead')} icon="download">
        {campaigns.length > 1 && campaign && (
          <Field label={t('install.customer')}>
            {(id) => (
              <select id={id} value={campaign.key} onChange={(event) => { const key = event.target.value; guard.ask(() => setSelected(key)); }}>
                {campaigns.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}
              </select>
            )}
          </Field>
        )}
      </PageHeading>
      {overview.isPending && <Loading />}
      <ErrorMessage error={overview.error} onRetry={() => void overview.refetch()} />
      {overview.data && !campaign && <Notice>{t('install.none')}</Notice>}
      {overview.data && campaign && <CampaignView key={campaign.key} setAdding={setAdding} setPasting={setPasting} campaign={campaign} ateraConnected={overview.data.ateraConnected} />}
    </>
  );
}

type Track = (dirty: boolean) => void;
function CampaignView({ campaign, ateraConnected, setAdding, setPasting }: { setAdding: Track; setPasting: Track; campaign: Campaign; ateraConnected: boolean }) {
  const { t, locale } = useI18n();
  const { canWork } = useAuth();
  const client = useQueryClient();
  const [issued, setIssued] = useState<Issued | null>(null);
  const [removing, setRemoving] = useState<Invitation | null>(null);
  const refresh = () => client.invalidateQueries({ queryKey: ['installation'] });
  const [confirming, setConfirming] = useState<{ row: Invitation; revoke: boolean } | null>(null);
  const [uncertain, setUncertain] = useState<Set<string>>(() => new Set());
  const newLink = useMutation({
    mutationFn: (id: string) => post<Issued>(`/api/v1/installation/invitations/${id}/link`, {}),
    onSuccess: (result) => { setIssued(result); void refresh(); },
    onError: async (_, id) => { setUncertain(ids => new Set(ids).add(id)); await refresh(); },
  });
  const linkError = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const problem = linkError.current;
    if (!problem || !newLink.isError) return;
    problem.focus({ preventScroll: true });
    problem.scrollIntoView?.({ block: 'center' });
  }, [newLink.isError, newLink.variables]);
  const revoke = useMutation({ mutationFn: (id: string) => post<void>(`/api/v1/installation/invitations/${id}/revoke`, {}), onSuccess: () => void refresh() });
  const remove = useMutation({ mutationFn: (id: string) => del(`/api/v1/installation/invitations/${id}`), onSuccess: () => { setRemoving(null); void refresh(); } });

  const busy = newLink.isPending || revoke.isPending || remove.isPending;
  const active = campaign.invitations.filter((i) => i.state !== 'revoked');
  const installed = active.filter((i) => i.state === 'installed').length;
  const help = campaign.invitations.filter((i) => i.state === 'help');
  const lastEvent = (i: Invitation) =>
    i.installedAt ? t(i.matchMethod === 'manual' ? 'install.event.installedManual' : 'install.event.installed', { at: formatDateTime(i.installedAt, locale) })
    : i.helpRequestedAt ? t(`install.event.help.${i.helpReason ?? 'other'}`, { at: formatDateTime(i.helpRequestedAt, locale) })
    : i.downloadedAt ? t('install.event.downloaded', { at: formatDateTime(i.downloadedAt, locale) })
    : i.openedAt ? t('install.event.opened', { at: formatDateTime(i.openedAt, locale) })
    : i.state === 'draft' ? t('install.event.draft', { at: formatDateTime(i.createdAt, locale) })
    : t('install.event.sent', { at: formatDateTime(i.linkIssuedAt, locale) });

  return (
    <div className="stack">
      <section className="card install-summary" aria-label={campaign.name}>
        <div>
          <h2 className="person-name"><CustomerMark name={campaign.name} />{campaign.name}</h2>
          <p className="muted">
            {t('install.ateraCustomer', { id: String(campaign.ateraCustomerId) })}
            {campaign.ateraFolderName && `${dot}${t('install.ateraFolder', { folder: campaign.ateraFolderName })}`}
          </p>
          <p className="muted">
            {!ateraConnected ? t('install.atera.off')
              : campaign.checkError ? t('install.atera.error', { reason: t(ateraReason(campaign.checkError)) })
              : campaign.checkedAt ? t('install.atera.checked', { at: formatDateTime(campaign.checkedAt, locale) })
              : t('install.atera.waiting')}
          </p>
        </div>
        <p className="install-count">
          <strong>{t('install.count', { installed: String(installed), total: String(active.length) })}</strong>
          {active.length > 0 && <progress className="install-progress" aria-hidden="true" max={active.length} value={installed} />}
        </p>
      </section>

      {help.length > 0 && (
        <Notice tone="warn">
          <span><strong>{t('install.helpNotice', { count: String(help.length) })}</strong>{' '}
          {help.map((i) => `${i.displayName} (${t(`install.reason.${i.helpReason ?? 'other'}`)})`).join(', ')}</span>
        </Notice>
      )}

      {canWork && <AddForm track={setAdding} campaign={campaign} onIssued={(result) => { setIssued(result); void refresh(); }} />}
      {canWork && <PasteForm track={setPasting} campaign={campaign} onAdded={() => void refresh()} />}

      <section className="card">
        <div className="card-header"><h2>{t('install.employees')}</h2></div>
        {campaign.invitations.length === 0 ? <p className="muted">{t('install.empty')}</p> : (
          <div className="table-wrap" tabIndex={0} role="region" aria-label={t('install.employees')}>
            <table className="table install-table">
              <thead>
                <tr>
                  <th scope="col">{t('install.col.employee')}</th>
                  <th scope="col">{t('install.col.status')}</th>
                  <th scope="col">{t('install.col.event')}</th>
                  <th scope="col">{t('install.col.pc')}</th>
                  {canWork && <th scope="col"><span className="visually-hidden">{t('install.col.actions')}</span></th>}
                </tr>
              </thead>
              <tbody>
                {campaign.invitations.map((i) => (
                  <tr key={i.id}>
                    <th scope="row">
                      <span className="install-name">{i.displayName}</span>
                      <span className="muted install-mail">{i.email}</span>
                      {i.phone && <span className="muted install-mail">{i.phone}</span>}
                    </th>
                    <td className="install-state"><Badge tone={tones[i.state]}>{t(`install.state.${i.state}`)}</Badge></td>
                    <td>
                      {lastEvent(i)}
                      {i.expiresAt && i.state !== 'installed' && i.state !== 'revoked' && (
                        <span className="muted install-mail">{t('install.validUntil', { date: formatDate(i.expiresAt, locale) })}</span>
                      )}
                    </td>
                    <td className={i.machineName ? undefined : 'install-no-pc'}>{i.machineName ?? '—'}</td>
                    {canWork && (
                      <td>
                        <div className="install-actions install-row-actions">
                          {i.state !== 'installed' && (
                            <Button variant={i.state === 'draft' ? 'primary' : 'secondary'} busy={newLink.isPending && newLink.variables === i.id}
                              disabled={busy} onClick={() => {
                                if (i.state === 'draft' && !uncertain.has(i.id)) newLink.mutate(i.id);
                                else setConfirming({ row: i, revoke: false });
                              }}>{t(i.state === 'revoked' ? 'ux.restoreLink' : i.state === 'draft' ? 'install.sendLink' : 'install.newLink')}</Button>
                          )}
                          {i.state !== 'installed' && i.state !== 'revoked' && i.state !== 'draft' && (
                            <Button busy={revoke.isPending && revoke.variables === i.id} disabled={busy} onClick={() => setConfirming({ row: i, revoke: true })}>{t('install.revoke')}</Button>
                          )}
                          <Button variant="danger" disabled={busy} onClick={() => setRemoving(i)}>{t('install.delete')}</Button>
                        </div>
                        {newLink.variables === i.id && newLink.isError && <div ref={linkError} tabIndex={-1} className="install-link-error">
                          <ErrorMessage error={newLink.error} />
                          <p>{t('ux.linkReview')}</p>
                        </div>}
                        {revoke.variables === i.id && <ErrorMessage error={revoke.error} />}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

      </section>

      {campaign.unmatchedAgents.length > 0 && <Unmatched campaign={campaign} canWork={canWork} onBound={() => void refresh()} />}

      <p className="muted install-footnote">{t('install.footnote', { days: String(campaign.linkDays) })}</p>

      {confirming && <Dialog open onClose={() => setConfirming(null)}
        title={t(confirming.revoke ? 'install.revoke' : confirming.row.state === 'revoked' ? 'ux.restoreLink' : 'ux.replace')}
        footer={<>
          <Button onClick={() => setConfirming(null)}>{t('common.cancel')}</Button>
          <Button variant="danger" onClick={() => {
            (confirming.revoke ? revoke : newLink).mutate(confirming.row.id);
            setConfirming(null);
          }}>{t('common.confirm')}</Button>
        </>}>
        <p>{campaign.name}{dot}{confirming.row.displayName}{dot}{confirming.row.email}</p>
        <p>{t(`install.state.${confirming.row.state}`)}{confirming.row.expiresAt && `${dot}${formatDateTime(confirming.row.expiresAt, locale)}`}</p>
        <Notice tone="warn">{t(confirming.revoke ? 'ux.revoke' : 'ux.replacing')}</Notice>
      </Dialog>}
      <LinkDialog campaign={campaign} issued={issued} onClose={() => setIssued(null)} />
      <Dialog open={removing !== null} title={t('install.deleteTitle')} onClose={() => setRemoving(null)}
        footer={<>
          <Button onClick={() => setRemoving(null)}>{t('install.cancel')}</Button>
          <Button variant="danger" busy={remove.isPending} onClick={() => removing && remove.mutate(removing.id)}>{t('install.delete')}</Button>
        </>}>
        <p>{t('install.deleteText', { name: removing?.displayName ?? '' })}</p>
        <ErrorMessage error={remove.error} />
      </Dialog>
    </div>
  );
}

function AddForm({ campaign, onIssued, track }: { track: Track; campaign: Campaign; onIssued: (issued: Issued) => void }) {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [phone, setPhone] = useState('');
  useLayoutEffect(() => track(!!(name || email || phone)), [name, email, phone, track]);
  const create = useMutation({
    mutationFn: () => post<Issued>(`/api/v1/installation/${campaign.key}/invitations`,
      { displayName: name.trim(), email: email.trim(), phone: phone.trim() || null }),
    onSuccess: (result) => { setName(''); setEmail(''); setPhone(''); onIssued(result); },
  });
  const submit = (event: FormEvent) => { event.preventDefault(); create.mutate(); };
  return (
    <form className="card" onSubmit={submit} aria-labelledby="install-add">
      <div className="card-header"><h2 id="install-add">{t('install.add')}</h2></div>
      <div className="form-row align-end">
        <Field label={t('install.name')}>{(id) => <input id={id} disabled={create.isPending} value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} autoComplete="off" />}</Field>
        <Field label={t('install.email')}>{(id) => <input id={id} type="email" disabled={create.isPending} value={email} onChange={(e) => setEmail(e.target.value)} required maxLength={320} autoComplete="off" />}</Field>
        <Field label={t('install.phone')}>{(id) => <input id={id} type="tel" disabled={create.isPending} value={phone} onChange={(e) => setPhone(e.target.value)} maxLength={40} autoComplete="off" />}</Field>
        <Button type="submit" variant="primary" busy={create.isPending}>{t('install.addButton')}</Button>
      </div>
      <ErrorMessage error={create.error} />
    </form>
  );
}

/** One employee per line: name; e-mail; mobile (a tab works too, so columns can be pasted straight from Excel). */
export function parseEmployees(text: string): { rows: { displayName: string; email: string; phone: string | null }[]; bad: number[] } {
  const rows: { displayName: string; email: string; phone: string | null }[] = [];
  const bad: number[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    if (!line.trim()) return;
    const [name = '', email = '', phone = ''] = line.split(/\t|;/).map((part) => part.trim());
    if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || (phone && !/^\+?[0-9][0-9 ()-]{3,38}$/.test(phone))) bad.push(index + 1);
    else rows.push({ displayName: name, email, phone: phone || null });
  });
  return { rows, bad };
}

function PasteForm({ campaign, onAdded, track }: { track: Track; campaign: Campaign; onAdded: () => void }) {
  const { t } = useI18n();
  const [text, setText] = useState('');
  useLayoutEffect(() => track(!!text), [text, track]);
  const [bad, setBad] = useState<number[]>([]);
  const [added, setAdded] = useState<number | null>(null);
  const create = useMutation({
    // Loaded as «Ikke sendt»: no links yet, each link and its validity start when it is sent with «Send lenke».
    mutationFn: async (rows: { displayName: string; email: string; phone: string | null }[]) => {
      let count = 0;
      try {
        for (const row of rows) {
          await post<Issued>(`/api/v1/installation/${campaign.key}/invitations`, { ...row, draft: true });
          count += 1;
        }
      } finally {
        setAdded(count);
        if (count > 0) onAdded();
      }
      return count;
    },
    onSuccess: () => setText(''),
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const parsed = parseEmployees(text);
    setBad(parsed.bad);
    setAdded(null);
    if (parsed.bad.length === 0 && parsed.rows.length > 0) create.mutate(parsed.rows);
  };
  return (
    <form className="card" onSubmit={submit} aria-labelledby="install-paste">
      <details className="install-paste">
        <summary><h2 id="install-paste">{t('install.bulk.toggle')}</h2></summary>
        <div className="stack">
          <Field label={t('install.bulk.label')} help={t('install.bulk.help')}>
            {(id) => <textarea id={id} rows={8} disabled={create.isPending} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />}
          </Field>
          {bad.length > 0 && <Notice tone="bad">{t('install.bulk.invalid', { lines: bad.join(', ') })}</Notice>}
          {added !== null && added > 0 && <Notice tone="good">{t('install.bulk.added', { count: String(added) })}</Notice>}
          <div><Button type="submit" variant="primary" busy={create.isPending}>{t('install.bulk.button')}</Button></div>
          <ErrorMessage error={create.error} />
        </div>
      </details>
    </form>
  );
}

function LinkDialog({ campaign, issued, onClose }: { campaign: Campaign; issued: Issued | null; onClose: () => void }) {
  const { t, locale } = useI18n();
  const link = issued ? `${window.location.origin}/i/${issued.token}` : '';
  // Typed by hand on the PC, so without https:// (the browser adds it and the site answers only over HTTPS).
  const shortAddress = issued?.shortCode ? `${window.location.host}/k/${issued.shortCode}` : null;
  const close = onClose;
  return (
    <Dialog open={issued !== null} title={t('install.linkTitle', { name: issued?.invitation.displayName ?? '' })} onClose={close}
      footer={<Button onClick={close}>{t('install.done')}</Button>}>
      {issued && (
        <div className="stack">
          <p role="status">{t('ux.sendYourself')}</p>
          <p>{t('install.linkText', { email: issued.invitation.email, date: formatDate(issued.invitation.expiresAt, locale) })}</p>
          <div className="install-share">
            <Field label={t('install.link')}>{(id) => <input id={id} className="install-link" readOnly value={link} onFocus={(e) => e.target.select()} />}</Field>
            <div className="install-actions">
              <a className="button button-primary" href={invitationMail(campaign, issued.invitation, link)}>{t('install.openMail')}</a>
              <CopyButton text={link} label={t('install.copy')} />
            </div>
          </div>
          {shortAddress && (
            <div className="install-share">
              <Field label={t('install.shortLink')} help={t('install.shortHelp')}>
                {(id) => <input id={id} className="install-link install-short" readOnly value={shortAddress} onFocus={(e) => e.target.select()} />}
              </Field>
              <div className="install-actions install-sms">
                <CopyButton text={invitationSms(issued.invitation, shortAddress)} label={t('install.copySms')} />
                {issued.invitation.phone && <span className="muted">{t('install.smsTo', { phone: issued.invitation.phone })}</span>}
              </div>
            </div>
          )}
          <p className="muted">{t('install.linkOnce')}</p>
        </div>
      )}
    </Dialog>
  );
}

function Unmatched({ campaign, canWork, onBound }: { campaign: Campaign; canWork: boolean; onBound: () => void }) {
  const { t, locale } = useI18n();
  const open = campaign.invitations.filter((i) => i.state !== 'installed');
  const [choice, setChoice] = useState<Record<number, string>>({});
  const bind = useMutation({
    mutationFn: ({ agent, invitation }: { agent: number; invitation: string }) =>
      post<void>(`/api/v1/installation/invitations/${invitation}/bind`, { ateraAgentId: agent }),
    onSuccess: onBound,
  });
  return (
    <section className="card">
      <div className="card-header"><h2>{t('install.unmatched', { count: String(campaign.unmatchedAgents.length) })}</h2></div>
      <p className="muted">{t('install.unmatchedLead')}</p>
      <ul className="install-agents">
        {campaign.unmatchedAgents.map((agent) => (
          <li key={agent.ateraAgentId}>
            <div>
              <strong>{agent.machineName}</strong>
              <span className="muted install-mail">{t('install.registered', { at: formatDateTime(agent.registeredAt, locale) })}</span>
            </div>
            {canWork && open.length > 0 && (
              <div className="install-actions">
                <Field label={t('install.bindTo')}>
                  {(id) => (
                    <select id={id} value={choice[agent.ateraAgentId] ?? ''} onChange={(e) => setChoice({ ...choice, [agent.ateraAgentId]: e.target.value })}>
                      <option value="">{t('install.choose')}</option>
                      {open.map((i) => <option key={i.id} value={i.id}>{i.displayName}</option>)}
                    </select>
                  )}
                </Field>
                <Button disabled={!choice[agent.ateraAgentId]} busy={bind.isPending && bind.variables?.agent === agent.ateraAgentId}
                  onClick={() => bind.mutate({ agent: agent.ateraAgentId, invitation: choice[agent.ateraAgentId] ?? '' })}>{t('install.bind')}</Button>
              </div>
            )}
          </li>
        ))}
      </ul>
      <ErrorMessage error={bind.error} />
    </section>
  );
}
