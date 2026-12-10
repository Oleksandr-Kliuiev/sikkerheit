import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { unreadable } from '../lib/readable-text';
import { InstallationPage, invitationMail, invitationSms, parseEmployees, type Campaign, type Invitation } from './Installation';

const token = 'A'.repeat(43);

function invitation(id: string, name: string, state: Invitation['state'], extra: Partial<Invitation> = {}): Invitation {
  return {
    id, displayName: name, email: `${(name.split(' ')[0] ?? name).toLowerCase()}@example.no`, phone: null, state,
    createdAt: '2026-12-02T08:00:00Z', linkIssuedAt: '2026-12-02T09:00:00Z', expiresAt: '2026-12-16T09:00:00Z', openedAt: null, downloadedAt: null,
    helpRequestedAt: null, helpReason: null, installedAt: null, machineName: null, matchMethod: null, ...extra,
  };
}

let campaign: Campaign;
let posts: { url: string; body: unknown }[];
beforeEach(() => {
  posts = [];
  campaign = {
    key: 'sogn-elektro', name: 'Sogn Elektro AS', ateraCustomerId: 58, ateraFolderName: 'Arbeidsstasjoner', linkDays: 14,
    checkedAt: '2026-12-02T10:15:00Z', checkError: null,
    invitations: [
      invitation('1', 'Kari Nordvik', 'help', { helpRequestedAt: '2026-12-02T09:30:00Z', helpReason: 'admin_password' }),
      invitation('2', 'Ingrid Solberg', 'installed', { installedAt: '2026-12-02T09:40:00Z', machineName: 'LAPTOP-INGRID', matchMethod: 'automatic' }),
      invitation('4', 'Gaute Tufte', 'draft', { linkIssuedAt: null, expiresAt: null }),
    ],
    unmatchedAgents: [{ ateraAgentId: 926, machineName: 'DESKTOP-4K2M9Q', registeredAt: '2026-12-02T09:50:00Z' }],
  };
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (url === '/api/v1/installation' && (!init?.method || init.method === 'GET')) return Response.json({ ateraConnected: true, campaigns: [campaign] });
    if (url === '/api/v1/installation/sogn-elektro/invitations' && init?.method === 'POST') {
      const body = JSON.parse(String(init.body)) as { draft?: boolean };
      posts.push({ url, body });
      return body.draft
        ? Response.json({ invitation: invitation('5', 'Tor Olav Kvam', 'draft', { linkIssuedAt: null, expiresAt: null }), token: null }, { status: 201 })
        : Response.json({ invitation: invitation('3', 'Per Lunde', 'sent', { phone: '+47 900 00 000' }), token, shortCode: 'K7MP-3XQA' }, { status: 201 });
    }
    if (url === '/api/v1/installation/invitations/4/link' && init?.method === 'POST') {
      return Response.json({ invitation: invitation('4', 'Gaute Tufte', 'sent'), token, shortCode: 'ABCD-EFGH' });
    }
    throw new Error('Unexpected request: ' + url);
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function view(roles = ['Technician']) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const staff = { entraUserId: 'worker', displayName: 'Technician', roles, csrfToken: 'synthetic' } as CurrentStaff;
  render(<I18nProvider initial="nb"><QueryClientProvider client={client}><MemoryRouter>
    <AuthProvider staff={staff}><InstallationPage /></AuthProvider>
  </MemoryRouter></QueryClientProvider></I18nProvider>);
}

it('shows each employee with a worded status, who needs help and the computers without an employee', async () => {
  view();
  expect(await screen.findByRole('heading', { name: 'Sogn Elektro AS' })).toBeTruthy();
  expect(screen.getByText('1 av 3 har agenten')).toBeTruthy();
  const rows = within(screen.getByRole('table')).getAllByRole('row');
  expect(within(rows[1] as HTMLElement).getByText('Trenger hjelp')).toBeTruthy();
  expect(within(rows[2] as HTMLElement).getByText('LAPTOP-INGRID')).toBeTruthy();
  expect(screen.getByText(/Kari Nordvik \(ber om administratorpassord\)/)).toBeTruthy();
  expect(screen.getByRole('heading', { name: 'PC-er i Atera uten ansatt (1)' })).toBeTruthy();
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('adds an employee and shows the link once with a ready e-mail', async () => {
  view();
  await screen.findByRole('heading', { name: 'Sogn Elektro AS' });
  await userEvent.type(screen.getByLabelText('Navn'), 'Per Lunde');
  await userEvent.type(screen.getByLabelText('E-post'), 'per@example.no');
  await userEvent.click(screen.getByRole('button', { name: 'Legg til og lag lenke' }));
  expect(posts[0]?.body).toEqual({ displayName: 'Per Lunde', email: 'per@example.no', phone: null });
  const link = await screen.findByLabelText('Lenke');
  expect((link as HTMLInputElement).value).toBe(`${window.location.origin}/i/${token}`);
  const mail = screen.getByRole('link', { name: 'Åpne i e-post' }).getAttribute('href') ?? '';
  expect(mail.startsWith('mailto:per@example.no?subject=')).toBe(true);
  expect(decodeURIComponent(mail)).toContain(`/i/${token}`);
  expect((screen.getByLabelText('Kort adresse for SMS') as HTMLInputElement).value).toBe(`${window.location.host}/k/K7MP-3XQA`);
  expect(screen.getByText('Mobil: +47 900 00 000')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Kopier SMS-tekst' })).toBeTruthy();
});

it('gives a reader the list without the actions', async () => {
  view(['Reader']);
  await screen.findByRole('heading', { name: 'Sogn Elektro AS' });
  expect(screen.queryByRole('button', { name: 'Legg til og lag lenke' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Ny lenke' })).toBeNull();
});

it('writes the e-mail in Nynorsk with the first name, the link and the last valid day', () => {
  const mail = decodeURIComponent(invitationMail(campaign, invitation('9', 'Kari Nordvik', 'sent'), 'https://x/i/abc'));
  expect(mail).toContain('Hei Kari,');
  expect(mail).toContain('https://x/i/abc');
  expect(mail).toContain('Lenkja er personleg og gjeld til 16. desember 2026.');
});

it('reads a pasted list with semicolons or Excel tabs and names the lines without a name, a valid e-mail or a valid phone', () => {
  const parsed = parseEmployees('Tor Olav Kvam; torolav@example.no; 95153368\n\nGaute Tufte\tgaute@example.no\nNo mail; nope\n; x@example.no\nBad phone; b@example.no; ring meg');
  expect(parsed.rows).toEqual([
    { displayName: 'Tor Olav Kvam', email: 'torolav@example.no', phone: '95153368' },
    { displayName: 'Gaute Tufte', email: 'gaute@example.no', phone: null },
  ]);
  expect(parsed.bad).toEqual([4, 5, 6]);
});

it('keeps a list loaded in advance as «Ikke sendt» and sends one link with its e-mail on «Send lenke»', async () => {
  view();
  await screen.findByRole('heading', { name: 'Sogn Elektro AS' });
  const row = within(screen.getByRole('table')).getAllByRole('row').find((r) => r.textContent?.includes('Gaute Tufte')) as HTMLElement;
  expect(within(row).getByText('Ikke sendt')).toBeTruthy();
  expect(within(row).queryByText(/Lenken gjelder til/)).toBeNull();
  expect(within(row).queryByRole('button', { name: 'Trekk tilbake' })).toBeNull();
  await userEvent.click(within(row).getByRole('button', { name: 'Send lenke' }));
  expect(((await screen.findByLabelText('Lenke')) as HTMLInputElement).value).toBe(`${window.location.origin}/i/${token}`);
  expect(screen.getByRole('link', { name: 'Åpne i e-post' }).getAttribute('href')).toContain('mailto:gaute@example.no');
});

it('loads a pasted list as drafts without links', async () => {
  view();
  await screen.findByRole('heading', { name: 'Sogn Elektro AS' });
  await userEvent.click(screen.getByText('Lim inn en liste med ansatte'));
  await userEvent.type(screen.getByLabelText('Én ansatt per linje: navn; e-post; mobil'), 'Tor Olav Kvam; torolav@example.no; 95153368');
  await userEvent.click(screen.getByRole('button', { name: 'Legg til alle' }));
  expect(await screen.findByText(/1 lagt til som «Ikke sendt»/)).toBeTruthy();
  expect(posts[0]?.body).toEqual({ displayName: 'Tor Olav Kvam', email: 'torolav@example.no', phone: '95153368', draft: true });
  expect(screen.queryByLabelText('Lenke')).toBeNull();
});

it('writes the text message in Nynorsk with the short address and the last valid day', () => {
  const sms = invitationSms(invitation('9', 'Kari Nordvik', 'sent'), 'sikkerheit.vardahei.tech/k/K7MP-3XQA');
  expect(sms).toBe('Hei Kari! Vardahei IT: skriv sikkerheit.vardahei.tech/k/K7MP-3XQA i nettlesaren på jobb-PC-en for å installere IT-tilsynet. Gjeld til 16. desember.');
  expect(sms.length).toBeLessThanOrEqual(160);
});
