import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, ReportTemplate } from '../../api/types';
import { ToastProvider } from '../../components/Toasts';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { unreadable } from '../../lib/readable-text';
import { ReportTemplateLibrary } from './ReportTemplateLibrary';

const template = (id: string, kind: ReportTemplate['kind'], name: string, over: Partial<ReportTemplate> = {}): ReportTemplate => ({
  id, kind, name, description: `Om ${name}`, composition: { blocks: [{ id: kind === 'weekly' ? 'wsummary' : 'glance' }, { id: 'limits' }] }, builtIn: false, archived: false, revision: 3,
  createdAt: '2026-11-01T10:00:00Z', createdBy: 'kari', ...over,
});
const puts: { url: string; body: Record<string, unknown>; ifMatch: string | null }[] = [];
let items: ReportTemplate[];

function view(role: 'Admin' | 'Technician' = 'Admin') {
  puts.length = 0;
  items = [template('b1', 'weekly', 'Ukerapport', { builtIn: true, revision: 1 }), template('b2', 'monthly', 'Månedsrapport', { builtIn: true, revision: 1 }),
    template('t1', 'monthly', 'Til styret'), template('t2', 'monthly', 'Gammel mal', { archived: true })];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === 'PUT') {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      puts.push({ url, body, ifMatch: new Headers(init.headers).get('If-Match') });
      const id = url.split('/').pop();
      if (body.name === 'Månedsrapport') return Response.json({ code: 'validation_failed' }, { status: 422 });
      items = items.map((item) => (item.id === id ? { ...item, ...body, revision: item.revision + 1 } as ReportTemplate : item));
      return Response.json(items.find((item) => item.id === id));
    }
    const archived = new URL(url, 'http://x').searchParams.get('includeArchived') === 'true';
    return Response.json({ items: items.filter((item) => archived || !item.archived), nextCursor: null });
  }));
  const staff = { entraUserId: 'kari', roles: [role], csrfToken: 'x' } as CurrentStaff;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="nb"><QueryClientProvider client={client}><ToastProvider><AuthProvider staff={staff}><MemoryRouter>
    <ReportTemplateLibrary />
  </MemoryRouter></AuthProvider></ToastProvider></QueryClientProvider></I18nProvider>);
}
const section = (name: string) => screen.getByRole('heading', { level: 2, name }).closest('section')!;
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('lists the templates by kind, with the built-in ones read-only and the blocks in words', async () => {
  view();
  await screen.findByText('Til styret');
  expect(within(section('Ukerapport')).getByRole('heading', { level: 3, name: 'Ukerapport' })).toBeTruthy();
  expect(within(section('Månedsrapport')).getByText('Til styret')).toBeTruthy();
  expect(within(section('Månedsrapport')).getAllByText('Kort fortalt').length).toBeGreaterThan(0);
  const builtIn = screen.getByRole('heading', { level: 3, name: 'Månedsrapport' }).closest('li')!;
  expect(within(builtIn).getByText('Innebygd')).toBeTruthy();
  expect(within(builtIn).queryByRole('button')).toBeNull();
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
  expect(document.body.textContent).not.toMatch(/\bwsummary\b/);
});

it('renames a saved template with the revision it was read at', async () => {
  view();
  await screen.findByText('Til styret');
  await userEvent.click(screen.getByRole('button', { name: 'Endre navn: Til styret' }));
  const dialog = screen.getByRole('dialog', { name: 'Endre navn på malen' });
  const field = within(dialog).getByLabelText('Navn på malen') as HTMLInputElement;
  expect(field.value).toBe('Til styret');
  await userEvent.clear(field);
  await userEvent.type(field, 'Til styremøtet');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Lagre' }));
  await screen.findByRole('heading', { level: 3, name: 'Til styremøtet' });
  expect(puts).toHaveLength(1);
  expect(puts[0]).toMatchObject({ url: '/api/v1/report-templates/t1', ifMatch: '"3"', body: { name: 'Til styremøtet', description: 'Om Til styret', archived: false } });
  expect(puts[0]!.body.composition).toEqual(items.find((item) => item.id === 't1')!.composition);
});

it('says when a name is taken, by another template or by the service', async () => {
  view();
  await screen.findByText('Til styret');
  await userEvent.click(screen.getByRole('button', { name: 'Endre navn: Til styret' }));
  const dialog = screen.getByRole('dialog', { name: 'Endre navn på malen' });
  const field = within(dialog).getByLabelText('Navn på malen');
  await userEvent.clear(field);
  await userEvent.type(field, 'månedsrapport');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Lagre' }));
  expect(within(dialog).getByText('Det finnes allerede en mal med dette navnet. Velg et annet navn.')).toBeTruthy();
  expect(puts).toHaveLength(0);
});

it('archives after asking, and an archived template can be shown and restored', async () => {
  view();
  await screen.findByText('Til styret');
  expect(screen.queryByText('Gammel mal')).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: 'Arkiver: Til styret' }));
  const dialog = screen.getByRole('dialog', { name: 'Arkivere «Til styret»?' });
  expect(within(dialog).getByText(/Malen kan ikke velges lenger/)).toBeTruthy();
  await userEvent.click(within(dialog).getByRole('button', { name: 'Arkiver' }));
  await waitFor(() => expect(screen.queryByText('Til styret')).toBeNull());
  expect(puts[0]).toMatchObject({ url: '/api/v1/report-templates/t1', ifMatch: '"3"', body: { archived: true, name: 'Til styret' } });
  await userEvent.click(screen.getByLabelText('Vis arkiverte maler'));
  const gamle = await screen.findByText('Gammel mal');
  expect(within(gamle.closest('li')!).getByText('Arkivert')).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Hent tilbake: Gammel mal' }));
  await waitFor(() => expect(puts.at(-1)).toMatchObject({ url: '/api/v1/report-templates/t2', body: { archived: false } }));
});

it('is read-only for anyone but an administrator', async () => {
  view('Technician');
  await screen.findByText('Til styret');
  expect(screen.getByText('Du kan lese malene. En administrator kan gi dem nytt navn og arkivere dem.')).toBeTruthy();
  expect(screen.queryByRole('button', { name: /Endre navn/ })).toBeNull();
  expect(screen.queryByRole('button', { name: /Arkiver/ })).toBeNull();
});
