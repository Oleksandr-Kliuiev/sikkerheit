import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Report, ReportComposition, ReportKindBlocks, ReportTemplate } from '../../api/types';
import { ToastProvider } from '../../components/Toasts';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { unreadable } from '../../lib/readable-text';
import { ReportBuilderPage } from './ReportBuilder';

const orgId = '11111111-1111-4111-8111-111111111111';
const organization = { id: orgId, name: 'Fjellstad AS', status: 'active', timezone: 'Europe/Oslo', reportLanguage: 'nb', deletionDueAt: null, createdAt: '2026-01-01T00:00:00Z' };
const text = { nb: 'x', nn: 'x', en: 'x' };
type Block = ReportKindBlocks['blocks'][number];
const block = (id: Block['id'], lock: Block['lock'] = null, tail = false, options: Block['options'] = []): Block => ({
  id, name: text, description: text, lock, lockNote: lock ? text : null, tail, options,
});
const option = (id: 'weeks' | 'groups' | 'which' | 'size', ...values: string[]) => ({ id, label: text, values: values.map((value) => ({ value, label: text })) });
const ids = (...list: Block['id'][]) => list.map((id) => ({ id }));
const monthly: ReportKindBlocks = {
  kind: 'monthly',
  blocks: [block('guide'), block('glance', 'always'), block('asks', 'has_items'), block('comment'), block('trend', null, false, [option('weeks', '12', '8')]),
    block('done', null, false, [option('groups', 'all', 'tech')]), block('open', null, false, [option('which', 'all', 'critical')]), block('held'), block('coverage'), block('daily'),
    block('evidence'), block('limits', 'always', true), block('appendix', null, true, [option('size', 'full', 'short')])],
  defaultBlocks: ids('guide', 'glance', 'asks', 'comment', 'done', 'open', 'held', 'evidence', 'limits', 'appendix'),
};
const weekly: ReportKindBlocks = {
  kind: 'weekly',
  blocks: [block('guide'), block('wsummary', 'always'), block('wnew'), block('wfixed'), block('wopen'), block('wunknown', 'always'), block('wdecisions'), block('limits', 'always', true)],
  defaultBlocks: ids('guide', 'wsummary', 'wnew', 'wfixed', 'wopen', 'wunknown', 'wdecisions', 'limits'),
};
const template = (id: string, kind: ReportTemplate['kind'], name: string, blocks: ReportTemplate['composition']['blocks'], builtIn = true): ReportTemplate => ({
  id, kind, name, description: `Om ${name}`, composition: { blocks }, builtIn, archived: false, revision: 1, createdAt: null, createdBy: null,
});
const templates = [
  template('ffffffff-0000-4000-8000-000000000201', 'weekly', 'Ukerapport', weekly.defaultBlocks),
  template('ffffffff-0000-4000-8000-000000000202', 'monthly', 'Månedsrapport', monthly.defaultBlocks),
  template('ffffffff-0000-4000-8000-000000000203', 'monthly', 'Kort ledelsesrapport', [{ id: 'glance' }, { id: 'asks' }, { id: 'comment' }, { id: 'done', options: { groups: 'tech' } }, { id: 'open' }, { id: 'limits' }]),
  template('ffffffff-0000-4000-8000-000000000204', 'monthly', 'Dokumentasjon til forsikring', ids('glance', 'held', 'daily', 'coverage', 'evidence', 'limits')),
  template('22222222-2222-4222-8222-222222222222', 'weekly', 'Kort uke', ids('wsummary', 'wnew', 'wunknown', 'limits'), false),
];
const report = (id: string, over: Partial<Report> = {}): Report => ({
  id, kind: 'monthly', periodStart: '2026-08-31T22:00:00Z', periodEnd: '2026-09-30T22:00:00Z', timezone: 'Europe/Oslo', language: 'nb', state: 'ready', format: 'html', failureCode: null,
  summary: null, version: 1, replacesReportId: null, replacedByReportId: null, composition: null, createdAt: '2026-10-02T08:00:00Z', createdBy: null, ...over,
});

interface Setup {
  role?: 'Admin' | 'Technician' | 'Reader';
  entry?: string;
  reports?: Report[];
  asks?: number;
  weeklyTemplateId?: string | null;
  processing?: boolean;
  expires?: () => string;
  previewFails?: () => boolean;
}
interface Post { url: string; body: Record<string, unknown> }
let posts: Post[];
const previews = () => posts.filter((post) => post.url.endsWith('/reports/preview'));
const creations = () => posts.filter((post) => post.url.endsWith('/reports'));
const composition = (post: Post) => post.body.composition as ReportComposition;
const blockIds = (post: Post) => composition(post).blocks.map((item) => item.id);

function setup({ role = 'Technician', entry = `/organizations/${orgId}/reports/new?kind=monthly&period=2026-10`, reports = [], asks = 0, weeklyTemplateId = null, processing = true,
  expires = () => new Date(Date.now() + 30 * 60_000).toISOString(), previewFails }: Setup = {}) {
  let sequence = 0;
  posts = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    if (method === 'POST') {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      posts.push({ url, body });
      if (url.endsWith('/reports/preview')) {
        if (previewFails?.()) return Response.json({ code: 'temporarily_unavailable' }, { status: 503 });
        sequence += 1;
        const kind = body.kind as 'weekly' | 'monthly';
        const chosen = (body.composition as ReportComposition).blocks.map((item) => item.id);
        const catalog = kind === 'weekly' ? weekly : monthly;
        return Response.json({
          href: `/api/v1/organizations/${orgId}/reports/preview?token=t${sequence}`, expiresAt: expires(),
          blocks: catalog.blocks.map(({ id, lock }) => ({ id, included: chosen.includes(id) || (id === 'asks' && asks > 0), locked: lock === 'always' || (id === 'asks' && asks > 0),
            count: id === 'glance' ? 2 : id === 'asks' ? asks : id === 'done' ? 7 : id === 'coverage' ? 1 : id === 'wunknown' ? 3 : null })),
        });
      }
      if (url.endsWith('/reports')) return Response.json(report('new', { state: 'queued' }), { status: 202 });
      if (url.endsWith('/report-templates')) return Response.json({ ...template('33333333-3333-4333-8333-333333333333', body.kind as 'monthly', String(body.name), (body.composition as ReportComposition).blocks, false), description: body.description }, { status: 201 });
    }
    if (url.startsWith('/api/v1/report-blocks')) return Response.json({ kinds: [weekly, monthly] });
    if (url.startsWith('/api/v1/report-templates')) {
      const kind = new URL(url, 'http://x').searchParams.get('kind');
      return Response.json({ items: templates.filter((item) => item.kind === kind), nextCursor: null });
    }
    if (url.endsWith('/report-settings')) return Response.json({ weeklyTemplateId });
    if (url.includes('/reports?')) return Response.json({ items: reports, nextCursor: null });
    if (url.endsWith(orgId)) return Response.json(organization);
    return Response.json({ code: 'not_found' }, { status: 404 });
  }));
  const staff = { entraUserId: 'kari', displayName: 'Kari', roles: [role], csrfToken: 'x', reportAutomation: { processingEnabled: processing, scheduledReportsEnabled: true } } as CurrentStaff;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<I18nProvider initial="nb"><QueryClientProvider client={client}><ToastProvider><AuthProvider staff={staff}>
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path="/organizations/:organizationId/reports/new" element={<ReportBuilderPage />} />
        <Route path="/organizations/:organizationId/reports" element={<p>Listen over rapporter</p>} />
      </Routes>
    </MemoryRouter>
  </AuthProvider></ToastProvider></QueryClientProvider></I18nProvider>);
}

const page = (language = 'nb') => {
  const html = document.implementation.createHTMLDocument('Utkast');
  html.documentElement.lang = language;
  return html;
};
/** The browser loads a frame by itself; here the test says when, and with what document. */
function loadFrame(frame: HTMLIFrameElement, content: Document | null = page()) {
  Object.defineProperty(frame, 'contentDocument', { configurable: true, value: content });
  fireEvent.load(frame);
}
const nextFrame = () => document.querySelector<HTMLIFrameElement>('iframe.builder-frame-next');
const frames = () => [...document.querySelectorAll('iframe')];
async function draftShown() {
  await waitFor(() => expect(nextFrame()).not.toBeNull());
  loadFrame(nextFrame()!);
  await waitFor(() => expect(nextFrame()).toBeNull());
}
const create = () => screen.getByRole('button', { name: 'Lag rapport' }) as HTMLButtonElement;
const box = (name: string) => screen.getByRole('checkbox', { name }) as HTMLInputElement;
const select = (name: string) => screen.getByRole('combobox', { name }) as HTMLSelectElement;

beforeEach(() => {
  document.documentElement.dataset.motion = 'reduced';
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it('names every block in words, says why a block is locked and shows what the customer has in the period', async () => {
  setup();
  await draftShown();
  expect(screen.getByRole('heading', { level: 1, name: 'Ny månedsrapport' })).toBeTruthy();
  expect(box('Kort fortalt').checked).toBe(true);
  expect(box('Kort fortalt').disabled).toBe(true);
  expect(screen.getByText('Alltid med: viser kritiske problemer og hva som er ukjent')).toBeTruthy();
  expect(box('Hva rapporten ikke sier').disabled).toBe(true);
  expect(screen.getByText('Alltid med: forteller hva rapporten ikke dekker')).toBeTruthy();
  // No questions wait, so the block can be taken out and says so with its count.
  expect(box('Trenger svar fra dere').disabled).toBe(false);
  expect(within(box('Trenger svar fra dere').closest('li')!).getByText('ingen')).toBeTruthy();
  expect(within(box('Dette ble gjort').closest('li')!).getByText('7')).toBeTruthy();
  expect(within(box('Kort fortalt').closest('li')!).getByText('2 kritiske')).toBeTruthy();
  expect(box('Utvikling over tid').checked).toBe(false);
  expect(screen.getByText(/Ikke med:/).parentElement?.textContent).toContain('Utvikling over tid');
  expect(screen.getByText('Utkast fra levende data. Rapporten låses når du lager den. Ingenting blir sendt.')).toBeTruthy();
  expect(frames()[0]!.title).toContain('Fjellstad AS');
  expect(frames()[0]!.getAttribute('sandbox')).toBe('allow-same-origin');
  const words = document.body.textContent ?? '';
  expect(unreadable(words)).toEqual([]);
  expect(words).not.toMatch(/\b(wsummary|glance|wfixed|limits|appendix)\b/);
});

it('keeps the questions in the report while they wait for an answer, right after the summary', async () => {
  setup({ asks: 2 });
  await draftShown();
  await waitFor(() => expect(box('Trenger svar fra dere').disabled).toBe(true));
  expect(box('Trenger svar fra dere').checked).toBe(true);
  expect(screen.getByText('Kan ikke tas ut så lenge det venter spørsmål')).toBeTruthy();
  await userEvent.selectOptions(select('Mal'), 'Dokumentasjon til forsikring');
  await waitFor(() => expect(blockIds(previews().at(-1)!)).toEqual(['glance', 'held', 'daily', 'coverage', 'evidence', 'limits']));
  const names = screen.getAllByRole('listitem').map((item) => item.querySelector('.builder-block-name')?.textContent).filter(Boolean);
  expect(names.slice(0, 3)).toEqual(['Slik leser du rapporten', 'Kort fortalt', 'Trenger svar fra dere']);
  expect(box('Trenger svar fra dere').checked).toBe(true);
});

it('sends the blocks, their order and their options', async () => {
  setup();
  await draftShown();
  await userEvent.click(box('Utvikling over tid'));
  await userEvent.click(screen.getByRole('button', { name: '8 uker' }));
  await userEvent.click(box('Slik leser du rapporten'));
  const down = screen.getByRole('button', { name: 'Flytt Dette ble gjort ned' });
  await userEvent.click(down);
  await waitFor(() => expect(previews().length).toBeGreaterThan(1));
  await waitFor(() => {
    const blocks = composition(previews().at(-1)!).blocks;
    expect(blocks.find((item) => item.id === 'trend')).toEqual({ id: 'trend', options: { weeks: '8' } });
    expect(blocks.map((item) => item.id)).toEqual(['glance', 'asks', 'comment', 'open', 'done', 'held', 'evidence', 'trend', 'limits', 'appendix']);
  });
  // The button that was used keeps focus, also after the row has moved.
  expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Flytt Dette ble gjort ned' }));
  // A locked block and the blocks that are always last have no arrows.
  expect(screen.queryByRole('button', { name: 'Flytt Kort fortalt opp' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Flytt Teknisk vedlegg opp' })).toBeNull();
  // An option belongs to its block: with the block off the choice cannot be pressed.
  await userEvent.click(box('Utvikling over tid'));
  expect((screen.getByRole('button', { name: '12 uker' }) as HTMLButtonElement).disabled).toBe(true);
});

it('replaces the choices when the template changes, keeps the comment and can undo the change', async () => {
  setup();
  await draftShown();
  await userEvent.type(screen.getByLabelText('Tekst til kunden'), 'Bra måned');
  await userEvent.selectOptions(select('Mal'), 'Kort ledelsesrapport');
  expect(select('Mal').selectedOptions[0]!.textContent).toBe('Kort ledelsesrapport');
  expect(box('Teknisk vedlegg').checked).toBe(false);
  expect(screen.getByText('Malen «Kort ledelsesrapport» er valgt. Blokkene fra «Månedsrapport» er byttet ut, kommentaren er beholdt.')).toBeTruthy();
  expect((screen.getByLabelText('Tekst til kunden') as HTMLTextAreaElement).value).toBe('Bra måned');
  await waitFor(() => expect(composition(previews().at(-1)!).blocks.find((item) => item.id === 'done')).toEqual({ id: 'done', options: { groups: 'tech' } }));
  await userEvent.click(screen.getByRole('button', { name: 'Angre', hidden: true }));
  expect(select('Mal').selectedOptions[0]!.textContent).toBe('Månedsrapport');
  expect(box('Teknisk vedlegg').checked).toBe(true);
  await waitFor(() => expect(blockIds(previews().at(-1)!)).toContain('appendix'));
});

it('keeps the comment field in its block, and says so when a template leaves the comment out', async () => {
  setup();
  await draftShown();
  const field = screen.getByLabelText('Tekst til kunden') as HTMLTextAreaElement;
  expect(field.closest('li')).toBe(box('Kommentar fra teknikeren').closest('li'));
  await userEvent.type(field, 'Bra måned');
  await userEvent.selectOptions(select('Mal'), 'Dokumentasjon til forsikring');
  expect(screen.getByText('Malen «Dokumentasjon til forsikring» er valgt. Den har ikke kommentarblokken, så kommentaren kommer ikke med før du krysser av for den.')).toBeTruthy();
  expect((screen.getByLabelText('Tekst til kunden') as HTMLTextAreaElement).disabled).toBe(true);
});

it('takes the comment with the report only while its block is on and it has words', async () => {
  setup();
  await draftShown();
  expect(composition(previews().at(-1)!).comment).toBeUndefined();
  expect(screen.getByText(/Kommentaren er tom og tas ikke med/)).toBeTruthy();
  const field = screen.getByLabelText('Tekst til kunden');
  await userEvent.type(field, 'Bra måned');
  await waitFor(() => expect(composition(previews().at(-1)!).comment).toBe('Bra måned'));
  expect(within(box('Kommentar fra teknikeren').closest('li')!).getByText('skrevet')).toBeTruthy();
  await userEvent.click(box('Kommentar fra teknikeren'));
  await waitFor(() => expect(blockIds(previews().at(-1)!)).not.toContain('comment'));
  expect(composition(previews().at(-1)!).comment).toBeUndefined();
  await userEvent.click(box('Kommentar fra teknikeren'));
  await waitFor(() => expect(composition(previews().at(-1)!).comment).toBe('Bra måned'));
  await draftShown();
  await userEvent.type(field, ' <b>');
  expect(screen.getAllByText('Kommentaren kan ikke inneholde tegnene < og >.').length).toBeGreaterThan(0);
  expect(create().disabled).toBe(true);
  expect(composition(previews().at(-1)!).comment).toBe('Bra måned');
});

it('has no comment field for the weekly report and never sends one', async () => {
  setup({ entry: `/organizations/${orgId}/reports/new?kind=weekly&period=2026-W44` });
  await draftShown();
  expect(screen.queryByLabelText('Tekst til kunden')).toBeNull();
  expect(composition(previews()[0]!).comment).toBeUndefined();
  expect(previews()[0]!.body.kind).toBe('weekly');
  expect(box('Verifisert løst').checked).toBe(true);
  expect(screen.getByText('Rettet og bekreftet av en ny innsamling, og det som løste seg selv.')).toBeTruthy();
  expect(screen.getByText('Bare det en ny innsamling har bekreftet, teller som «Verifisert løst».')).toBeTruthy();
  expect(document.body.textContent).not.toMatch(/Forbedret|ny sjekk/);
});

it('starts a weekly report from the template chosen for the customer', async () => {
  setup({ entry: `/organizations/${orgId}/reports/new?kind=weekly&period=2026-W44`, weeklyTemplateId: '22222222-2222-4222-8222-222222222222' });
  await draftShown();
  expect(select('Mal').selectedOptions[0]!.textContent).toBe('Kort uke');
  expect(blockIds(previews()[0]!)).toEqual(['wsummary', 'wnew', 'wunknown', 'limits']);
});

it('creates the report with what was chosen, after saying what will happen, and returns to the list with a notice', async () => {
  setup();
  await draftShown();
  await userEvent.type(screen.getByLabelText('Tekst til kunden'), 'Bra måned');
  await waitFor(() => expect(composition(previews().at(-1)!).comment).toBe('Bra måned'));
  await draftShown();
  await waitFor(() => expect(create().disabled).toBe(false));
  await userEvent.click(create());
  const dialog = screen.getByRole('dialog', { name: 'Lage rapporten?' });
  expect(within(dialog).getByText('Sendes ikke. Last ned under Rapporter hos kunden.')).toBeTruthy();
  expect(within(dialog).getByText('Rapporten låses når den er laget, med tallene slik de er da. En rettelse blir en ny versjon.')).toBeTruthy();
  await userEvent.click(within(dialog).getByRole('button', { name: 'Lag rapport' }));
  await screen.findByText('Listen over rapporter');
  expect(creations()).toHaveLength(1);
  const body = creations()[0]!.body;
  expect(body).toMatchObject({ kind: 'monthly', format: 'html', composition: { comment: 'Bra måned' } });
  expect(body.replacesReportId).toBeUndefined();
  expect(Date.parse(String(body.periodStart))).toBe(Date.parse('2026-09-30T22:00:00Z'));
  expect(Date.parse(String(body.periodEnd))).toBe(Date.parse('2026-10-31T23:00:00Z'));
  expect(blockIds(creations()[0]!)).toEqual(['guide', 'glance', 'asks', 'comment', 'done', 'open', 'held', 'evidence', 'limits', 'appendix']);
  expect(await screen.findByText('Rapporten for Fjellstad AS lages nå. Den finnes under Rapporter når den er klar.')).toBeTruthy();
});

it('starts a new version from the report it corrects and sends which report it replaces', async () => {
  const original = report('44444444-4444-4444-8444-444444444444', { composition: { blocks: [{ id: 'glance' }, { id: 'comment' }, { id: 'open', options: { which: 'critical' } }, { id: 'limits' }], comment: 'Fra forrige versjon' } });
  setup({ entry: `/organizations/${orgId}/reports/new?kind=monthly&replaces=${original.id}`, reports: [original] });
  await draftShown();
  expect(screen.getByRole('heading', { level: 1, name: 'Ny versjon av månedsrapporten' })).toBeTruthy();
  expect(screen.getByText(/Det finnes allerede versjon 1 for/).textContent).toContain('denne blir versjon 2');
  expect(select('Mal').selectedOptions[0]!.textContent).toBe('Som versjon 1');
  expect((screen.getByLabelText('Tekst til kunden') as HTMLTextAreaElement).value).toBe('Fra forrige versjon');
  expect(screen.queryByRole('combobox', { name: 'Periode' })).toBeNull();
  expect(screen.getByText('En ny versjon gjelder samme periode.')).toBeTruthy();
  await waitFor(() => expect(create().disabled).toBe(false));
  await userEvent.click(create());
  await userEvent.click(within(screen.getByRole('dialog', { name: 'Lage rapporten?' })).getByRole('button', { name: 'Lag rapport' }));
  await screen.findByText('Listen over rapporter');
  expect(creations()[0]!.body).toMatchObject({ kind: 'monthly', periodStart: original.periodStart, periodEnd: original.periodEnd, replacesReportId: original.id,
    composition: { blocks: [{ id: 'glance' }, { id: 'comment' }, { id: 'open', options: { which: 'critical' } }, { id: 'limits' }], comment: 'Fra forrige versjon' } });
  expect(await screen.findByText('Versjon 2 for Fjellstad AS lages nå. Last den ned under Rapporter og send den til kunden.')).toBeTruthy();
});

it('makes a report for a period that already has one a new version', async () => {
  const october = report('55555555-5555-4555-8555-555555555555', { periodStart: '2026-09-30T22:00:00Z', periodEnd: '2026-10-31T23:00:00Z', version: 2, replacesReportId: 'old', composition: { blocks: ids('glance', 'limits') } });
  setup({ reports: [october] });
  await draftShown();
  expect(screen.getByRole('heading', { level: 1, name: 'Ny versjon av månedsrapporten' })).toBeTruthy();
  expect(blockIds(previews()[0]!)).toEqual(['glance', 'limits']);
  await waitFor(() => expect(create().disabled).toBe(false));
  await userEvent.click(create());
  await userEvent.click(within(screen.getByRole('dialog', { name: 'Lage rapporten?' })).getByRole('button', { name: 'Lag rapport' }));
  await screen.findByText('Listen over rapporter');
  expect(creations()[0]!.body.replacesReportId).toBe(october.id);
});

it('waits for a report that is being made instead of starting another', async () => {
  const queued = report('66666666-6666-4666-8666-666666666666', { periodStart: '2026-09-30T22:00:00Z', periodEnd: '2026-10-31T23:00:00Z', state: 'queued' });
  setup({ reports: [queued] });
  await draftShown();
  expect(screen.getByText(/lages nå\. Vent til den er klar/)).toBeTruthy();
  expect(create().disabled).toBe(true);
});

it('says so when the report to correct cannot be found', async () => {
  setup({ entry: `/organizations/${orgId}/reports/new?kind=monthly&replaces=77777777-7777-4777-8777-777777777777` });
  await screen.findByText(/Fant ikke rapporten som skulle rettes/);
  expect(screen.getByRole('link', { name: 'Til rapportene' }).getAttribute('href')).toBe(`/organizations/${orgId}/reports`);
});

it('asks for one new draft after a burst of changes and keeps the previous page until the new one has loaded', async () => {
  setup();
  await draftShown();
  const before = frames()[0]!;
  expect(previews()).toHaveLength(1);
  await userEvent.click(box('Utvikling over tid'));
  await userEvent.click(box('Daglig status'));
  await userEvent.click(box('Dette fulgte vi med på'));
  await waitFor(() => expect(previews()).toHaveLength(2));
  expect(blockIds(previews()[1]!)).toEqual(expect.arrayContaining(['trend', 'daily', 'coverage']));
  await waitFor(() => expect(nextFrame()).not.toBeNull());
  // The page on screen stays while the next one loads, and the report cannot be made from the old one.
  expect(frames()).toContain(before);
  expect(before.classList.contains('builder-frame-next')).toBe(false);
  expect(screen.getByText('Oppdaterer …')).toBeTruthy();
  expect(create().disabled).toBe(true);
  loadFrame(nextFrame()!);
  await waitFor(() => expect(frames()).toHaveLength(1));
  expect(frames()[0]).not.toBe(before);
  expect(frames()[0]!.src).toContain('token=t2');
  await waitFor(() => expect(create().disabled).toBe(false));
});

it('asks for a new link before the old one runs out', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'], now: new Date('2026-11-08T10:00:00Z') });
  const staffExpiry = () => new Date(Date.now() + 30 * 60_000).toISOString();
  setup({ expires: staffExpiry });
  await act(async () => { await vi.advanceTimersByTimeAsync(1000); });
  expect(previews()).toHaveLength(1);
  loadFrame(nextFrame()!);
  await act(async () => { await vi.advanceTimersByTimeAsync(28 * 60_000); });
  expect(previews()).toHaveLength(1);
  await act(async () => { await vi.advanceTimersByTimeAsync(2 * 60_000); });
  expect(previews()).toHaveLength(2);
});

it('asks for a new link when a frame could not load because the link had run out', async () => {
  setup({ expires: () => new Date(Date.now() - 1000).toISOString() });
  await waitFor(() => expect(nextFrame()).not.toBeNull());
  loadFrame(nextFrame()!, null);
  await waitFor(() => expect(previews()).toHaveLength(2));
});

it('shows a failed draft as an error, keeps the last page and can try again', async () => {
  let failing = false;
  setup({ previewFails: () => failing });
  await draftShown();
  failing = true;
  const before = frames()[0]!;
  await userEvent.click(box('Utvikling over tid'));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).not.toBe('');
  expect(frames()).toEqual([before]);
  expect(create().disabled).toBe(true);
  expect(screen.getByText('Rapporten kan lages når utkastet vises.')).toBeTruthy();
  failing = false;
  await userEvent.click(within(alert).getByRole('button', { name: 'Prøv igjen' }));
  await draftShown();
  await waitFor(() => expect(create().disabled).toBe(false));
});

it('shows a draft the service answers without a report as an error', async () => {
  setup();
  await waitFor(() => expect(nextFrame()).not.toBeNull());
  loadFrame(nextFrame()!, null);
  expect(await screen.findByRole('alert')).toBeTruthy();
  expect(create().disabled).toBe(true);
});

it('does not let a report be made while reports cannot be processed, and says why', async () => {
  setup({ processing: false });
  await draftShown();
  expect(screen.getByText('Rapportbehandling er på pause, så nye rapporter kan ikke lages nå.')).toBeTruthy();
  expect(create().disabled).toBe(true);
});

it('is closed to a reader and offers «Lagre som mal» only to an administrator', async () => {
  setup({ role: 'Reader' });
  expect(await screen.findByText('Du har ikke tilgang til denne handlingen.')).toBeTruthy();
  expect(previews()).toHaveLength(0);
  cleanup();
  setup({ role: 'Technician' });
  await draftShown();
  expect(screen.queryByRole('button', { name: 'Lagre som mal …' })).toBeNull();
});

it('saves the blocks as a template, without the comment, and selects it', async () => {
  setup({ role: 'Admin' });
  await draftShown();
  await userEvent.type(screen.getByLabelText('Tekst til kunden'), 'Ikke med i malen');
  await userEvent.click(screen.getByRole('button', { name: 'Lagre som mal …' }));
  const dialog = screen.getByRole('dialog', { name: 'Lagre som mal' });
  expect(within(dialog).getByText('Malen tar vare på blokkene, rekkefølgen og valgene. Data og kommentar tas ikke med.')).toBeTruthy();
  const name = within(dialog).getByLabelText('Navn på malen') as HTMLInputElement;
  expect(name.value).toBe('Månedsrapport – kopi');
  await userEvent.clear(name);
  await userEvent.click(within(dialog).getByRole('button', { name: 'Lagre malen' }));
  expect(within(dialog).getByText('Skriv et navn på malen.')).toBeTruthy();
  await userEvent.type(name, 'kort ledelsesrapport');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Lagre malen' }));
  expect(within(dialog).getByText('Det finnes allerede en mal med dette navnet. Velg et annet navn.')).toBeTruthy();
  expect(posts.some((post) => post.url.endsWith('/report-templates'))).toBe(false);
  await userEvent.clear(name);
  await userEvent.type(name, 'Min mal');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Lagre malen' }));
  await screen.findByText(/Malen «Min mal» er lagret/);
  const saved = posts.find((post) => post.url.endsWith('/report-templates'))!;
  expect(saved.body).toMatchObject({ kind: 'monthly', name: 'Min mal', description: 'Laget fra «Månedsrapport».' });
  expect(composition(saved).comment).toBeUndefined();
  expect(blockIds(saved)).toEqual(['guide', 'glance', 'asks', 'comment', 'done', 'open', 'held', 'evidence', 'limits', 'appendix']);
});
