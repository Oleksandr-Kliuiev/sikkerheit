import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Report } from '../../api/types';
import { ToastProvider } from '../../components/Toasts';
import { I18nProvider } from '../../i18n/i18n';
import { AuthProvider } from '../../lib/auth';
import { unreadable } from '../../lib/readable-text';
import { ReportViewPage } from './ReportView';

const ORG = '00000000-0000-4000-8000-000000000001';
const report = (id: string, over: Partial<Report> = {}): Report => ({
  id, periodStart: '2026-11-22T23:00:00Z', periodEnd: '2026-11-29T23:00:00Z', timezone: 'Europe/Oslo', language: 'nb', state: 'ready',
  format: 'html', kind: 'weekly', failureCode: null, summary: null, version: 1, replacesReportId: null, replacedByReportId: null, composition: null,
  createdAt: '2026-11-30T05:00:00Z', createdBy: null, ...over,
});
const OLD = '00000000-0000-4000-8000-0000000000a1';
const NEW = '00000000-0000-4000-8000-0000000000a2';
const reports = [
  report(OLD, { replacedByReportId: NEW }),
  report(NEW, { version: 2, replacesReportId: OLD }),
  report('00000000-0000-4000-8000-0000000000a3', { state: 'queued', periodStart: '2026-11-29T23:00:00Z', periodEnd: '2026-12-06T23:00:00Z' }),
];

let reportsForTest: Report[];
beforeEach(() => {
  reportsForTest = reports;
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url === `/api/v1/organizations/${ORG}`) {
      return Response.json({ id: ORG, name: 'Fjord Regnskap AS', timezone: 'Europe/Oslo', reportLanguage: 'nb', status: 'active', deletionDueAt: null,
        createdAt: '2026-01-01T00:00:00Z' });
    }
    if (url.startsWith(`/api/v1/organizations/${ORG}/reports?`)) return Response.json({ items: reportsForTest, nextCursor: null });
    return Response.json({ items: [], nextCursor: null });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function view(reportId: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const staff = { entraUserId: 'worker', displayName: 'Kari Nordmann', roles: ['Reader'], csrfToken: 'synthetic' } as unknown as CurrentStaff;
  render(<I18nProvider initial="nb"><QueryClientProvider client={client}><ToastProvider>
    <MemoryRouter initialEntries={[`/organizations/${ORG}/reports/${reportId}`]}>
      <AuthProvider staff={staff}><Routes>
        <Route path="organizations/:organizationId/reports/:reportId" element={<ReportViewPage />} />
      </Routes></AuthProvider>
    </MemoryRouter>
  </ToastProvider></QueryClientProvider></I18nProvider>);
}

it('shows the stored report in the portal, with download beside it', async () => {
  view(NEW);
  const heading = await screen.findByRole('heading', { level: 1 });
  expect(heading.textContent).toMatch(/^Ukerapport\s· /);
  const frame = screen.getByTitle(/^Ukerapport for Fjord Regnskap AS, /) as HTMLIFrameElement;
  // The print endpoint: the same stored bytes as the download, inline, and no scripts in the frame.
  expect(frame.getAttribute('src')).toBe(`/api/v1/organizations/${ORG}/reports/${NEW}/print`);
  expect(frame.getAttribute('sandbox')).toBe('allow-same-origin');
  expect(screen.getByRole('button', { name: /Last ned/ })).toBeTruthy();
  expect(screen.getByText(/Fjord Regnskap AS · Versjon 2 · /)).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Rapporter' }).getAttribute('href')).toBe(`/organizations/${ORG}/reports`);
  expect(screen.queryByText(/eldre versjon/)).toBeNull();
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('makes the frame as tall as the report, not as tall as the frame was before', async () => {
  // jsdom lays nothing out, so it has no ResizeObserver: the load alone sizes the frame here.
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
  view(NEW);
  const frame = await screen.findByTitle(/^Ukerapport for Fjord Regnskap AS, /) as HTMLIFrameElement;
  const stored = document.implementation.createHTMLDocument('Ukerapport');
  stored.documentElement.lang = 'nb';
  Object.defineProperty(frame, 'contentDocument', { value: stored });
  // A browser never gives a scrollHeight under the height of the frame: after a narrower window it would keep the old one.
  Object.defineProperty(stored.documentElement, 'scrollHeight', { value: 4000 });
  stored.documentElement.getBoundingClientRect = () => ({ height: 500.4 }) as DOMRect;
  fireEvent.load(frame);
  expect(frame.style.height).toBe('501px');
});

it('says when a newer version replaces the report and links to it', async () => {
  view(OLD);
  expect(await screen.findByText('Dette er en eldre versjon. Versjon 2 erstatter den.')).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Vis versjon 2' }).getAttribute('href')).toBe(`/organizations/${ORG}/reports/${NEW}`);
});

it('says in words when the report is not there or not ready, without a frame', async () => {
  view('00000000-0000-4000-8000-0000000000ff');
  expect(await screen.findByRole('heading', { level: 1, name: 'Fant ikke rapporten' })).toBeTruthy();
  expect(document.querySelector('iframe')).toBeNull();
  cleanup();
  view('00000000-0000-4000-8000-0000000000a3');
  expect(await screen.findByText(/Rapporten er ikke ferdig ennå\./)).toBeTruthy();
  expect(document.querySelector('iframe')).toBeNull();
  expect(screen.queryByRole('button', { name: /Last ned/ })).toBeNull();
});

it('points an archived report directly to the latest ready version of its period and language', async () => {
  const latest = '00000000-0000-4000-8000-0000000000a4';
  reportsForTest = [
    report(OLD, { replacedByReportId: NEW }),
    report(NEW, { version: 2, replacesReportId: OLD, replacedByReportId: latest }),
    report(latest, { version: 3, replacesReportId: NEW }),
    report('queued', { version: 4, state: 'queued' }),
    report('other-language', { version: 5, language: 'en' }),
  ];
  view(OLD);
  expect((await screen.findByRole('link', { name: 'Vis versjon 3' })).getAttribute('href')).toBe(`/organizations/${ORG}/reports/${latest}`);
});
