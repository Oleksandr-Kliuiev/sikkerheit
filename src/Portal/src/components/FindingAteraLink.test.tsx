import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import type { CurrentStaff, Finding } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { FindingAteraLink } from './FindingAteraLink';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const link = { url: 'https://app.atera.com/new/ticket/123', linkedAt: '2026-10-27T23:00:00Z', linkedBy: 'tech' };
function open(role = 'Technician', linked = false) {
  const fetch = vi.fn(async () => new Response(null, { status: 204 }));
  vi.stubGlobal('fetch', fetch);
  const finding = { id: 'finding-a', organizationId: 'org-a', ateraTicket: linked ? link : null } as Finding;
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient()}>
    <AuthProvider staff={{ entraUserId: 'tech', displayName: 'Technician', roles: [role], csrfToken: 'csrf' } as CurrentStaff}>
      <FindingAteraLink finding={finding} etag={'"7"'} />
    </AuthProvider>
  </QueryClientProvider></I18nProvider>);
  return fetch;
}

it('requires customer/finding confirmation and sends only a reference with a revision', async () => {
  const fetch = open();
  await userEvent.click(screen.getByRole('button', { name: 'Link existing ticket' }));
  await userEvent.type(screen.getByRole('textbox', { name: 'Ticket page URL' }), link.url);
  expect(screen.getByRole('button', { name: 'Save link' })).toHaveProperty('disabled', true);
  expect(fetch).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole('checkbox'));
  await userEvent.click(screen.getByRole('button', { name: 'Save link' }));
  await waitFor(() => expect(fetch).toHaveBeenCalledOnce());
  const args = fetch.mock.calls[0] as unknown as [string, RequestInit];
  expect(args[0]).toBe('/api/v1/organizations/org-a/findings/finding-a/atera-link');
  expect(JSON.parse(String(args[1].body))).toEqual({ url: link.url, customerAndFindingConfirmed: true });
  expect(args[1].headers).toMatchObject({ 'If-Match': '"7"' });
  expect(screen.getByText(/A new security check must confirm/)).toBeTruthy();
});

it('shows a reference to Readers without editing or making external requests', () => {
  const fetch = open('Reader', true);
  const anchor = screen.getByRole('link', { name: 'Open linked Atera page' });
  expect(anchor.getAttribute('href')).toBe(link.url);
  expect(anchor.getAttribute('rel')).toBe('noopener noreferrer');
  expect(screen.queryByRole('button')).toBeNull();
  expect(fetch).not.toHaveBeenCalled();
  expect(screen.getByText(/have not been checked through the API/)).toBeTruthy();
  expect(screen.getByText(/If this finding returns/)).toBeTruthy();
});

it('removes only the reference, without an Atera request or a workflow mutation', async () => {
  const fetch = open('Technician', true);
  await userEvent.click(screen.getByRole('button', { name: 'Change link' }));
  await userEvent.click(screen.getByRole('button', { name: 'Remove link' }));
  await waitFor(() => expect(fetch).toHaveBeenCalledOnce());
  const args = fetch.mock.calls[0] as unknown as [string, RequestInit];
  expect(JSON.parse(String(args[1].body))).toEqual({ url: null, customerAndFindingConfirmed: false });
});
