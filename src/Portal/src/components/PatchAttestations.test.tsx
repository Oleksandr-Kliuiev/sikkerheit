import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '../i18n/i18n';
import { BranchAttestations, DeviceEsuEvidence } from './PatchAttestations';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
function open(component: React.ReactNode) {
  const fetch = vi.fn(async (_url: string, init?: RequestInit) => new Response(
    JSON.stringify(init?.method === 'POST' ? { id: '00000000-0000-0000-0000-000000000001' } : { items: [], nextAfter: null }),
    { status: 200, headers: { 'Content-Type': 'application/json' } }));
  vi.stubGlobal('fetch', fetch);
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    {component}</QueryClientProvider></I18nProvider>);
  return fetch;
}

it('requires fresh review of branch evidence before writing', async () => {
  const fetch = open(<BranchAttestations />);
  await screen.findByText('No confirmations yet.');
  await userEvent.type(screen.getByLabelText('Windows build'), '19045');
  await userEvent.type(screen.getByLabelText('Security month'), '2026-10');
  await userEvent.type(screen.getByLabelText('Monthly security KB number'), '5126657');
  await userEvent.type(screen.getByLabelText('Reviewed source or reference'), 'Microsoft release information');
  const save = screen.getByRole('button', { name: 'Save confirmation' });
  expect(save).toHaveProperty('disabled', true);
  await userEvent.click(screen.getByRole('checkbox', { name: /I checked the branch/ }));
  await userEvent.type(screen.getByLabelText('Reviewed source or reference'), ' revised');
  expect(save).toHaveProperty('disabled', true);
  await userEvent.click(screen.getByRole('checkbox', { name: /I checked the branch/ }));
  await userEvent.click(save);
  await waitFor(() => expect(fetch.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true));
  const call = fetch.mock.calls.find(([, init]) => init?.method === 'POST')!;
  expect(JSON.parse(String(call[1]?.body))).toMatchObject({ branchBuild: 19045, securityMonth: '2026-10', monthlyKb: '5126657', reviewed: true });
});

it('writes device-scoped ESU dates as a half-open UTC interval only after review', async () => {
  const fetch = open(<DeviceEsuEvidence organizationId="org-a" deviceId="device-a" />);
  await userEvent.click(screen.getByText('ESU eligibility evidence'));
  await userEvent.type(screen.getByLabelText('Valid from (UTC)'), '2026-10-01');
  await userEvent.type(screen.getByLabelText('Valid until, exclusive (UTC)'), '2026-11-01');
  await userEvent.type(screen.getByLabelText('Reviewed source or reference'), 'Reviewed test source');
  const save = screen.getByRole('button', { name: 'Save confirmation' });
  expect(save).toHaveProperty('disabled', true);
  await userEvent.click(screen.getByRole('checkbox', { name: /I checked that the source/ }));
  await userEvent.click(save);
  await waitFor(() => expect(fetch.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true));
  const call = fetch.mock.calls.find(([, init]) => init?.method === 'POST')!;
  expect(call[0]).toBe('/api/v1/organizations/org-a/devices/device-a/esu-evidence');
  expect(JSON.parse(String(call[1]?.body))).toMatchObject({ validFrom: '2026-10-01T00:00:00Z', validUntil: '2026-11-01T00:00:00Z', reviewed: true });
});

it('requires a second action before revoking device evidence', async () => {
  const fetch = vi.fn(async (_url: string, init?: RequestInit) => new Response(
    init?.method === 'POST' ? null : JSON.stringify({ items: [{ id: 'proof-a', deviceId: 'device-a',
      validFrom: '2026-10-01T00:00:00Z', validUntil: '2026-11-01T00:00:00Z', source: 'Reviewed source',
      verifiedBy: 'reviewer', verifiedAt: '2026-10-01T00:00:00Z', revokedAt: null, revokedBy: null }], nextAfter: null }),
    { status: init?.method === 'POST' ? 204 : 200, headers: { 'Content-Type': 'application/json' } }));
  vi.stubGlobal('fetch', fetch);
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <DeviceEsuEvidence organizationId="org-a" deviceId="device-a" /></QueryClientProvider></I18nProvider>);
  await userEvent.click(screen.getByText('ESU eligibility evidence'));
  await userEvent.click(await screen.findByRole('button', { name: 'Revoke' }));
  expect(fetch.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
  await userEvent.click(screen.getByRole('button', { name: 'Confirm revoke' }));
  await waitFor(() => expect(fetch.mock.calls.some(([url, init]) => url.endsWith('/proof-a/revoke') && init?.method === 'POST')).toBe(true));
});
