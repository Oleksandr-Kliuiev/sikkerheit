import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '../../i18n/i18n';
import { DeviceCheckReview } from './DeviceCheckReview';

const updates = { status: 'unknown', sourceAt: null, rawCount: null, groups: [], rebootRequired: null, rebootObservedAt: null };
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
function open(body: object) {
  const fetch = vi.fn(async (path: string) => { void path; return Response.json({ deviceId: 'device', informationalOnly: true, software: null, updates, xProtect: null, ...body }); });
  vi.stubGlobal('fetch', fetch);
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <DeviceCheckReview organizationId="org" deviceId="device" />
  </QueryClientProvider></I18nProvider>);
  return fetch;
}

it('shows concrete installed/target versions and an Atera action without changing assessment', async () => {
  const fetch = open({ software: { status: 'updates_reported', observedAt: '2026-10-27T19:00:00Z', catalogFetchedAt: '2026-10-28T08:00:00Z',
    inventoryComplete: true, otherProducts: 31, products: [{ name: 'Google Chrome', installedVersion: '156.0.8078.48', targetVersion: '157.0.8103.15',
      architecture: 'unknown', scope: 'machine', status: 'outdated', reason: null }] } });
  expect(await screen.findByText('156.0.8078.48')).toBeTruthy();
  expect(screen.getByText('157.0.8103.15')).toBeTruthy();
  expect(screen.getByText(/Review deployment in Atera/)).toBeTruthy();
  expect(screen.getByText(/31 other inventory entries/)).toBeTruthy();
  expect(fetch.mock.calls[0]?.[0]).toBe('/api/v1/organizations/org/devices/device/check-review');
  expect(screen.queryByText('Pass')).toBeNull();
});

it('explains alternative OS updates without interpreting the list as a vulnerability count', async () => {
  open({ updates: { ...updates, status: 'updates_reported', rawCount: 6, sourceAt: '2026-10-28T08:00:00Z',
    groups: [{ kind: 'os_choices', count: 6, names: ['macOS Tahoe (26.7)'] }] } });
  expect(await screen.findByText('OS version choices: 6')).toBeTruthy();
  expect(screen.getByText(/alternative OS versions/)).toBeTruthy();
  expect(screen.queryByText('Secure')).toBeNull();
});

it('keeps missing receipts separate from reported installation history', async () => {
  open({ xProtect: { status: 'receipts_unavailable', observedAt: '2026-10-28T08:00:00Z', configurationReceiptVersion: null,
    payloadReceiptVersion: null, configurationBundleVersion: null, payloadBundleVersion: null, automaticUpdatesEnabled: true,
    historySourceAt: '2026-10-28T08:00:00Z', history: [{ family: 'XProtectPayloads', version: '170', installedAt: '2026-10-22T08:00:00Z' }],
    historyError: null, currentProtectionConfirmed: false } });
  expect(await screen.findByText('Receipts unavailable; current files not confirmed')).toBeTruthy();
  expect(screen.getByText(/170/)).toBeTruthy();
  expect(screen.getByText(/None confirms the latest protection/)).toBeTruthy();
});
