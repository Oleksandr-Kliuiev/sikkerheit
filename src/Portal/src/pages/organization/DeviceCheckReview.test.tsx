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
  expect(await screen.findByText(/installed version of XProtect could not be confirmed/)).toBeTruthy();
  expect(screen.getByText('Receipts unavailable; current files not confirmed').closest('details')).toBeTruthy();
  expect(screen.getByText(/170/)).toBeTruthy();
  expect(screen.getByText(/None confirms the latest protection/)).toBeTruthy();
});

it('keeps an agent restart result when the browser inventory and Atera update list are unavailable', async () => {
  open({ updates: { ...updates, rebootRequired: true, rebootObservedAt: '2026-10-28T08:00:00Z' } });
  expect(await screen.findByText('No current list from Atera')).toBeTruthy();
  expect(screen.getByText('Yes')).toBeTruthy();
  expect(screen.queryByText(/An empty list/)).toBeNull();
});

it('separates a stale disk measurement and partial Mac inventory from confirmed current data', async () => {
  const at = '2026-12-01T07:00:00Z';
  open({ diagnostics: {
    asOf: at, since: at, stale: true, scans: 1, totalChanges: 0, changes: [],
    disk: { freeBytes: 1073741824, totalBytes: 4294967296, changeBytes: null, estimatedDays: null, samples: 1, since: at },
    readings: [{ key: 'MAC-012.capacityPercent', value: '80' }],
    applicationsComplete: false,
    applications: [{ name: 'Example', bundleId: 'test.example', installed: '1.2', minimum: null, status: 'unrated' }],
  } });
  expect(await screen.findByText('1 GiB free of 4 GiB')).toBeTruthy();
  expect(screen.getByText(/These readings are old/)).toBeTruthy();
  expect(screen.getByText(/A second full scan/)).toBeTruthy();
  expect(screen.getByText('80%')).toBeTruthy();
  expect(screen.getByText(/software inventory is incomplete/)).toBeTruthy();
  expect(screen.getByText('No minimum set')).toBeTruthy();
  expect(screen.queryByText(/drive may be full/)).toBeNull();
});
