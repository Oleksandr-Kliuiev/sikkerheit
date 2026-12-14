import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import type { Health } from '../../lib/device-care';
import { I18nProvider } from '../../i18n/i18n';
import { AgentContact, DeviceAgentResults } from './DeviceAgentReport';

const device = { id: 'pc', status: 'active', platform: 'windows', clockStatus: 'ok',
  lastSeenAt: new Date().toISOString(), lastFullScanAt: null } as const;
const result = { id: 'a', subject: { type: 'device', deviceId: 'pc', key: 'pc' }, checkId: 'WIN-005', assessmentMode: 'assessed',
  assessmentScope: 'current', observedAt: device.lastSeenAt, result: 'pass', freshness: 'fresh', explanation: 'Firewall is on' };

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function open(pages: object[][]) {
  const fetch = vi.fn(async (url: string) => {
    const index = url.includes('cursor=next') ? 1 : 0;
    return pages[index] ? Response.json({items: pages[index], nextCursor: pages[index + 1] ? 'next' : null}) : new Response(null, { status: 503 });
  });
  vi.stubGlobal('fetch', fetch);
  render(<I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <DeviceAgentResults organizationId="org" device={device} />
  </QueryClientProvider></I18nProvider>);
  return fetch;
}

it('distinguishes agent contact, a missing first scan, old data and revoked access', () => {
  const policy = { activeCheckIds: ['WIN-005'], checks: { 'WIN-005': { freshnessWindowHours: 12 } } };
  const lastFullScanAt = new Date(Date.now() - 13 * 3_600_000).toISOString();
  const { rerender } = render(<I18nProvider initial="en"><AgentContact device={device} policy={policy} /></I18nProvider>);
  expect(screen.getByText('Waiting for first scan')).toBeTruthy();
  rerender(<I18nProvider initial="en"><AgentContact device={{...device, lastFullScanAt}} policy={policy} /></I18nProvider>);
  expect(screen.getByText(/No full scan in the last 12 hours/)).toBeTruthy();
  rerender(<I18nProvider initial="en"><AgentContact device={{...device, status:'revoked'}} policy={policy} /></I18nProvider>);
  expect(screen.getByText(/can no longer send data/)).toBeTruthy();
  expect(screen.queryByText(/request a new scan/i)).toBeNull();
});

it('explains a supported partial scan instead of asking a connected older agent to start', () => {
  const health = { supportedScanAt: device.lastSeenAt, missingChecks: ['WIN-025'] } as Health;
  const { rerender } = render(<I18nProvider initial="en"><AgentContact device={{ ...device, health }} policy={{}} /></I18nProvider>);
  expect(screen.getByText('Limited support')).toBeTruthy();
  expect(screen.getByText(/The agent sent all checks/)).toBeTruthy();
  expect(screen.queryByText('Waiting for first scan')).toBeNull();
  rerender(<I18nProvider initial="en"><AgentContact device={{ ...device, health: { ...health, configRejected: true } }}
    policy={{}} /></I18nProvider>);
  expect(screen.getByText('Configuration rejected')).toBeTruthy();
});

it('gets all pages for one device including its drives, with stale passes under unconfirmed results', async () => {
  const fetch = open([[result, {...result, id: 'b', explanation: 'Other computer', subject: {...result.subject, deviceId: 'wrong'} }],
    [{...result, id: 'c', checkId: 'WIN-002', freshness: 'stale', subject: { type: 'volume', deviceId:'pc', displayName:'Drive C' }},
      {...result, id: 'd', assessmentScope: 'historical', explanation: 'Old result'},
      {...result, id: 'e', result: 'unknown', reasonCode: 'collector_timeout', explanation: 'Private raw message'}]]);
  expect(await screen.findByText(/Previous result/)).toBeTruthy();
  expect(screen.getByText(/Drive C/)).toBeTruthy();
  expect(screen.getByText(/The collection took too long/)).toBeTruthy();
  expect(screen.getAllByText('Firewall is on')).toHaveLength(1);
  expect(screen.getByText(/Unconfirmed results/).parentElement?.hasAttribute('open')).toBe(true);
  expect(screen.queryByText(/Other computer|Old result|Private raw message/)).toBeNull();
  expect(fetch.mock.calls.map(call => call[0])).toEqual([
    '/api/v1/organizations/org/assessments?scope=current&deviceId=pc&limit=100',
    '/api/v1/organizations/org/assessments?scope=current&deviceId=pc&limit=100&cursor=next',
  ]);
});

it('does not claim success with no results', async () => {
  open([[]]);
  expect(await screen.findByText(/No results are available/)).toBeTruthy();
  expect(screen.queryByText(/No issue found/)).toBeNull();
});

it('distinguishes a failed request from a device without results', async () => {
  open([]);
  expect(await screen.findByRole('alert')).toBeTruthy();
  expect(screen.queryByText(/No results are available|No issue found/)).toBeNull();
});

it('shows the measured value and the policy requirement for a failed check', async () => {
  open([[{...result, result: 'fail', checkId: 'WIN-018', explanation: 'Generic failure',
    reasons: [{code: 'minimumPasswordLength', subject: 'minimumPasswordLength', actual: '6', required: '12'}]}]]);
  expect(await screen.findByText(/6 .*≥ 12/)).toBeTruthy();
  expect(screen.queryByText('Generic failure')).toBeNull();
});
