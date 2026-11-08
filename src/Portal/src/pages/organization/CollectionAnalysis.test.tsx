import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import type { CollectionQuality, PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { CollectionQualityTab } from './CollectionQualityTab';
import { PolicyImpactPreview } from './PolicyImpactPreview';

const now = '2026-10-23T10:00:00Z';
const quality: CollectionQuality = { asOf: now, policyVersion: 2,
  checks: [{ checkId: 'MAC-009', subjects: 1, collected: 1, missing: 0, unavailable: 0, stale: 1, lastObservedAt: now,
    reasons: [{ reasonCode: 'unmapped_state', count: 1 }] }],
  devices: [{ deviceId: 'device-1', displayName: 'MAC-LAB', platform: 'macos', agentVersion: '0.3.3', configSchemaVersion: 1,
    lastSeenAt: now, capabilitiesObservedAt: null, capabilitiesDeclared: false, unsupportedCheckIds: ['MAC-009'] }],
  qualification: [{ checkId: 'MAC-009', source: 'agent', contexts: [], positiveNativeCase: 'not_recorded',
    negativeNativeCase: 'not_recorded', missingNativeCase: 'recorded' }],
};
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
function view(node: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><I18nProvider initial="en">
    <MemoryRouter initialEntries={['/organizations/org-1/quality']}><Routes>
      <Route path="/organizations/:organizationId/quality" element={node} />
    </Routes></MemoryRouter>
  </I18nProvider></QueryClientProvider>);
}
it('keeps missing qualification and old-agent coverage visible without issuing writes', async () => {
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    expect(init?.method).toBe('GET');
    return Response.json(path.endsWith('/collection-quality') ? quality
      : path.includes('/collection-runs') ? { items: [], nextCursor: null } : { status: 'active', capabilities: [], lastCollectedAt: now });
  });
  vi.stubGlobal('fetch', fetch); view(<CollectionQualityTab />);
  expect(await screen.findByText('Upgrade needed for selected checks')).toBeTruthy();
  expect(screen.getByText('Support not declared; v1 baseline', { exact: false })).toBeTruthy();
  expect(screen.getAllByText('Not recorded').length).toBe(2);
  expect(screen.getByText('Recorded')).toBeTruthy();
  expect(fetch.mock.calls.every(call => call[1]?.method === 'GET')).toBe(true);
});
it('presents both policy totals with a stale-data limitation and sends the original revision', async () => {
  const counts = { critical: 0, warning: 1, unknown: 2, pass: 3, informational: 1, notApplicable: 0, inactive: 0 };
  const fetch = vi.fn(async () => Response.json({ policyVersion: 2, ruleVersion: '1.0.3', evaluatedAt: now,
    subjects: 2, pairs: 7, stalePairs: 2, before: counts, after: { ...counts, critical: 3, pass: 0 },
    transitions: [{ checkId: 'WIN-001', before: 'pass', after: 'critical', count: 3 }] }));
  vi.stubGlobal('fetch', fetch);
  view(<PolicyImpactPreview organizationId="org-1" version={2} configuration={defaults as PolicyConfiguration} />);
  expect(await screen.findByText('0 → 3')).toBeTruthy();
  expect(screen.getByText('2 check points have stale or missing data.', { exact: false })).toBeTruthy();
  await userEvent.click(screen.getByText('Changed outcomes by check'));
  expect(screen.getByText('WIN-001')).toBeTruthy();
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(1));
  const [path, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
  expect(path).toContain('/org-1/policy-impact'); expect(new Headers(init.headers).get('If-Match')).toBe('"2"');
  expect(init.method).toBe('POST');
});
