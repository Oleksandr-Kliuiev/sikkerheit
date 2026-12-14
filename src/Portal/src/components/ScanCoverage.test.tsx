import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import type { Device } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { collectionAdvice, collectionSearch, type Collection, type CollectionError } from '../lib/collection-status';
import { agentIssues, versionState } from '../lib/device-care';
import { AgentContact } from '../pages/organization/DeviceAgentReport';

const now = Date.now();
const at = new Date(now - 3600000).toISOString();
const failure: CollectionError = { checkId: 'WIN-012', reasons: ['temporary_error'], attempts: 17, failures: 1,
  consecutiveFailures: 1, lastCollectedAt: at };
const scan: Collection = { agentVersion: null, completedAt: at, expected: 25, reported: 25, missingChecks: [],
  matchesRequest: false, policyVersion: 6, currentPolicyVersion: 7, capabilitiesAt: at, unsupportedChecks: ['WIN-026'], errors: [] };
const pc = (patch: Partial<Collection>) => ({ id: 'pc', displayName: 'Fixture', status: 'active', platform: 'windows',
  identityState: 'ok', clockStatus: 'ok', agentVersion: '0.3.13', health: null, enrolledAt: at, lastSeenAt: at, lastFullScanAt: at,
  latestCollection: { ...scan, ...patch } } as Device);
function show(device: Device) {
  render(<I18nProvider initial="en"><AgentContact device={device} policy={{}} /></I18nProvider>);
}
afterEach(cleanup);

it('reports a full older scan separately from support for today’s policy, without borrowing the installed version', () => {
  const device = pc({});
  show(device);
  expect(screen.getByText('25 of 25 checks reported')).toBeTruthy();
  expect(screen.getByText(/Agent version · unknown version/)).toBeTruthy();
  expect(screen.queryByText(/0\.3\.13/)).toBeNull();
  expect(screen.getByText(/current policy is 7/)).toBeTruthy();
  expect(screen.queryByText(/The agent reported every check/)).toBeNull();
  expect(agentIssues(device, now)).toEqual(['compatibility']);
  expect(versionState(device, now)).toBe('limited');
  expect(collectionSearch(device, id => id)).toContain('WIN-026');
});

it('does not recommend a retry for a confirmed capability gap or count the missing checks as errors', () => {
  const missingChecks = ['WIN-026', 'WIN-027'];
  const device = pc({ policyVersion: 7, expected: 27, matchesRequest: true, missingChecks, unsupportedChecks: missingChecks });
  show({ ...device, lastFullScanAt: null });
  expect(screen.getByText('no full collection yet')).toBeTruthy();
  expect(screen.queryByText('No data received')).toBeNull();
  expect(screen.getByText('25 of 27 checks reported')).toBeTruthy();
  expect(screen.getByText(/The agent reported every check/)).toBeTruthy();
  expect(screen.getByText(/Repeating the scan cannot/)).toBeTruthy();
  expect(screen.queryByText(/Without data/)).toBeNull();
  expect(screen.getAllByText(/WIN-026/)).toHaveLength(1);
});

it('flags a missing observation with unknown support separately from errors and includes non-timeout failures in the queue', () => {
  const device = pc({ reported: 24, missingChecks: ['WIN-009'], unsupportedChecks: null, capabilitiesAt: null, errors: [failure] });
  show(device);
  expect(agentIssues(device, now)).toEqual(['incomplete', 'collectors']);
  expect(collectionSearch(device, id => id)).toContain('WIN-012');
  expect(screen.getByText('Partial scan')).toBeTruthy();
  expect(screen.getByText(/1 of 17/)).toBeTruthy();
  expect(screen.getByText(/next scheduled scan/)).toBeTruthy();
  expect(screen.queryByText(/agent update/)).toBeNull();
});

it('a complete scan with an unreadable Time Machine file does not establish a permissions problem', () => {
  const device = pc({ policyVersion: 7, unsupportedChecks: [], errors: [{ ...failure, checkId: 'MAC-013',
    reasons: ['permission_denied'], lastCollectedAt: null, attempts: 1 }] });
  show({ ...device, platform: 'macos' });
  expect(screen.getByText('Scan with missing data')).toBeTruthy();
  expect(screen.getByText(/Backup status is unknown/)).toBeTruthy();
  expect(screen.queryByText(/Access denied/)).toBeNull();
  expect(agentIssues(device, now)).toEqual(['collectors']);
});

it('gives specific guidance on repeated failures, timeouts, rights and unsupported sources', () => {
  const repeated = { ...failure, consecutiveFailures: 3, failures: 3 };
  expect(collectionAdvice(repeated)).toBe('repeated');
  expect(collectionAdvice({ ...repeated, reasons: ['collector_timeout'] })).toBe('timeout');
  expect(collectionAdvice({ ...repeated, reasons: ['permission_denied'] })).toBe('permission');
  expect(collectionAdvice({ ...repeated, reasons: ['unsupported'] })).toBe('unsupported');
});
