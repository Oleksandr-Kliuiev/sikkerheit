import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import type { PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { PolicyChangesTable } from './PolicyReview';

afterEach(cleanup);

it('shows only enabled and disabled check names when activation changes, while preserving the exact proposal', () => {
  const before = structuredClone(defaults) as PolicyConfiguration, after = structuredClone(before);
  after.activeCheckIds = [...after.activeCheckIds.filter(id => id !== 'WIN-005'), 'TLS-003'];
  after.checks['TLS-003']!.parameters.minimumValidityDays = 30;
  const originalBefore = structuredClone(before), originalAfter = structuredClone(after);
  render(<I18nProvider initial="en"><PolicyChangesTable before={before} after={after} /></I18nProvider>);
  expect(screen.getByText('Disabled: Firewall (WIN-005)')).toBeTruthy();
  expect(screen.getByText('Enabled: Service certificate expiry (TLS-003)')).toBeTruthy();
  expect(screen.queryByText(/M365-001/)).toBeNull();
  expect(screen.getByText('Minimum remaining certificate validity, days', { exact: false })).toBeTruthy();
  expect(before).toEqual(originalBefore); expect(after).toEqual(originalAfter);
});

it('shows a server check being turned on as one row, with its reason', () => {
  const before = structuredClone(defaults) as PolicyConfiguration, after = structuredClone(before);
  delete (before.checks as Partial<typeof before.checks>)['SYS-009'];
  after.checks['SYS-009']!.enabledReason = 'Kilde er på plass';
  render(<I18nProvider initial="en"><PolicyChangesTable before={before} after={after} /></I18nProvider>);
  expect(screen.getByRole('rowheader', { name: 'SPF, DKIM and DMARC (SYS-009) — Active' })).toBeTruthy();
  expect(screen.getAllByRole('row')).toHaveLength(2);
});
