import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import type { PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { extractTemplateContent, mergeTemplateContent } from '../../lib/shared-policy-templates';
import { TemplateFields } from './TemplateFields';

afterEach(cleanup);

it('enables the Linux inventory sentinel while preserving other platforms', () => {
  const before = structuredClone(defaults) as PolicyConfiguration;
  const changed = vi.fn();
  render(<I18nProvider initial="en"><TemplateFields configuration={before} scope="linux" only={['LIN-003']}
    onChange={changed} /></I18nProvider>);
  expect([...(screen.getByLabelText('Mode') as HTMLSelectElement).options].map(o => o.value)).toEqual(['informational']);
  fireEvent.click(screen.getByRole('checkbox', { name: /^Active: /, hidden: true }));
  const after = changed.mock.calls[0]![0] as PolicyConfiguration;
  expect(after.activeCheckIds).toContain('LIN-003');
  expect(after.activeCheckIds).toContain('LIN-010');
  expect(after.checks['WIN-003']).toEqual(before.checks['WIN-003']);
  expect(after.checks['M365-002']).toEqual(before.checks['M365-002']);
});

it('adds lock thresholds to a legacy macOS draft while preserving MFA and its original checks', () => {
  const before = structuredClone(defaults) as PolicyConfiguration;
  Reflect.deleteProperty(before.checks, 'MAC-009'); Reflect.deleteProperty(before.checks, 'MAC-010');
  before.activeCheckIds = before.activeCheckIds.filter(id => !['MAC-009', 'MAC-010'].includes(id));
  before.checks['M365-002'].parameters.phishingResistantRegistrationRequired = true;
  const changed = vi.fn();
  render(<I18nProvider initial="en"><TemplateFields configuration={before} scope="macos" only={['MAC-009']}
    onChange={changed} /></I18nProvider>);
  const field = screen.getByLabelText('Longest idle time before a password is required (seconds)') as HTMLInputElement;
  expect(field.value).toBe('900');
  expect(field.min).toBe('1');
  fireEvent.change(field, { target: { value: '600' } });
  const after = changed.mock.calls[0]![0] as PolicyConfiguration;
  expect(after.checks['MAC-009']?.parameters.maxLockSeconds).toBe(600);
  expect(after.checks['M365-002']).toEqual(before.checks['M365-002']);
  expect(after.activeCheckIds).toEqual(before.activeCheckIds);
  expect(before.checks['MAC-009']).toBeUndefined();
  const merged = mergeTemplateContent(before, extractTemplateContent(after, 'macos'));
  expect(merged.checks['MAC-009']?.parameters.maxLockSeconds).toBe(600);
  expect(merged.checks['M365-002']).toEqual(before.checks['M365-002']);
});

it('keeps XProtect informational and requires the macOS coverage sentinel when enabling it', () => {
  const before = structuredClone(defaults) as PolicyConfiguration;
  before.activeCheckIds = before.activeCheckIds.filter(id => !id.startsWith('MAC-'));
  const changed = vi.fn();
  render(<I18nProvider initial="en"><TemplateFields configuration={before} scope="macos" only={['MAC-010']}
    onChange={changed} /></I18nProvider>);
  const mode = screen.getByLabelText('Mode') as HTMLSelectElement;
  expect([...mode.options].map(option => option.value)).toEqual(['informational']);
  fireEvent.click(screen.getByRole('checkbox', { name: /^Active: /, hidden: true }));
  const after = changed.mock.calls[0]![0] as PolicyConfiguration;
  expect(after.activeCheckIds).toContain('MAC-010');
  expect(after.activeCheckIds).toContain('MAC-008');
});
