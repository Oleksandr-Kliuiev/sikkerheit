import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import type { PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { extractTemplateContent, mergeTemplateContent } from '../../lib/shared-policy-templates';
import { TemplateFields } from '../policy-templates/TemplateFields';
import { PolicyReview } from './PolicyReview';

afterEach(cleanup);

it('adds the registration requirement to a legacy draft without replacing protected role identifiers', () => {
  const before = structuredClone(defaults) as PolicyConfiguration;
  delete before.checks['M365-002'].parameters.phishingResistantRegistrationRequired;
  const roles = structuredClone(before.checks['M365-002'].parameters.privilegedRoleTemplateIds);
  const changed = vi.fn();
  render(<I18nProvider initial="en"><TemplateFields configuration={before} scope="m365" only={['M365-002']} onChange={changed} /></I18nProvider>);
  const field = screen.getByRole('checkbox', { name: /Require a registered phishing-resistant method/, hidden: true });
  expect((field as HTMLInputElement).checked).toBe(false);
  fireEvent.click(field);
  const after = changed.mock.calls[0]![0] as PolicyConfiguration;
  expect(after.checks['M365-002'].parameters.phishingResistantRegistrationRequired).toBe(true);
  expect(after.checks['M365-002'].parameters.privilegedRoleTemplateIds).toEqual(roles);
  expect(before.checks['M365-002'].parameters.phishingResistantRegistrationRequired).toBeUndefined();
  const template = extractTemplateContent(after, 'm365');
  const merged = mergeTemplateContent(before, template);
  expect(merged.checks['M365-002'].parameters).toEqual(after.checks['M365-002'].parameters);
});

it('reviews the requirement with a readable label and makes no API call before confirmation', () => {
  const before = structuredClone(defaults) as PolicyConfiguration;
  const after = structuredClone(before);
  after.checks['M365-002'].parameters.phishingResistantRegistrationRequired = true;
  const confirm = vi.fn();
  render(<I18nProvider initial="en"><PolicyReview before={before} after={after} pending={false} error={null}
    onClose={() => undefined} onConfirm={confirm} /></I18nProvider>);
  expect(screen.getByText(/Require a registered phishing-resistant method/)).toBeTruthy();
  expect(screen.queryByText(/policy\.param\.phishingResistantRegistrationRequired/)).toBeNull();
  expect(confirm).not.toHaveBeenCalled();
});
