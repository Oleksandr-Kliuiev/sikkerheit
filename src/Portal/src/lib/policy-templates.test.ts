import { expect, it } from 'vitest';
import type { PolicyConfiguration } from '../api/types';
import defaults from './policy-defaults.g.json';
import { applyPolicyTemplate } from './policy-templates';
import { policyChanges } from './policy-changes';

function customer() {
  const result = structuredClone(defaults) as PolicyConfiguration;
  result.m365.excludedUserIds = ['11111111-1111-4111-8111-111111111111'];
  result.m365.collectionHourLocal = 15;
  result.agent.scanIntervalHours = 48;
  result.checks['M365-002'].parameters.privilegedRoleTemplateIds = ['22222222-2222-4222-8222-222222222222'];
  result.checks['M365-006'].parameters.allowedPermissionGrantPolicies = ['CustomPolicy'];
  result.checks['WIN-010'].parameters.expectedTenantId = '33333333-3333-4333-8333-333333333333';
  result.checks['WIN-003'].parameters = { defenderApproved: false, approvedProviders: ['Customer AV'] };
  result.checks['WIN-005'].parameters.approvedFirewallProviders = ['Customer firewall'];
  result.checks['WIN-008'].parameters.allowedSids = ['S-1-5-21-1-2-3-1001'];
  result.checks['WIN-008'].parameters.allowedDomainRids = [513];
  result.checks['WIN-002'].notApplicableEditionIds = ['Core'];
  return result;
}

it('adds the twelve Linux checks to a legacy policy without changing existing platforms or schedules', () => {
  const before = customer();
  for (const id of Object.keys(before.checks).filter(id => id.startsWith('LIN-'))) delete before.checks[id as keyof typeof before.checks];
  const after = applyPolicyTemplate(before, 'linux-baseline');
  expect(after.activeCheckIds.filter(id => id.startsWith('LIN-'))).toHaveLength(12);
  expect(after.checks['LIN-003']?.assessmentMode).toBe('informational');
  expect(after.checks['LIN-002']?.parameters.required).toBe(true);
  expect(after.checks['WIN-003']).toEqual(before.checks['WIN-003']);
  expect(after.checks['M365-002']).toEqual(before.checks['M365-002']);
  expect(after.agent).toEqual(before.agent);
  expect(before.checks['LIN-010']).toBeUndefined();
  expect(applyPolicyTemplate(after, 'linux-baseline')).toEqual(after);
});

it('scopes the M365 preset and preserves customer inputs, schedules and deferred checks without mutating the draft', () => {
  const draft = customer();
  const snapshot = structuredClone(draft);
  draft.checks['M365-003'].assessmentMode = 'informational';
  draft.checks['M365-003'].parameters.deviceAlternativeAccepted = true;
  const result = applyPolicyTemplate(draft, 'm365-stronger-mfa');
  expect(result.m365).toEqual(snapshot.m365);
  expect(result.agent).toEqual(snapshot.agent);
  expect(result.checks['WIN-003']).toEqual(snapshot.checks['WIN-003']);
  expect(result.checks['M365-002'].parameters).toEqual(snapshot.checks['M365-002'].parameters);
  expect(result.checks['M365-006'].parameters).toEqual(snapshot.checks['M365-006'].parameters);
  expect(result.checks['M365-007']).toEqual(snapshot.checks['M365-007']);
  expect(result.checks['M365-001'].parameters.phoneMethodsAccepted).toBe(false);
  expect(result.checks['M365-003'].parameters.deviceAlternativeAccepted).toBe(false);
  expect(result.checks['M365-003'].assessmentMode).toBe('assessed');
  expect(draft.checks['M365-003'].parameters.deviceAlternativeAccepted).toBe(true);
});

it('restores baseline phone behavior and activates only checks in the template scope', () => {
  const draft = customer();
  draft.activeCheckIds = ['WIN-011'];
  draft.checks['M365-001'].parameters.phoneMethodsAccepted = false;
  const result = applyPolicyTemplate(draft, 'm365-baseline');
  expect(result.checks['M365-001'].parameters.phoneMethodsAccepted).toBe(true);
  expect(result.activeCheckIds).toEqual(['WIN-011', 'M365-001', 'M365-002', 'M365-003', 'M365-004', 'M365-005', 'M365-006']);
});

it('preserves Windows tenant binding, trusted providers, exceptions and server configuration', () => {
  const draft = customer();
  draft.activeCheckIds = ['WIN-011'];
  const result = applyPolicyTemplate(draft, 'windows-baseline');
  for (const key of ['WIN-003', 'WIN-005', 'WIN-008', 'WIN-010', 'M365-001', 'SYS-003'] as const) {
    expect(result.checks[key].parameters).toEqual(draft.checks[key].parameters);
  }
  expect(result.checks['WIN-002'].notApplicableEditionIds).toEqual(['Core']);
  expect(result.activeCheckIds).toContain('WIN-003');
  expect(result.activeCheckIds).toContain('WIN-004');
  expect(result.activeCheckIds).not.toContain('WIN-010');
  expect(result.m365).toEqual(draft.m365);
  expect(result.agent).toEqual(draft.agent);
  expect(applyPolicyTemplate(result, 'windows-baseline')).toEqual(result);
});

it('adds a Mac baseline to an older policy without changing Windows or schedules', () => {
  const old = customer();
  old.activeCheckIds = old.activeCheckIds.filter(id => !id.startsWith('MAC-'));
  for (const id of Object.keys(old.checks).filter(id => id.startsWith('MAC-'))) delete old.checks[id as keyof typeof old.checks];
  const result = applyPolicyTemplate(old, 'macos-baseline');
  expect(result.activeCheckIds.filter(id => id.startsWith('MAC-'))).toHaveLength(Object.keys(defaults.checks).filter(id => id.startsWith('MAC-')).length);
  expect(result.checks['MAC-002']?.parameters.required).toBe(true);
  expect(result.checks['MAC-008']?.assessmentMode).toBe('informational');
  expect(result.checks['WIN-003']).toEqual(old.checks['WIN-003']);
  expect(result.agent).toEqual(old.agent);
  expect(result.m365).toEqual(old.m365);
  expect(old.checks['MAC-002']).toBeUndefined();
});

it('adds optional Windows extensions to an old draft in informational mode', () => {
  const old = customer();
  const ids = ['WIN-012', 'WIN-013', 'WIN-014'] as const;
  old.activeCheckIds = old.activeCheckIds.filter(id => !ids.includes(id as typeof ids[number]));
  for (const id of ids) delete old.checks[id];
  const result = applyPolicyTemplate(old, 'windows-baseline');
  for (const id of ids) {
    expect(result.activeCheckIds).toContain(id);
    expect(result.checks[id]?.assessmentMode).toBe('informational');
    expect(old.checks[id]).toBeUndefined();
  }
});

it('preserves the customer software catalog and expected device coverage when applying new presets', () => {
  const draft = customer();
  draft.checks['WIN-016']!.parameters.catalog = { revision: 'customer', publishedAt: '2026-10-20T12:00:00Z', products: [] };
  draft.checks['M365-009']!.parameters.expectedEntraDeviceIds = ['11111111-1111-4111-8111-111111111111'];
  const windows = applyPolicyTemplate(draft, 'windows-baseline');
  expect(windows.checks['WIN-016']!.parameters.catalog).toEqual(draft.checks['WIN-016']!.parameters.catalog);
  expect(windows.checks['WIN-023']!.assessmentMode).toBe('informational');
  const cloud = applyPolicyTemplate(draft, 'm365-cloud');
  expect(cloud.checks['M365-009']!.parameters.expectedEntraDeviceIds).toEqual(draft.checks['M365-009']!.parameters.expectedEntraDeviceIds);
  expect(cloud.activeCheckIds).toContain('M365-010');
  expect(cloud.checks['M365-001']).toEqual(draft.checks['M365-001']);
  const changes = policyChanges(customer(), draft).filter(change => change.path.includes('catalog'));
  expect(changes).toHaveLength(1);
  expect(changes[0]!.path.at(-1)).toBe('catalog');
});

it('preserves an existing phishing-resistant registration requirement when applying an M365 preset', () => {
  const current = structuredClone(defaults) as PolicyConfiguration;
  current.checks['M365-002'].parameters.phishingResistantRegistrationRequired = true;
  for (const preset of ['m365-baseline', 'm365-stronger-mfa'] as const) {
    expect(applyPolicyTemplate(current, preset).checks['M365-002'].parameters.phishingResistantRegistrationRequired).toBe(true);
  }
});

it('moves a customer to exactly the core and its data, keeps its settings and turns the rest off', () => {
  const old = customer();
  old.activeCheckIds = [...old.activeCheckIds, 'WIN-001', 'M365-007', 'LIN-002', 'LIN-010'] as PolicyConfiguration['activeCheckIds'];
  old.checks['WIN-001'].enabledReason = 'Lite plass';
  old.checks['SYS-009'] = structuredClone(defaults.checks['SYS-009']) as NonNullable<PolicyConfiguration['checks']['SYS-009']>;
  old.checks['WIN-004'].parameters.warnDays = 5;
  delete (old.checks as Partial<typeof old.checks>)['SYS-005'];
  delete (old.checks as Partial<typeof old.checks>)['MAC-002'];
  const result = applyPolicyTemplate(old, 'core');
  expect([...result.activeCheckIds].sort()).toEqual([...defaults.activeCheckIds].sort());
  expect(result.checks['SYS-009']).toBeUndefined();
  expect(result.checks['SYS-005']).toBeDefined();
  expect(result.checks['MAC-002']).toBeDefined();
  expect(result.checks['WIN-001'].enabledReason).toBeUndefined();
  expect(result.checks['WIN-004'].parameters.warnDays).toBe(5);
  expect(result.m365).toEqual(old.m365);
  expect(result.agent).toEqual(old.agent);
  expect(applyPolicyTemplate(result, 'core')).toEqual(result);
});

it('gives the name of a template as the reason of what it turns on outside the core, and keeps a reason already given', () => {
  const draft = customer();
  draft.activeCheckIds = draft.activeCheckIds.filter((id) => id !== 'WIN-001' && id !== 'WIN-015');
  const result = applyPolicyTemplate(draft, 'windows-baseline', 'Windows-grunnoppsett');
  expect(result.checks['WIN-001'].enabledReason).toBe('Windows-grunnoppsett');
  expect(result.checks['WIN-015']!.enabledReason).toBeUndefined(); // a data check
  expect(result.checks['WIN-002'].enabledReason).toBeUndefined(); // the core
  const again = structuredClone(result);
  again.checks['WIN-001'].enabledReason = 'Avtalt med kunden';
  expect(applyPolicyTemplate(again, 'windows-baseline', 'Windows-grunnoppsett').checks['WIN-001'].enabledReason).toBe('Avtalt med kunden');
});
