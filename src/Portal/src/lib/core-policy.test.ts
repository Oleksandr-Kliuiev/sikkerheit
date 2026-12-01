import { expect, it } from 'vitest';
import type { PolicyConfiguration } from '../api/types';
import { activateCheck, coreAreas, coreControls, deactivateCheck, isActive, isCore, needsReason, validReason } from './core-policy';
import defaults from './policy-defaults.g.json';

const policy = () => structuredClone(defaults) as PolicyConfiguration;

it('knows the core from the generated catalog', () => {
  expect(coreAreas).toEqual(['accounts', 'pcs', 'data', 'visibility']);
  expect(coreControls).toHaveLength(18);
  expect(isCore('MAC-002')).toBe(true);
  expect(needsReason('WIN-009')).toBe(true);
  expect(needsReason('WIN-015')).toBe(false);
  expect(needsReason('LIN-010')).toBe(false);
  expect(needsReason('WIN-002')).toBe(false);
});

it('turns on the data a check depends on and off again what no longer has a use', () => {
  const draft = policy();
  draft.activeCheckIds = ['WIN-011'] as PolicyConfiguration['activeCheckIds'];
  activateCheck(draft, 'WIN-016');
  expect(draft.activeCheckIds).toContain('WIN-015');
  activateCheck(draft, 'LIN-002', 'Linux-server');
  expect(draft.activeCheckIds).toContain('LIN-010');
  expect(draft.checks['LIN-002']!.enabledReason).toBe('Linux-server');
  expect(draft.checks['LIN-010']!.enabledReason).toBeUndefined();
  deactivateCheck(draft, 'LIN-002');
  expect(draft.activeCheckIds).not.toContain('LIN-010');
  expect(draft.checks['LIN-002']!.enabledReason).toBeUndefined();
});

it('treats a server check as on while the policy has an entry for it', () => {
  const draft = policy();
  delete (draft.checks as Partial<typeof draft.checks>)['SYS-011'];
  expect(isActive(draft, 'SYS-011')).toBe(false);
  activateCheck(draft, 'SYS-011', 'Egen domenekontroller');
  expect(isActive(draft, 'SYS-011')).toBe(true);
  expect(draft.activeCheckIds).not.toContain('SYS-011');
  deactivateCheck(draft, 'SYS-011');
  expect(draft.checks['SYS-011']).toBeUndefined();
});

it('accepts a short plain reason only', () => {
  expect(validReason('Revisjon hos kunden')).toBe(true);
  expect(validReason('   ')).toBe(false);
  expect(validReason('<script>')).toBe(false);
  expect(validReason('x'.repeat(201))).toBe(false);
});
