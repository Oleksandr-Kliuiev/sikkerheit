import { expect, it } from 'vitest';
import type { Assessment, Finding } from '../api/types';
import { translate } from '../i18n/i18n';
import type { FactInput } from './finding-facts';
import { guidanceFor } from './finding-guidance';

function input(checkId: Finding['checkId'], evidence: object, parameters: Record<string, unknown>): FactInput {
  const finding = { id: 'one', checkId, recommendation: '', subject: { displayName: 'Desk 1' } } as Finding;
  return { findings: [finding], parameters, subject: f => f.subject.displayName!, locale: 'en',
    assessments: new Map([[finding.id, { result: 'fail', evidence } as Assessment]]),
    t: (key, values) => translate('en', key, values) };
}

it('names every measured Defender violation, including the exact required ASR rule', () => {
  const data = input('WIN-017', { cloudProtection: true, tamperProtected: false, puaProtection: false,
    blockAtFirstSeen: false, exclusionCount: 5, asrRules: [{ id: 'r1', action: 'block' }, { id: 'r2', action: 'audit' }] },
  { requireCloudProtection: true, requireTamperProtection: true, requirePuaProtection: false,
    requireBlockAtFirstSeen: true, maxExclusions: 2, requiredAsrRuleIds: ['r1', 'r2', 'unmeasured'] });
  const help = guidanceFor('WIN-017', data, true);
  expect(help.steps).toHaveLength(4);
  const steps = help.steps.join(' ');
  for (const term of [/tamper/i, /block at first sight/i, /at most 2/i, /r2/]) expect(steps).toMatch(term);
  expect(steps).not.toMatch(/PUA|r1|unmeasured|cloud/i);
});

it('only recommends repairing failed records of their own domain, leaving unknown and informational records alone', () => {
  const data = input('SYS-009', { domains: [
    { name: 'first.example', spf: 'pass', dkim: 'unknown', dmarc: 'fail' },
    { name: 'second.example', spf: 'fail', dkim: 'pass', dmarc: 'pass' },
    { name: 'third.example', spf: 'pass', dkim: 'pass', dmarc: 'pass', mtaSts: 'missing', tlsRpt: 'missing' },
  ] }, {});
  const help = guidanceFor('SYS-009', data, true);
  expect(help.verify).toContain('_dmarc.first.example');
  expect(help.verify).toContain('txt second.example');
  expect(help.steps).toHaveLength(2);
  expect(help.steps[0]).toMatch(/first\.example.*DMARC/);
  expect(help.steps[1]).toMatch(/second\.example.*SPF/);
  expect(help.verify).not.toMatch(/third|selector|example\.no/);
});

it('a guest with a privileged role has its own action even under a strict MFA registration policy', () => {
  const data = input('M365-002', { userType: 'Guest' }, { phishingResistantRegistrationRequired: true });
  const help = guidanceFor('M365-002', data, true, true);
  expect(help.steps).toHaveLength(1);
  expect(help.steps[0]).toMatch(/guest/i);
  expect(help.steps[0]).not.toMatch(/register|authenticator/i);
  expect(help.note).not.toMatch(/phone/i);
});
