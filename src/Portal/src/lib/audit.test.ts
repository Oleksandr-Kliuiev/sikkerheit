import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { dictionaries, languages, translate } from '../i18n/i18n';
import { auditActionText, auditTargetText, shortId } from './audit';

function sources(directory: string): string[] {
  return readdirSync(directory).flatMap((name) => {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) return name === 'bin' || name === 'obj' || name === 'wwwroot' ? [] : sources(path);
    return name.endsWith('.cs') ? [path] : [];
  });
}

/** Every action and target the service writes to the activity log, read from its sources. */
const actions = new Set<string>();
const targets = new Set<string>();
for (const file of sources('../Sikkerheit.Host')) {
  const text = readFileSync(file, 'utf8');
  for (const call of text.matchAll(/AuditLog\.(?:Staff|System|Device)\(([^;]*)/g)) {
    for (const match of (call[1] ?? '').matchAll(/"([a-z0-9_]+\.[a-z0-9_.]*)"(?:\s*,\s*"([a-z_]+)")?/g)) {
      // «atera.delivery.» + state: the states a delivery can end in.
      const action = match[1]!;
      if (action.endsWith('.')) for (const state of ['created', 'uncertain', 'failed']) actions.add(action + state);
      else actions.add(action);
      if (match[2]) targets.add(match[2]);
    }
  }
  for (const match of text.matchAll(/const string \w*Action\w* = "([a-z0-9_]+\.[a-z0-9_.]+)"/g)) actions.add(match[1]!);
}

describe('activity log in words', () => {
  it('finds the actions and targets in the service sources', () => {
    expect(actions.size).toBeGreaterThan(60);
    expect(actions).toContain('restore.policy_epoch');
    expect(actions).toContain('restore.replay_applied');
    expect(actions).toContain('m365.collection_failed');
    expect(targets).toContain('organization');
  });

  it.each(languages)('names every action, target and outcome in %s', (language) => {
    for (const action of actions) expect(dictionaries[language], action).toHaveProperty(`audit.action.${action}`);
    for (const target of targets) expect(dictionaries[language], target).toHaveProperty(`audit.target.${target}`);
    for (const outcome of ['success', 'denied', 'failed']) expect(dictionaries[language]).toHaveProperty(`audit.outcome.${outcome}`);
  });

  it('returns nothing for an unknown code so the page can show the code itself', () => {
    const t = (key: string) => translate('nb', key);
    expect(auditActionText('restore.policy_epoch', t)).toBe('Policyversjon fornyet etter gjenoppretting');
    expect(auditActionText('brand.new_action', t)).toBeNull();
    expect(auditTargetText('organization', t)).toBe('Kunden');
    expect(auditTargetText('brand_new', t)).toBeNull();
    expect(shortId('6f856bb2-93ec-457c-bb58-783df7d4d921')).toBe('6f856bb2');
    expect(shortId('KONTOR-03')).toBe('KONTOR-03');
  });
});
