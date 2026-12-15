import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import schema from '../../../../../development-package/specs/openapi.json';
import type { PolicyConfiguration } from '../../api/types';
import { dictionaries, I18nProvider, languages } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { PolicyChangesTable, policyFieldKey } from './PolicyReview';

afterEach(cleanup);

type Node = { $ref?: string; type?: string | string[]; properties?: Record<string, Node>; patternProperties?: Record<string, Node>;
  allOf?: Node[]; anyOf?: Node[]; oneOf?: Node[]; then?: Node; else?: Node };
const schemas = schema.components.schemas as unknown as Record<string, Node>;
const resolve = (node: Node): Node => (node.$ref ? resolve(schemas[node.$ref.split('/').at(-1)!]!) : node);

/** Every field a policy change can point at: the review compares objects field by field, lists and values as a whole. */
function leaves(node: Node, found = new Set<string>(), depth = 0): Set<string> {
  const current = resolve(node);
  if (depth > 20) return found;
  for (const part of [...(current.allOf ?? []), ...(current.anyOf ?? []), ...(current.oneOf ?? []), current.then, current.else])
    if (part) leaves(part, found, depth + 1);
  for (const inner of Object.values(current.patternProperties ?? {})) leaves(inner, found, depth + 1);
  for (const [name, inner] of Object.entries(current.properties ?? {})) {
    const resolved = resolve(inner);
    const object = resolved.type === 'object' || (resolved.type === undefined && resolved.properties !== undefined);
    // The software catalog is reviewed as one snapshot (policyChanges), not field by field.
    if (object && name !== 'catalog') leaves(resolved, found, depth + 1);
    else found.add(name);
  }
  return found;
}

const before = {
  activeCheckIds: ['SYS-010', 'WIN-005', 'SYS-005', 'MAC-009'], agent: {}, m365: { excludedUserIds: [] },
  checks: {
    'SYS-010': { parameters: { rules: [] } },
    'WIN-005': { parameters: { requiredProfiles: ['domain'] } },
    'SYS-005': { parameters: { declaredWorkloads: [] } },
    'MAC-009': { parameters: { maxLockSeconds: 600 } },
  },
} as unknown as PolicyConfiguration;
const after = {
  ...before,
  checks: {
    'SYS-010': { parameters: { rules: [{ name: 'TeamViewer', publisher: 'TeamViewer Germany GmbH', severity: 'critical' }, { name: 'uTorrent', publisher: null, severity: 'warning' }] } },
    'WIN-005': { parameters: { requiredProfiles: ['domain', 'private', 'public'] } },
    'SYS-005': { parameters: { declaredWorkloads: [{ id: 'nas-01', retentionDays: 30, immutable: true }] } },
    'MAC-009': { parameters: { maxLockSeconds: 300 } },
  },
} as unknown as PolicyConfiguration;

it('shows when a reviewed catalog was published in the portal language, not as an ISO timestamp', () => {
  const before = structuredClone(defaults) as PolicyConfiguration;
  const after = structuredClone(before);
  const publishedAt = '2026-10-20T12:00:00Z';
  after.checks['WIN-016']!.parameters.catalog = { revision: 'reviewed', publishedAt, products: [] };
  render(<I18nProvider initial="nb"><PolicyChangesTable before={before} after={after} /></I18nProvider>);
  // The hour and day follow the browser's time zone; the shape is the bokmål short date and time.
  expect(screen.getByText(/^Versjon reviewed; 0 produkter; publisert \d{2}\.\d{2}\.2026, \d{2}:\d{2}$/)).toBeTruthy();
  expect(document.body.textContent).not.toContain(publishedAt);
});

describe('policy review', () => {
  it('finds the policy fields in the contract', () => {
    const fields = leaves(schemas.PolicyConfiguration!);
    expect(fields).toContain('rules');
    expect(fields).toContain('maxLockSeconds');
    expect(fields).toContain('catalog');
    expect(fields).not.toContain('checks');
  });

  it.each(languages)('names every policy field of the contract in %s', (language) => {
    const missing = [...leaves(schemas.PolicyConfiguration!)].filter((name) => !(policyFieldKey(name) in dictionaries[language]));
    expect(missing).toEqual([]);
  });

  it('writes lists of rules, profiles and backups in words', () => {
    render(<I18nProvider initial="nb"><PolicyChangesTable before={before} after={after} /></I18nProvider>);
    const text = (document.body.textContent ?? '').replaceAll('\u00a0', ' ');
    expect(text).not.toContain('[object Object]');
    expect(text).not.toMatch(/policy\.(param|profile)\./);
    expect(text).toContain('Navn inneholder «TeamViewer», utgiver inneholder «TeamViewer Germany GmbH» – alvorlighet: Kritisk');
    expect(text).toContain('Navn inneholder «uTorrent», hvilken som helst utgiver – alvorlighet: Advarsel');
    expect(text).toContain('Domene, Privat, Offentlig');
    expect(text).toContain('nas-01: oppbevaring 30 dager, uforanderlig kopi: ja');
    expect(text).toContain('Lengste tid uten aktivitet før passord kreves (sekunder)');
  });
});
