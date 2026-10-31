import { expect, it } from 'vitest';
import type { PolicyConfiguration } from '../api/types';
import defaults from './policy-defaults.g.json';
import { extractTemplateContent, mergeTemplateContent, templateCheckIds } from './shared-policy-templates';
import en from '../i18n/en.json';
import nb from '../i18n/nb.json';
import nn from '../i18n/nn.json';

const ids = ['TLS-001', 'TLS-002', 'TLS-003', 'TLS-004', 'TLS-005', 'SSH-001', 'WEB-001', 'WEB-002', 'WEB-003'] as const;

it('keeps service checks optional and inactive while exposing the complete portable external scope', () => {
  const legacy = structuredClone(defaults) as PolicyConfiguration;
  for (const id of ids) delete legacy.checks[id];
  const original = structuredClone(legacy);
  const content = extractTemplateContent(legacy, 'external');
  if (content.scope !== 'external') throw new Error('scope');
  expect(templateCheckIds('external')).toEqual(expect.arrayContaining([...ids]));
  expect(content.activeCheckIds).toEqual([]);
  for (const id of ids) expect(content.checks[id]!.assessmentMode).toBe('informational');
  expect(legacy).toEqual(original);
  content.checks['TLS-003']!.parameters.minimumValidityDays = 30;
  content.checks['TLS-003']!.assessmentMode = 'assessed';
  content.activeCheckIds = ['TLS-003'];
  const next = mergeTemplateContent(legacy, content);
  expect(next.activeCheckIds.filter(id => ids.includes(id as typeof ids[number]))).toEqual(['TLS-003']);
  expect(next.checks['TLS-003']!.parameters.minimumValidityDays).toBe(30);
  expect(next.m365).toEqual(original.m365);
  expect(next.checks['WIN-025']).toEqual(original.checks['WIN-025']);
});

it('has readable titles, service identity and positive-only guidance in all three languages', () => {
  for (const labels of [en, nb, nn]) {
    const t = labels as Record<string, string>;
    for (const id of ids) expect(t[`check.${id}`]).toBeTruthy();
    for (const key of ['subject.service', 'service.help', 'service.verify', 'policy.param.minimumValidityDays']) {
      expect(t[key]).toBeTruthy();
      expect(t[key]).not.toBe(key);
    }
  }
});
