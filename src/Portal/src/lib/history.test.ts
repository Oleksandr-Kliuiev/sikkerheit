import { describe, expect, it } from 'vitest';
import schema from '../../../../development-package/specs/openapi.json';
import { dictionaries, languages, translate } from '../i18n/i18n';
import { historyText } from './history';

type Rule = { if?: { properties?: { eventType?: { const?: string } } }; then?: { properties?: { cause?: { enum?: string[] } } } };

/** Every eventType × cause pair the contract allows, read from FindingEvent.allOf. */
const pairs = (schema.components.schemas.FindingEvent.allOf as Rule[]).flatMap((rule) => {
  const type = rule.if?.properties?.eventType?.const;
  return type ? (rule.then?.properties?.cause?.enum ?? []).map((cause) => [type, cause] as const) : [];
});
const reasons = (schema.components.schemas.Assessment.properties.reasonCode.enum as (string | null)[]).filter((code): code is string => code !== null);

describe('plain history and reasons', () => {
  it('reads the allowed pairs and reasons from the contract', () => {
    expect(pairs.length).toBeGreaterThanOrEqual(16);
    expect(reasons.length).toBeGreaterThanOrEqual(17);
  });

  it.each(languages)('has a sentence for every history pair in %s', (language) => {
    for (const [type, cause] of pairs) expect(dictionaries[language], `${type}.${cause}`).toHaveProperty(`history.${type}.${cause}`);
  });

  it.each(languages)('explains every reason in %s', (language) => {
    for (const code of reasons) {
      expect(dictionaries[language], code).toHaveProperty(`reason.${code}`);
      expect(dictionaries[language], code).toHaveProperty(`reasonHelp.${code}`);
    }
  });

  it('writes a fixed finding as a sentence and keeps the short form for an unexpected pair', () => {
    const t = (key: string, values?: Record<string, string | number>) => translate('nb', key, values);
    expect(historyText('resolved', 'source_change', t)).toBe('Verifisert løst: ny innsamling viser at problemet er borte');
    // Who set which work state, and a reopened finding's work in words instead of an arrow.
    expect(historyText('workflow_changed', 'manual_action', t, { state: 'risk_accepted', actor: 'Kari Nordmann' }))
      .toBe(`Arbeid satt til «${t('workflow.risk_accepted')}» av Kari Nordmann`);
    expect(historyText('workflow_changed', 'manual_action', t, { state: 'in_progress' })).toContain('av en ansatt');
    expect(historyText('reopened', 'source_change', t, { state: 'new' })).toBe(`Gjenåpnet: problemet kom tilbake ved ny innsamling (arbeid: «${t('workflow.new')}»)`);
    expect(historyText('resolved', 'unknown_cause', t)).toBe('Løst (cause.unknown_cause)');
  });
});
