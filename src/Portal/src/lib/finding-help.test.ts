import { expect, it } from 'vitest';
import { languages, translate } from '../i18n/i18n';
import { codeParts, findingHelp, helpedChecks } from './finding-help';

it('every check with its own help has risk, a manual check, steps and what closes it in every language', () => {
  for (const language of languages) {
    const t = (key: string, values?: Record<string, string | number>) => translate(language, key, values);
    for (const check of helpedChecks) {
      const help = findingHelp(check, 'Anbefaling', t);
      expect(help.risk, `${check} ${language}`).toBeTruthy();
      expect(help.verify, `${check} ${language}`).toBeTruthy();
      expect(help.steps.length, `${check} ${language}`).toBeGreaterThan(0);
      expect(help.closes, `${check} ${language}`).toBeTruthy();
      expect(codeParts(help.verify!).length, check).toBeGreaterThan(0);
    }
  }
});

it('falls back to the recommendation of the service, never to an empty block', () => {
  const t = (key: string) => translate('nb', key);
  const help = findingHelp('LIN-012', 'Gjør dette.', t);
  expect(help.steps).toEqual(['Gjør dette.']);
  expect(help.verify).toBeNull();
});

it('splits code from text', () => {
  expect(codeParts('Kjør `net accounts` nå.')).toEqual([{ text: 'Kjør ', code: false }, { text: 'net accounts', code: true }, { text: ' nå.', code: false }]);
});
