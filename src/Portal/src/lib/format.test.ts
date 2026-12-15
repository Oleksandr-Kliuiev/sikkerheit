import { expect, it } from 'vitest';
import { translate } from '../i18n/i18n';
import { dot, dotted, formatDate, formatDateTime, formatMeasure, typeset, unbroken } from './format';

it('keeps a date, its time and its year on one line in every language', () => {
  for (const locale of ['nb-NO', 'nn-NO', 'en-GB']) {
    const texts = [formatDateTime('2026-12-14T08:59:00Z', locale), formatDate('2026-12-14T08:59:00Z', locale)];
    for (const text of texts) {
      expect(text, locale).toContain('2026');
      expect(text, locale).not.toContain(' ');
      expect(text, locale).toContain('\u00a0');
    }
  }
  expect(formatDateTime(null, 'nb-NO')).toBe('—');
});

it('keeps the second day of a range beside its dash', () => {
  expect(unbroken('7. des. 2026 – 13. des. 2026')).toBe('7.\u00a0des.\u00a02026\u00a0–\u2060\u00a013.\u00a0des.\u00a02026');
});

it('keeps the mark between two facts beside the words before it', () => {
  expect(dotted('Uke 48 · 23.–29. november · 3 rader')).toBe('Uke 48\u00a0· 23.–29. november\u00a0· 3 rader');
  expect(dotted(`Uke 48${dot}3 rader`)).toBe('Uke 48\u00a0· 3 rader');
  expect(dotted('Entra ID › Brukere › Roller')).toBe('Entra ID\u00a0› Brukere\u00a0› Roller');
  expect(dotted('WIN-010 — Aktiv → Av')).toBe('WIN-010\u00a0— Aktiv\u00a0→ Av');
});

it('keeps a unit beside its number, in the words of the dictionary and in a measured value', () => {
  expect(typeset('Vi varsler fra 25 % eller 512 MiB · to målinger')).toBe('Vi varsler fra 25\u00a0% eller 512\u00a0MiB\u00a0· to målinger');
  expect(typeset('{days} dager, {size} GB')).toBe('{days} dager, {size}\u00a0GB');
  expect(typeset('Krav ≥ 16, hvert {count} min eller 5 stasjoner')).toBe('Krav\u00a0≥\u00a016, hvert {count}\u00a0min eller 5 stasjoner');
  expect(typeset('Oppbevaring · 7 dager · Policy v{version}')).toBe('Oppbevaring\u00a0· 7 dager\u00a0· Policy\u00a0v{version}');
  expect(formatMeasure(0.4, '%', 'nb-NO')).toMatch(/^0,4\s%$/);
  expect(formatMeasure(0.4, '%', 'en-GB')).toBe('0.4%');
  expect(formatMeasure(64, 'MiB', 'nb-NO')).toBe('64\u00a0MiB');
});

it('keeps a date in words whole', () => {
  expect(typeset('Støtten sluttet 14. oktober 2025 for 22H2')).toBe('Støtten sluttet 14.\u00a0oktober\u00a02025 for 22H2');
  expect(typeset('Support ended on 14 October 2025.')).toBe('Support ended on 14\u00a0October\u00a02025.');
});

it('keeps a count beside its label, and lets a longer value go to the next line', () => {
  expect(translate('nb', 'queue.count', { count: 4, points: 3, customers: 2 })).toMatch(/:\u00a04.*:\u00a03.*:\u00a02/);
  expect(translate('nb', 'devices.reportedName', { name: 'KONTOR-01' })).toContain(': KONTOR-01');
});
