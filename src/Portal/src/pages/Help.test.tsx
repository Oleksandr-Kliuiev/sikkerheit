import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, it } from 'vitest';
import { glossaryWords } from '../components/Hint';
import { I18nProvider } from '../i18n/i18n';
import { coreAreas, coreControls, offByDefaultChecks } from '../lib/core-policy';
import { HelpPage } from './Help';
import { unreadable } from '../lib/readable-text';

afterEach(cleanup);

function view(entry = '/help') {
  render(<I18nProvider initial="nb"><MemoryRouter initialEntries={[entry]}><HelpPage /></MemoryRouter></I18nProvider>);
}

it('says what is checked, from where, how often and what the answers mean, then the questions and every word in order', () => {
  view();
  expect(screen.getByRole('heading', { level: 1, name: 'Slik fungerer Sikkerheit' })).toBeTruthy();
  // The four areas of the standard with their 18 controls, and the additional checks after them.
  const what = within(screen.getByRole('region', { name: '1. Hva vi sjekker' }));
  expect(what.getAllByRole('heading', { level: 3 }).map((heading) => heading.textContent))
    .toEqual(['Kontoer og pålogging', 'PC-er', 'Sikkerhetskopi', 'Synlighet', 'Tilleggskontroller']);
  expect(what.getAllByRole('article')).toHaveLength(18);
  expect(within(screen.getByRole('region', { name: '2. Hvordan vi vet det' })).getAllByRole('article')).toHaveLength(4);
  const often = within(screen.getByRole('region', { name: '3. Hvor ofte' })).getAllByRole('definition');
  expect(often[0]!.textContent).toContain('Minst hver 4. time');
  expect(within(screen.getByRole('region', { name: '4. Hva svarene betyr' })).getByText('Ukjent')).toBeTruthy();
  const questions = within(screen.getByRole('region', { name: 'Vanlige spørsmål' })).getAllByRole('group');
  expect(questions).toHaveLength(7);
  const words = within(screen.getByRole('region', { name: 'Ordliste' })).getAllByRole('term').map((term) => term.textContent ?? '');
  expect(words).toHaveLength(glossaryWords.length);
  expect(words).toEqual([...words].sort((a, b) => a.localeCompare(b, 'nb-NO')));
  // No dictionary keys, ids, contract codes or empty values in what the reader sees.
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('opens on the word a dotted word linked to', () => {
  view('/help#ord-undertrykt');
  const entry = document.getElementById('ord-undertrykt')!;
  expect(document.activeElement).toBe(entry);
  expect(entry.textContent).toContain('Problemet stemmer ikke eller gjelder ikke for denne kunden.');
});

it('explains each of the 18 controls and what its answers mean', () => {
  view();
  expect(coreAreas).toHaveLength(4);
  expect(coreControls).toHaveLength(18);
  expect(coreControls.flatMap((control) => control.checks)).toHaveLength(21);
  const disk = screen.getByRole('heading', { level: 4, name: 'Diskkryptering' }).closest('article')!;
  for (const label of ['I orden', 'Problem', 'Ukjent', 'Slik retter du', 'Slik bekrefter vi']) expect(within(disk as HTMLElement).getByText(label)).toBeTruthy();
  expect(disk.textContent).toContain('BitLocker på systemdisken (WIN-002), FileVault (MAC-002)');
});

it('names every additional check and where its answer comes from, on for every customer', () => {
  view();
  const extra = within(screen.getByRole('region', { name: 'Tilleggskontroller' }));
  expect(extra.getAllByRole('row')).toHaveLength(12);
  const table = extra.getByRole('table').textContent ?? '';
  expect(offByDefaultChecks).toHaveLength(60);
  expect(offByDefaultChecks.filter((id) => !table.includes(`(${id})`))).toEqual([]);
  expect(extra.getByRole('rowheader', { name: 'Active Directory' }).closest('tr')!.textContent).toContain('egen domenekontroller og den sender data');
  // Standard policy (2026-11-30): nothing is turned on per customer, so no row says when to turn it on.
  expect(table).not.toMatch(/slås på|avtales/i);
});
