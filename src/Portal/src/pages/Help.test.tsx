import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, it } from 'vitest';
import { glossaryWords } from '../components/Hint';
import { I18nProvider } from '../i18n/i18n';
import { HelpPage } from './Help';
import { unreadable } from '../lib/readable-text';

afterEach(cleanup);

function view(entry = '/help') {
  render(<I18nProvider initial="nb"><MemoryRouter initialEntries={[entry]}><HelpPage /></MemoryRouter></I18nProvider>);
}

it('says what is checked, from where, how often and what the answers mean, then the questions and every word in order', () => {
  view();
  expect(screen.getByRole('heading', { level: 1, name: 'Slik fungerer Sikkerheit' })).toBeTruthy();
  // The four areas of the standard, each with its checks by name.
  const areas = within(screen.getByRole('region', { name: '1. Hva vi sjekker' })).getAllByRole('article');
  expect(areas).toHaveLength(4);
  expect(areas.every((area) => within(area).getAllByRole('listitem').length > 0)).toBe(true);
  expect(within(screen.getByRole('region', { name: '2. Hvordan vi vet det' })).getAllByRole('article')).toHaveLength(4);
  const often = within(screen.getByRole('region', { name: '3. Hvor ofte' })).getAllByRole('definition');
  expect(often[0]!.textContent).toContain('Minst hver 4. time');
  expect(within(screen.getByRole('region', { name: '4. Hva svarene betyr' })).getByText('Ukjent')).toBeTruthy();
  const questions = within(screen.getByRole('region', { name: 'Vanlige spørsmål' })).getAllByRole('group');
  expect(questions).toHaveLength(8);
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
