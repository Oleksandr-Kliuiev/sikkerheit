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

it('explains the service in steps, answers common questions and lists every word in alphabetical order', () => {
  view();
  expect(screen.getByRole('heading', { level: 1, name: 'Hjelp og ordliste' })).toBeTruthy();
  const steps = within(screen.getByRole('region', { name: 'Slik fungerer Sikkerheit' })).getAllByRole('listitem');
  expect(steps).toHaveLength(6);
  expect(steps[0]!.textContent).toContain('Samle inn.');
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
