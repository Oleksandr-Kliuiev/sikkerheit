import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, it } from 'vitest';
import { I18nProvider } from '../i18n/i18n';
import { unreadable } from '../lib/readable-text';
import { coreAreas, coreControls, offByDefaultChecks } from '../lib/core-policy';
import { ControlsPage } from './Controls';

afterEach(cleanup);

function view() {
  render(<I18nProvider initial="nb"><MemoryRouter><ControlsPage /></MemoryRouter></I18nProvider>);
}

it('shows the 18 controls in four areas and what their answers mean', () => {
  view();
  expect(screen.getByRole('heading', { level: 1, name: 'Kontrollene' })).toBeTruthy();
  expect(coreAreas).toHaveLength(4);
  expect(coreControls).toHaveLength(18);
  expect(coreControls.flatMap((control) => control.checks)).toHaveLength(21);
  expect(screen.getAllByRole('article')).toHaveLength(18);
  const disk = screen.getByRole('heading', { name: 'Diskkryptering' }).closest('article')!;
  for (const label of ['I orden', 'Problem', 'Ukjent', 'Slik retter du', 'Slik bekrefter vi']) expect(within(disk as HTMLElement).getByText(label)).toBeTruthy();
  expect(disk.textContent).toContain('BitLocker på systemdisken (WIN-002), FileVault (MAC-002)');
  expect(unreadable(document.body.textContent ?? '')).toEqual([]);
});

it('lists what is off by default and when to turn it on', () => {
  view();
  const extra = within(screen.getByRole('region', { name: 'Tilleggskontroller: av som standard' }));
  expect(extra.getByRole('rowheader', { name: 'Active Directory' }).closest('tr')!.textContent).toContain('Bare hos kunder med egen domenekontroller.');
  expect(extra.getAllByRole('row')).toHaveLength(12);
  expect(extra.getByRole('rowheader', { name: 'Uønsket programvare' }).closest('tr')!.textContent).toContain('Uønsket programvare (SYS-010)');
});

it('names every check that is off by default, so a colleague can find it', () => {
  view();
  const table = screen.getByRole('region', { name: 'Tilleggskontroller: av som standard' }).textContent ?? '';
  expect(offByDefaultChecks).toHaveLength(60);
  expect(offByDefaultChecks.filter((id) => !table.includes(`(${id})`))).toEqual([]);
});
