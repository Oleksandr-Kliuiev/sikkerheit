import { render } from '@testing-library/react';
import { expect, it } from 'vitest';
import { Whole } from './Whole';

const pieces = (text: string) => [...render(<p><Whole text={text} /></p>).container.querySelectorAll('.whole')].map((node) => node.textContent);

it('keeps the names of PCs and domains in one piece and the text unchanged', () => {
  const text = 'FileVault er av på MacBook-DESIGN-2, SKVA-DE og VEGARD';
  const { container } = render(<p><Whole text={text} /></p>);
  expect(container.textContent).toBe(text);
  expect([...container.querySelectorAll('.whole')].map((node) => node.textContent)).toEqual(['MacBook-DESIGN-2,', 'SKVA-DE']);
});

it('lets a name longer than a narrow column break', () => {
  expect(pieces('kontor-pc-regnskapsavdeling-03 på fylket')).toEqual([]);
  expect(pieces('')).toEqual([]);
});

it('lets a long name break between its parts but never inside a date it holds', () => {
  const { container } = render(<p><Whole text="Valgt fil: resultat-breheim-bygg-2026-12-14.json" /></p>);
  expect(container.textContent).toBe('Valgt fil: resultat-breheim-bygg-2026-12-14.json');
  expect(container.querySelector('.whole-long')!.textContent).toBe('resultat-breheim-bygg-2026-12-14.json');
  expect([...container.querySelectorAll('.whole-long .whole')].map((node) => node.textContent)).toEqual(['2026-12-14']);
});

it('keeps the dot between two facts beside the words before it', () => {
  const { container } = render(<p><Whole text="SKVA-DE · Windows · 2 rader" /></p>);
  expect(container.textContent).toBe('SKVA-DE\u00a0· Windows\u00a0· 2 rader');
  // Beside a box of its own the dot would begin the next line: it stays inside the piece.
  expect(container.querySelector('.whole')!.textContent).toBe('SKVA-DE\u00a0·');
});
