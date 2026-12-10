import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test } from 'vitest';
import { priorityOrder, priorityRank } from './check-priority';

test('the portal orders deviations as the reports order their priority actions', () => {
  const source = readFileSync(resolve(process.cwd(), '../Sikkerheit.Host/Reports/Paper/PaperReport.Plain.cs'), 'utf8');
  const list = /PriorityOrder =\s*\[([^\]]+)\]/.exec(source)?.[1] ?? '';
  expect([...list.matchAll(/"([A-Z0-9]+-\d{3})"/g)].map((match) => match[1])).toEqual(priorityOrder);
});

test('a check outside the list comes after every named one', () => {
  expect(priorityRank('M365-002')).toBe(0);
  expect(priorityRank('WIN-010')).toBe(priorityOrder.length - 1);
  expect(priorityRank('LIN-001')).toBe(priorityOrder.length);
});
