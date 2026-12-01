import { expect, it } from 'vitest';
import { completedMonths, monthLabel } from './months';

it('lists only completed months in the customer zone and handles the year boundary', () => {
  const months = completedMonths('Europe/Oslo', new Date('2027-01-10T10:00:00Z'), 2);
  expect(months.map(m => m.key)).toEqual(['2026-12', '2026-11']);
  expect(months[0]!.periodStart).toBe('2026-11-30T23:00:00.000Z');
  expect(monthLabel(months[0]!.periodStart, 'Europe/Oslo', 'en')).toBe('December 2026');
});

it('converts each side of a DST month separately', () => {
  const october = completedMonths('Europe/Oslo', new Date('2026-11-01T00:00:00Z'), 1)[0]!;
  expect(october.periodStart).toBe('2026-09-30T22:00:00.000Z');
  expect(october.periodEnd).toBe('2026-10-31T23:00:00.000Z');
  const march = completedMonths('Europe/Oslo', new Date('2026-04-02T00:00:00Z'), 1)[0]!;
  expect(march.periodStart).toBe('2026-02-28T23:00:00.000Z');
  expect(march.periodEnd).toBe('2026-03-31T22:00:00.000Z');
});
