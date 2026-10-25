import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import type { PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { PolicyChangesTable } from './PolicyReview';

afterEach(cleanup);

it('shows when a reviewed catalog was published in the portal language, not as an ISO timestamp', () => {
  const before = structuredClone(defaults) as PolicyConfiguration;
  const after = structuredClone(before);
  const publishedAt = '2026-10-20T12:00:00Z';
  after.checks['WIN-016']!.parameters.catalog = { revision: 'reviewed', publishedAt, products: [] };
  render(<I18nProvider initial="nb"><PolicyChangesTable before={before} after={after} /></I18nProvider>);
  // The hour and day follow the browser's time zone; the shape is the bokmål short date and time.
  expect(screen.getByText(/^Revisjon reviewed; 0 produkter; publisert \d{2}\.\d{2}\.2026, \d{2}:\d{2}$/)).toBeTruthy();
  expect(document.body.textContent).not.toContain(publishedAt);
});
