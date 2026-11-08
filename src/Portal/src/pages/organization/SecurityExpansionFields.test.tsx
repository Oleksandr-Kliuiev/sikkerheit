import { useState } from 'react';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import type { PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { SecurityExpansionFields } from './SecurityExpansionFields';

afterEach(cleanup);
function Editor({ disabled = false }) {
  const [config, setConfig] = useState(structuredClone(defaults) as PolicyConfiguration);
  const update = (change: (draft: PolicyConfiguration) => void) => setConfig(old => { const next = structuredClone(old); change(next); return next; });
  return <I18nProvider><SecurityExpansionFields configuration={config} disabled={disabled} update={update} part="core" onToggle={() => undefined} />
    <SecurityExpansionFields configuration={config} disabled={disabled} update={update} part="more" onToggle={() => undefined} />
    <output data-testid="draft">{JSON.stringify(config)}</output></I18nProvider>;
}
const draft = () => JSON.parse(screen.getByTestId('draft').textContent!) as PolicyConfiguration;
it('imports only a local draft and preserves it when an import fails', async () => {
  localStorage.setItem('sikkerheit.language', 'en');
  render(<Editor />);
  const input = screen.getByLabelText('Import a reviewed software catalog') as HTMLInputElement;
  const catalog = { revision: 'reviewed', publishedAt: '2026-10-20T12:00:00Z', products: [] };
  fireEvent.change(input, { target: { files: [{ size: 100, text: async () => JSON.stringify(catalog) }] } });
  await waitFor(() => expect(draft().checks['WIN-016']!.parameters.catalog).toEqual(catalog));
  fireEvent.change(input, { target: { files: [{ size: 100, text: async () => '{broken' }] } });
  await waitFor(() => expect(screen.getByText('The file is not a valid catalog draft (maximum 2 MiB).')).toBeTruthy());
  expect(draft().checks['WIN-016']!.parameters.catalog).toEqual(catalog);
});
it('disables all native fields for a reader', () => {
  localStorage.setItem('sikkerheit.language', 'en');
  const { container } = render(<Editor disabled />);
  for (const field of container.querySelectorAll('input,select,textarea')) expect(field.matches(':disabled')).toBe(true);
});
it('keeps a list of unwanted programs for SYS-010 and marks a rule without a name', async () => {
  localStorage.setItem('sikkerheit.language', 'en');
  render(<Editor />);
  fireEvent.click(screen.getByText('Unwanted software'));
  fireEvent.click(screen.getByRole('button', { name: 'Add program' }));
  expect(screen.getByText('Each program needs a name, and the characters < and > cannot be used.')).toBeTruthy();
  fireEvent.change(screen.getByLabelText('Name contains'), { target: { value: 'PokerStars' } });
  fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'critical' } });
  const sys010 = within(screen.getByText('Unwanted software').closest('details')!);
  fireEvent.change(sys010.getByLabelText('Mode'), { target: { value: 'assessed' } });
  await waitFor(() => expect(draft().checks['SYS-010']!.assessmentMode).toBe('assessed'));
  await waitFor(() => expect(draft().checks['SYS-010']!.parameters.rules).toEqual([{ name: 'PokerStars', publisher: null, severity: 'critical' }]));
  expect(screen.queryByText('Each program needs a name, and the characters < and > cannot be used.')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Remove PokerStars' }));
  await waitFor(() => expect(draft().checks['SYS-010']!.parameters.rules).toEqual([]));
});
