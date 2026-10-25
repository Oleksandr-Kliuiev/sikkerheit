import { useState } from 'react';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import type { PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { SecurityExpansionFields } from './SecurityExpansionFields';

afterEach(cleanup);
function Editor({ disabled = false }) {
  const [config, setConfig] = useState(structuredClone(defaults) as PolicyConfiguration);
  return <I18nProvider><SecurityExpansionFields configuration={config} disabled={disabled}
    update={change => setConfig(old => { const next = structuredClone(old); change(next); return next; })} />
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
