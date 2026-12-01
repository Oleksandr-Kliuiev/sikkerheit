import { useState } from 'react';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import type { PolicyConfiguration } from '../../api/types';
import { I18nProvider } from '../../i18n/i18n';
import defaults from '../../lib/policy-defaults.g.json';
import { AssuranceFields } from './AssuranceFields';

afterEach(cleanup);
function Editor({ disabled = false }) {
  const [value, setValue] = useState(structuredClone(defaults) as PolicyConfiguration);
  const update = (change: (draft: PolicyConfiguration) => void) => setValue(old => { const next = structuredClone(old); change(next); return next; });
  return <I18nProvider initial="en"><AssuranceFields configuration={value} disabled={disabled} update={update} part="core" />
    <AssuranceFields configuration={value} disabled={disabled} update={update} part="more" />
    <output data-testid="config">{JSON.stringify(value)}</output></I18nProvider>;
}
it('keeps the expected backup and restore workloads separate and rejects invalid mailbox identifiers', () => {
  render(<Editor />);
  fireEvent.change(screen.getByLabelText('Backup health and retention — Expected backup workload identifiers (one per line)'), { target: { value: 'workload-1\nworkload-2' } });
  const value = JSON.parse(screen.getByTestId('config').textContent!) as PolicyConfiguration;
  expect(value.checks['SYS-005']!.parameters.expectedWorkloadIds).toEqual(['workload-1', 'workload-2']);
  expect(value.checks['SYS-006']!.parameters.expectedWorkloadIds).toEqual([]);
  const input = screen.getByLabelText('Mail forwarding and inbox rules — Expected mailbox identifiers (one per line)') as HTMLTextAreaElement;
  fireEvent.change(input, { target: { value: 'private@example.invalid' } });
  expect(input.checkValidity()).toBe(false);
});
it('disables organizational policy inputs for a reader', () => {
  const { container } = render(<Editor disabled />);
  for (const input of container.querySelectorAll('input,select,textarea')) expect(input.matches(':disabled')).toBe(true);
});
