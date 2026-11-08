import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Link, MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import demo from '../../../../../tools/password_audit/examples/multi-browser-demo.json';
import { I18nProvider } from '../../i18n/i18n';
import { PasswordAuditTab } from './PasswordAuditTab';

const other = '00000000-0000-4000-8000-000000000002';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
function setup() {
  const fetch = vi.fn(() => { throw new Error('Password review must not use the network'); });
  vi.stubGlobal('fetch', fetch);
  const storage = vi.spyOn(Storage.prototype, 'setItem');
  render(<I18nProvider initial="en"><MemoryRouter initialEntries={[`/organizations/${demo.organizationId}/password-audit`]}>
    <Link to={`/organizations/${other}/password-audit`}>Other customer</Link>
    <Routes><Route path="/organizations/:organizationId/password-audit" element={<PasswordAuditTab />} /></Routes>
  </MemoryRouter></I18nProvider>);
  return { fetch, storage };
}
function select(value: unknown, read?: () => Promise<string>) {
  const file = new File([], 'private-name-must-not-appear.json', { type: 'application/json' });
  Object.defineProperty(file, 'text', { value: read ?? (() => Promise.resolve(JSON.stringify(value))) });
  fireEvent.change(screen.getByLabelText('Open result JSON', { selector: 'input' }), { target: { files: [file] } });
}

it('shows actionable synthetic results, missing browsers and MFA limits without requests or persistence', async () => {
  const { fetch, storage } = setup();
  await userEvent.click(screen.getByRole('button', { name: 'Show synthetic example' }));
  expect(screen.getByText('Synthetic example')).toBeTruthy();
  expect(screen.getByText('Export not provided')).toBeTruthy();
  expect(screen.getByText('Connector not implemented')).toBeTruthy();
  expect(screen.getAllByText('MFA status: not assessed')).toHaveLength(4);
  expect(screen.getAllByText(/account 1 · row/)).toHaveLength(4);
  expect(screen.queryByText('worker@example.test')).toBeNull();
  expect(screen.queryByText('Synthetic-Cross-Browser-Password-Only')).toBeNull();
  expect(fetch).not.toHaveBeenCalled();
  expect(storage).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole('button', { name: 'Clear local result' }));
  expect(screen.queryByText('What needs attention')).toBeNull();
  expect(screen.getByRole('button', { name: 'Show synthetic example' })).toBeTruthy();
});

it('loads a bound result locally and rejects another customer without preserving the previous result', async () => {
  const { fetch } = setup();
  select(demo);
  expect(await screen.findByText('What needs attention')).toBeTruthy();
  const sources = screen.getByText('Sources and gaps').closest('section')!;
  expect(within(sources).getByText('Safari')).toBeTruthy();
  select({ ...demo, organizationId: other });
  expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'This result belongs to another customer. Open it under the correct customer.');
  expect(screen.queryByText('What needs attention')).toBeNull();
  expect(document.body.textContent).not.toContain('private-name-must-not-appear');
  expect(fetch).not.toHaveBeenCalled();
});

it('never displays raw parse errors, unrecognized fields or credential exports', async () => {
  setup();
  select({ ...demo, password: 'SENSITIVE-CANARY' });
  expect(await screen.findByRole('alert')).toHaveProperty('textContent',
    'The file is not a supported, internally consistent password check result. Create a version 2 result with the local tool.');
  expect(document.body.textContent).not.toContain('SENSITIVE-CANARY');
  select(null, () => Promise.resolve('url,username,password\nhttps://example.test,worker,SENSITIVE-CANARY'));
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Open result JSON' })?.getAttribute('aria-busy')).toBeNull());
  expect(document.body.textContent).not.toContain('SENSITIVE-CANARY');
});

it('clears on organization navigation and ignores an earlier file read finishing afterwards', async () => {
  const { fetch } = setup();
  let finish: (text: string) => void = () => {};
  select(null, () => new Promise(resolve => { finish = resolve; }));
  await userEvent.click(screen.getByRole('link', { name: 'Other customer' }));
  finish(JSON.stringify(demo));
  await waitFor(() => expect(screen.queryByText('What needs attention')).toBeNull());
  await userEvent.click(screen.getByRole('button', { name: 'Show synthetic example' }));
  expect(screen.getByText('What needs attention')).toBeTruthy();
  expect(fetch).not.toHaveBeenCalled();
});

it('clears a displayed result immediately when changing customer', async () => {
  setup();
  await userEvent.click(screen.getByRole('button', { name: 'Show synthetic example' }));
  await userEvent.click(screen.getByRole('link', { name: 'Other customer' }));
  expect(screen.queryByText('What needs attention')).toBeNull();
});

it('ignores a slow earlier read after a later invalid selection', async () => {
  setup();
  let finish: (text: string) => void = () => {};
  select(null, () => new Promise(resolve => { finish = resolve; }));
  select({ ...demo, password: 'SENSITIVE-CANARY' });
  await screen.findByRole('alert');
  finish(JSON.stringify(demo));
  await waitFor(() => expect(screen.queryByText('What needs attention')).toBeNull());
  expect(screen.getByRole('alert').textContent).toContain('not a supported');
});

it('paginates long follow-up lists and displays missing corpus checks explicitly', async () => {
  setup();
  const counts = { sourceRows: 21, excludedRows: 0, unmappedRows: 0, selectedEntries: 21, checkedEntries: 21, passwordUnavailableEntries: 0 };
  const rows = Array.from({ length: 21 }, (_, index) => ({ ...demo.entries[0], entry: index + 1,
    accountRef: `scope-account-${index + 1}`, policyFlags: ['below_policy_minimum_length'], otherAccountsSharingPassword: 0, breachStatus: 'not_checked' }));
  select({ ...demo, scope: counts, assessmentStatus: 'screened',
    sources: [{ ...demo.sources[0], status: 'screened', coverage: counts }], entries: rows,
    policy: { ...demo.policy, breachCorpusProvided: false },
    summary: { policyFlaggedEntries: 21, reusedEntries: 0, exposedEntries: null } });
  expect(await screen.findByText('Page 1 of 2')).toBeTruthy();
  expect(screen.getAllByText('app.example.test')).toHaveLength(20);
  expect(screen.getByText('Not checked')).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Next' }));
  expect(screen.getByText('Page 2 of 2')).toBeTruthy();
  expect(screen.getAllByText('app.example.test')).toHaveLength(1);
  await userEvent.click(screen.getByRole('button', { name: 'Previous' }));
  expect(screen.getAllByText('app.example.test')).toHaveLength(20);
});
