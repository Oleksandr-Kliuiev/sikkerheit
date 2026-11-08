import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Link, MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '../../i18n/i18n';
import * as session from '../../lib/password-audit-session';
import { PasswordAuditTab } from './PasswordAuditTab';

const first = '00000000-0000-4000-8000-000000000001', second = '00000000-0000-4000-8000-000000000002';
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
function setup() {
  const download = vi.spyOn(session, 'downloadPasswordAuditSession').mockImplementation(() => {});
  const fetch = vi.fn(() => { throw new Error('Local metadata must not be sent to a server'); }); vi.stubGlobal('fetch', fetch);
  render(<I18nProvider initial="en"><MemoryRouter initialEntries={[`/organizations/${first}/password-audit`]}>
    <Link to={`/organizations/${second}/password-audit`}>Other customer</Link>
    <Routes><Route path="/organizations/:organizationId/password-audit" element={<PasswordAuditTab />} /></Routes>
  </MemoryRouter></I18nProvider>);
  return { download, fetch };
}

it('reviews the customer-bound metadata before download and does not start an audit', async () => {
  const { download, fetch } = setup();
  await userEvent.click(screen.getByText('Prepare a session file', { exact: true }));
  await userEvent.selectOptions(screen.getByLabelText('Language of the local session'), 'nn');
  const minimum = screen.getByLabelText('Minimum password length');
  await userEvent.clear(minimum); await userEvent.type(minimum, '18');
  await userEvent.click(screen.getByRole('button', { name: 'Review session settings' }));
  expect(download).not.toHaveBeenCalled();
  expect(screen.getByText(/Minimum: 18 characters/)).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Download session file' }));
  expect(download).toHaveBeenCalledWith(expect.objectContaining({ organizationId: first, language: 'nn', minimumLength: 18 }));
  expect(Object.keys(download.mock.calls[0]![0]).sort()).toEqual(['language', 'minimumLength', 'organizationId', 'requestId', 'schemaVersion']);
  expect(screen.getByText(/no check has started/i)).toBeTruthy();
  expect(screen.queryByRole('textbox')).toBeNull();
  expect(fetch).not.toHaveBeenCalled();
});

it('invalidates the review when settings change and drops it on customer navigation', async () => {
  const { download } = setup();
  await userEvent.click(screen.getByText('Prepare a session file', { exact: true }));
  await userEvent.click(screen.getByRole('button', { name: 'Review session settings' }));
  await userEvent.selectOptions(screen.getByLabelText('Language of the local session'), 'nb');
  expect(screen.queryByRole('button', { name: 'Download session file' })).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: 'Review session settings' }));
  await userEvent.click(screen.getByRole('link', { name: 'Other customer' }));
  expect(screen.queryByRole('button', { name: 'Download session file' })).toBeNull();
  await userEvent.click(screen.getByText('Prepare a session file', { exact: true }));
  await userEvent.click(screen.getByRole('button', { name: 'Review session settings' }));
  await userEvent.click(screen.getByRole('button', { name: 'Download session file' }));
  expect(download).toHaveBeenCalledWith(expect.objectContaining({ organizationId: second, language: 'en', minimumLength: 15 }));
});
