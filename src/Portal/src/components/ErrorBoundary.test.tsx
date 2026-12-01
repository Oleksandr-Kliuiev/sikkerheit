import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Link, MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '../i18n/i18n';
import { ScreenBoundary } from './ErrorBoundary';
import { Dialog } from './ui';

let broken = true;

/** A page that fails on a malformed record, like a response the code did not expect. */
function Fragile() {
  if (broken) throw new Error('subject is null');
  return <p>Queue</p>;
}

function portal() {
  render(<I18nProvider initial="en"><MemoryRouter initialEntries={['/findings']}>
    <nav><Link to="/overview">Overview</Link></nav>
    <ScreenBoundary>
      <Routes>
        <Route path="/findings" element={<Fragile />} />
        <Route path="/overview" element={<p>Figures</p>} />
      </Routes>
    </ScreenBoundary>
  </MemoryRouter></I18nProvider>);
}

beforeEach(() => {
  broken = true;
  // React reports caught errors to the console; the test only checks what people see.
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it('keeps the menu when a page fails and starts the next page clean', async () => {
  const user = userEvent.setup();
  portal();
  expect(screen.getByRole('alert').textContent).toContain('This page could not be shown.');
  await user.click(screen.getByRole('link', { name: 'Overview' }));
  expect(screen.getByText('Figures')).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
});

it('tries the failed page again', async () => {
  const user = userEvent.setup();
  portal();
  broken = false;
  await user.click(screen.getByRole('button', { name: 'Try again' }));
  expect(screen.getByText('Queue')).toBeTruthy();
});

it('shows a failed panel inside its dialog and keeps the close button', () => {
  render(<I18nProvider initial="en"><Dialog open title="Finding" onClose={() => undefined}><Fragile /></Dialog></I18nProvider>);
  expect(screen.getByRole('alert').textContent).toContain('The panel could not be shown.');
  expect(screen.getByRole('button', { name: 'Close' })).toBeTruthy();
});
