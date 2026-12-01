import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { I18nProvider } from '../i18n/i18n';
import { PageIntro } from './PageIntro';

beforeEach(() => window.localStorage.clear());
afterEach(cleanup);

function view() {
  return render(<I18nProvider initial="nb"><PageIntro page="test" title="Hva siden er til" lines={['Én linje']} /></I18nProvider>);
}

it('says what the page is for until it is hidden, and remembers that in this browser', async () => {
  const user = userEvent.setup();
  const first = view();
  const intro = screen.getByRole('region', { name: 'Om siden' });
  expect(intro.textContent).toContain('Hva siden er til');
  await user.click(screen.getByRole('button', { name: 'Skjønner, skjul' }));
  expect(screen.queryByRole('region', { name: 'Om siden' })).toBeNull();
  // Focus stays where the person was: on the link that brings the intro back.
  expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Hva viser denne siden?' }));
  first.unmount();
  view();
  expect(screen.queryByRole('region', { name: 'Om siden' })).toBeNull();
  await user.click(screen.getByRole('button', { name: 'Hva viser denne siden?' }));
  expect(screen.getByRole('region', { name: 'Om siden' })).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Skjønner, skjul' }));
  expect(window.localStorage.getItem('sikkerheit.intro.test')).toBeNull();
});
