import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '../i18n/i18n';
import { CopyButton } from './CopyButton';

const control = (text: string) => <I18nProvider initial="en"><CopyButton text={text} /></I18nProvider>;

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('offers a selected, read-only value if the clipboard is unavailable and clears feedback on change', async () => {
  const writeText = vi.fn().mockRejectedValueOnce(new Error('Denied')).mockResolvedValue(undefined);
  vi.stubGlobal('navigator', { clipboard: { writeText } });
  const view = render(control('first'));
  fireEvent.click(screen.getByRole('button'));
  const field = await screen.findByRole('textbox') as HTMLTextAreaElement;
  expect(field.readOnly).toBe(true);
  expect(field.value.substring(field.selectionStart, field.selectionEnd)).toBe('first');
  expect(screen.getByRole('status').textContent).toContain('manually');
  view.rerender(control('second'));
  expect(screen.queryByRole('textbox')).toBeNull();
  fireEvent.click(screen.getByRole('button'));
  await screen.findByRole('button', { name: 'Copied' });
  expect(writeText).toHaveBeenLastCalledWith('second');
  view.rerender(control('third'));
  expect(screen.getByRole('status').textContent).toBe('');
  view.rerender(control('second'));
  expect(screen.getByRole('status').textContent).toBe('');
});
