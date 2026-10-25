import { useState } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import { expect, it } from 'vitest';
import { StringListInput } from './StringListInput';

function Editor() {
  const [value, setValue] = useState(['first']);
  return <><label htmlFor="list">Values</label><StringListInput id="list" value={value} onChange={setValue}
    validate={v => v.every(s => /^[a-z]+$/.test(s))} invalidMessage="Invalid list" />
    <output>{JSON.stringify(value)}</output><button onClick={() => setValue(['reset'])}>Reset</button></>;
}
it('preserves a trailing newline while typing and holds invalid or duplicated entries until corrected', () => {
  render(<Editor />);
  const field = screen.getByLabelText('Values') as HTMLTextAreaElement;
  fireEvent.change(field, { target: { value: 'first\n' } });
  expect(field.value).toBe('first\n');
  fireEvent.change(field, { target: { value: 'first\nsecond' } });
  expect(screen.getByRole('status').textContent).toBe('["first","second"]');
  fireEvent.change(field, { target: { value: 'first\nfirst' } });
  expect(field.checkValidity()).toBe(false);
  expect(screen.getByRole('status').textContent).toBe('["first","second"]');
  fireEvent.click(screen.getByText('Reset'));
  expect(field.value).toBe('reset');
  expect(field.checkValidity()).toBe(true);
});
