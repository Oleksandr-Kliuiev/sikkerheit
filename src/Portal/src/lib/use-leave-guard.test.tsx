import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Link, MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import { interceptLeave, useLeaveGuard } from './use-leave-guard';

function Form({ dirty }: { dirty: boolean }) {
  const guard = useLeaveGuard(dirty);
  return (
    <>
      <p>Form</p>
      <Link to="/other">Other page</Link>
      <a href="#here">This page</a>
      <a href="https://example.test/" target="_blank" rel="noreferrer">Elsewhere</a>
      {guard.leaving && <div role="dialog"><button onClick={guard.stay}>Stay</button><button onClick={guard.leave}>Leave</button></div>}
    </>
  );
}

function view(dirty: boolean) {
  render(
    <MemoryRouter initialEntries={['/form']}>
      <Routes>
        <Route path="form" element={<Form dirty={dirty} />} />
        <Route path="other" element={<p>Other content</p>} />
      </Routes>
    </MemoryRouter>,
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.history.replaceState(null, '');
});

it('lets a link go at once while nothing is unsaved', async () => {
  view(false);
  await userEvent.click(screen.getByRole('link', { name: 'Other page' }));
  expect(screen.getByText('Other content')).toBeTruthy();
});

it('asks before a link leaves unsaved work, stays when asked to and leaves when confirmed', async () => {
  view(true);
  await userEvent.click(screen.getByRole('link', { name: 'Other page' }));
  expect(screen.getByRole('dialog')).toBeTruthy();
  expect(screen.getByText('Form')).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Stay' }));
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(screen.getByText('Form')).toBeTruthy();
  await userEvent.click(screen.getByRole('link', { name: 'Other page' }));
  await userEvent.click(screen.getByRole('button', { name: 'Leave' }));
  expect(screen.getByText('Other content')).toBeTruthy();
});

it('does not ask for a new tab, a mouse gesture for one, or a place on the same page', async () => {
  view(true);
  const target = screen.getByRole('link', { name: 'Other page' });
  // A click with cmd opens a new tab: the page stays and nothing is lost.
  target.addEventListener('click', (event) => event.preventDefault(), { once: true });
  fireEvent.click(target, { metaKey: true });
  expect(screen.queryByRole('dialog')).toBeNull();
  await userEvent.click(screen.getByRole('link', { name: 'This page' }));
  expect(screen.queryByRole('dialog')).toBeNull();
  const elsewhere = screen.getByRole('link', { name: 'Elsewhere' });
  elsewhere.addEventListener('click', (event) => event.preventDefault(), { once: true });
  await userEvent.click(elsewhere);
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('asks the browser before a reload or a closed tab while work is unsaved', () => {
  view(true);
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  expect(event.defaultPrevented).toBe(true);
});

it('does not hold the browser back once nothing is unsaved', () => {
  view(false);
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  expect(event.defaultPrevented).toBe(false);
});

it('goes back to the page on the browser back button and asks; the router does not see the step', () => {
  window.history.replaceState({ idx: 5 }, '');
  const go = vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
  const router = vi.fn();
  view(true);
  window.addEventListener('popstate', router);
  act(() => { window.dispatchEvent(new PopStateEvent('popstate', { state: { idx: 4 } })); });
  expect(go).toHaveBeenCalledWith(1);
  expect(screen.getByRole('dialog')).toBeTruthy();
  // The step forward that puts the address back is swallowed as well.
  act(() => { window.dispatchEvent(new PopStateEvent('popstate', { state: { idx: 5 } })); });
  expect(router).not.toHaveBeenCalled();
  window.removeEventListener('popstate', router);
});

it('repeats the step when the person leaves after all', async () => {
  window.history.replaceState({ idx: 5 }, '');
  const go = vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
  view(true);
  act(() => { window.dispatchEvent(new PopStateEvent('popstate', { state: { idx: 3 } })); });
  act(() => { window.dispatchEvent(new PopStateEvent('popstate', { state: { idx: 5 } })); });
  await userEvent.click(screen.getByRole('button', { name: 'Leave' }));
  expect(go).toHaveBeenLastCalledWith(-2);
});

it('takes over a navigation made in code only while a page guards it', async () => {
  expect(interceptLeave('/other')).toBe(false);
  view(true);
  let taken = false;
  act(() => { taken = interceptLeave('/other'); });
  expect(taken).toBe(true);
  expect(screen.getByRole('dialog')).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Leave' }));
  expect(screen.getByText('Other content')).toBeTruthy();
  expect(interceptLeave('/other')).toBe(false);
});
