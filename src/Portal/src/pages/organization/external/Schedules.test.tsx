import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import type { Schedule } from './model';
import { fixture, orgId, setup } from './test-fixture';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
function schedule(data: ReturnType<typeof fixture>, extra: Partial<Schedule> = {}): Schedule {
  return { id: '60000000-0000-4000-8000-000000000001', scopeId: data.scope.id, scopeRevision: data.scope.revision,
    cadence: 'daily', firstDueAt: new Date(data.now - 86400_000).toISOString(), nextDueAt: new Date(data.now + 86400_000).toISOString(),
    createdAt: new Date(data.now - 2 * 86400_000).toISOString(), createdBy: orgId, disabledAt: null, quarantinedAt: null,
    lastDueAt: new Date(data.now - 86400_000).toISOString(), lastRunId: null, lastOutcome: 'missed_window', ...extra };
}
async function choose(data: ReturnType<typeof fixture>) {
  await screen.findByRole('option', { name: /CHG-1234/ });
  await userEvent.selectOptions(screen.getByLabelText('Authorization'), `${data.scope.id}:${data.scope.revision}`);
  await screen.findByLabelText('First slot (UTC)');
}

it('reviews an explicit weekly UTC anchor and exact scope before creating a schedule', async () => {
  const f = setup({ view: 'schedules' }); await choose(f.data);
  await userEvent.selectOptions(screen.getByLabelText('Repeat'), 'weekly');
  const first = new Date(f.data.now + 3600_000).toISOString().slice(0, 16);
  fireEvent.change(screen.getByLabelText('First slot (UTC)'), { target: { value: first } });
  await waitFor(() => expect(screen.getByRole('button', { name: 'Review' }).hasAttribute('disabled')).toBe(false));
  expect(f.posts).toHaveLength(0); await userEvent.click(screen.getByRole('button', { name: 'Review' }));
  const dialog = await screen.findByRole('dialog', { name: 'Add schedule' });
  expect(within(dialog).getByText('example.test')).toBeTruthy(); expect(within(dialog).getByText(/DNS and mail policy · 6.0.4 · Version 4/)).toBeTruthy();
  expect(within(dialog).getByText(/Weekly · every 168 hours/)).toBeTruthy(); expect(within(dialog).getByText(/less than 30 minutes/)).toBeTruthy();
  expect(within(dialog).getByText('Expires at (UTC)').nextElementSibling?.textContent).toMatch(/ UTC$/);
  await userEvent.click(within(dialog).getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Schedule saved. No immediate scan was requested.')).toBeTruthy();
  expect(f.posts).toHaveLength(1); expect(f.posts[0]?.path).toBe('schedules');
  expect(f.posts[0]?.body).toMatchObject({ scopeId: f.data.scope.id, scopeRevision: 2, cadence: 'weekly', firstDueAt: first + ':00.000Z' });
  expect(f.posts[0]?.headers['X-CSRF-Token']).toBe('synthetic-csrf');
});

it('keeps the schedule idempotency payload after an ambiguous network response', async () => {
  const f = setup({ view: 'schedules' }); let failed = false;
  f.fault(path => { if (path === 'schedules' && !failed) { failed = true; throw new Error('Synthetic lost response'); } return undefined; });
  await choose(f.data); await waitFor(() => expect(screen.getByRole('button', { name: 'Review' }).hasAttribute('disabled')).toBe(false));
  await userEvent.click(screen.getByRole('button', { name: 'Review' }));
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' })); await screen.findByRole('alert');
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  await screen.findByText('Schedule saved. No immediate scan was requested.');
  expect(f.posts).toHaveLength(2); expect(f.posts[0]?.body).toEqual(f.posts[1]?.body);
});

it.each(['Reader', 'Technician'] as const)('keeps %s schedule history readable without write controls or raw IDs', async role => {
  const f = setup({ view: 'schedules', role, configure: data => { data.schedules.push(schedule(data)); } });
  expect(await screen.findByText('example.test')).toBeTruthy();
  expect(await screen.findByText('Skipped: the slot was at least 30 minutes late.')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Disable schedule' })).toBeNull(); expect(screen.queryByLabelText('Authorization')).toBeNull();
  expect(document.body.textContent).not.toContain(f.data.schedules[0]?.id); expect(document.body.textContent).not.toContain(f.data.scope.id);
  expect(f.posts).toHaveLength(0);
});

it('disables future slots after review without cancelling the latest queued run', async () => {
  const f = setup({ view: 'schedules', configure: data => {
    data.run.executionMode = 'managed'; data.run.state = 'queued'; data.schedules.push(schedule(data, { lastOutcome: 'queued', lastRunId: data.run.id }));
  } });
  await screen.findByText('example.test');
  await waitFor(() => expect(screen.getByRole('button', { name: 'Disable schedule' }).hasAttribute('disabled')).toBe(false));
  await userEvent.click(screen.getByRole('button', { name: 'Disable schedule' }));
  expect(screen.getByText(/Queued or running checks continue until cancelled separately/)).toBeTruthy(); expect(f.posts).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  await screen.findByText('Schedule disabled. Queued or running checks were not cancelled.');
  expect(screen.getByText('No future slots')).toBeTruthy(); expect(f.data.run.state).toBe('queued');
  expect(f.posts[0]?.path).toBe(`schedules/${f.data.schedules[0]?.id}/disable`); expect(f.posts[0]?.raw).toBeUndefined();
  await userEvent.click(screen.getByRole('button', { name: 'Open latest scheduled run' }));
  expect(await screen.findByRole('dialog', { name: 'Run details' })).toBeTruthy(); expect(f.posts).toHaveLength(1);
});

it.each(['disabled-server', 'manual-profile', 'retired-asset', 'expired-scope', 'revoked-scope', 'quarantined-scope', 'duplicate', 'inactive-org'])(
  'blocks creating recurrence for %s', async reason => {
    const f = setup({ view: 'schedules', active: reason !== 'inactive-org', configure: data => {
      if (reason === 'disabled-server') data.capabilities.enabled = false;
      if (reason === 'manual-profile') data.profile.toolSha256 = 'e'.repeat(64);
      if (reason === 'retired-asset') data.asset.status = 'retired';
      if (reason === 'expired-scope') data.scope.expiresAt = new Date(data.now - 1000).toISOString();
      if (reason === 'revoked-scope') data.scope.revokedAt = new Date().toISOString();
      if (reason === 'quarantined-scope') data.scope.quarantinedAt = new Date().toISOString();
      if (reason === 'duplicate') data.schedules.push(schedule(data));
    } });
    if (reason === 'disabled-server') {
      await screen.findByText(/Managed runs and schedules are disabled/);
      expect(screen.queryByRole('button', { name: 'Review' })).toBeNull();
      expect(f.posts).toHaveLength(0);
      return;
    }
    await choose(f.data); const button = await screen.findByRole('button', { name: 'Review' });
    await waitFor(() => expect(button.hasAttribute('disabled')).toBe(true)); await userEvent.click(button);
    expect(screen.queryByRole('dialog')).toBeNull(); expect(f.posts).toHaveLength(0);
  });

it('supports a future authorization while rejecting past, expired or empty anchors', async () => {
  const f = setup({ view: 'schedules', configure: data => { data.scope.authorizedFrom = new Date(data.now + 3600_000).toISOString(); } });
  await choose(f.data); await waitFor(() => expect(screen.getByRole('button', { name: 'Review' }).hasAttribute('disabled')).toBe(false));
  for (const value of ['', new Date(f.data.now - 3600_000).toISOString().slice(0, 16), new Date(f.data.now + 2 * 86400_000).toISOString().slice(0, 16)]) {
    fireEvent.change(screen.getByLabelText('First slot (UTC)'), { target: { value } });
    expect(screen.getByRole('button', { name: 'Review' }).hasAttribute('disabled')).toBe(true);
  }
  expect(f.posts).toHaveLength(0);
});

it('does not offer reenabling a quarantined or disabled history row', async () => {
  const f = setup({ view: 'schedules', configure: data => { data.schedules.push(schedule(data, { disabledAt: new Date().toISOString(), quarantinedAt: new Date().toISOString() })); } });
  await screen.findByText('No future slots');
  expect(screen.queryByRole('button', { name: 'Disable schedule' })).toBeNull(); expect(screen.queryByRole('button', { name: /resume|enable/i })).toBeNull();
  expect(f.posts).toHaveLength(0);
});

it('shows the complete authorization reference outside the native select', async () => {
  const reference = 'CHG-' + 'RECURRING-DNS-'.repeat(8);
  const f = setup({ view: 'schedules', configure: data => { data.scope.authorityReference = reference; } });
  await screen.findByRole('option', { name: new RegExp(reference) });
  await userEvent.selectOptions(screen.getByLabelText('Authorization'), `${f.data.scope.id}:${f.data.scope.revision}`);
  expect(await screen.findByText(reference, { selector: '.external-form p' })).toBeTruthy();
  expect(f.posts).toHaveLength(0);
});

it('refreshes authorization state as well as slot progress before allowing another schedule', async () => {
  const f = setup({ view: 'schedules', configure: data => { data.schedules.push(schedule(data, { disabledAt: new Date().toISOString() })); } });
  await choose(f.data); await waitFor(() => expect(screen.getByRole('button', { name: 'Review' }).hasAttribute('disabled')).toBe(false));
  f.data.scope.revokedAt = new Date().toISOString();
  await userEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  await waitFor(() => expect(screen.getAllByText('Revoked')).toHaveLength(2));
  expect(screen.getByRole('button', { name: 'Review' }).hasAttribute('disabled')).toBe(true);
  expect(f.posts).toHaveLength(0);
});
