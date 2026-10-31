import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { bindingTemplate } from './external/model';
import { orgId, setup } from './external/test-fixture';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
const chooseAuthorization = async (scope: { id: string; revision: number }) => {
  await screen.findByRole('option', { name: /CHG-1234/ });
  await userEvent.selectOptions(screen.getByLabelText('Authorization'), `${scope.id}:${scope.revision}`);
};

it('keeps reader navigation and historical references readable without mutation controls', async () => {
  const f = setup({ role: 'Reader' });
  expect(await screen.findByText('example.test')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Retire asset' })).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: 'Profiles' }));
  expect(await screen.findByText(/DNS and mail policy · 6.0.4/)).toBeTruthy();
  expect(screen.queryByText('Advanced: manual import profile')).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: 'Authorizations' }));
  expect(await screen.findByText('CHG-1234')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Revoke authorization' })).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: 'Runs' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
  expect(within(await screen.findByRole('dialog')).getByText('No attested result source', { selector: 'p' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Select normalized report' })).toBeNull();
  expect(document.body.textContent).not.toContain(f.data.asset.id); expect(document.body.textContent).not.toContain('987654321');
  expect(f.posts).toHaveLength(0);
});

it('reviews a domain before creating it, pins null service fields and sends CSRF', async () => {
  const f = setup();
  await userEvent.type(screen.getByLabelText('Hostname'), 'new.example.test');
  await userEvent.click(screen.getByRole('button', { name: 'Review' }));
  expect(f.posts).toHaveLength(0); expect(await screen.findByRole('dialog', { name: 'Add asset' })).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Asset saved.')).toBeTruthy();
  expect(f.posts[0]?.body?.target).toEqual({ kind: 'domain', host: 'new.example.test', service: null, port: null });
  expect(f.posts[0]?.headers['X-CSRF-Token']).toBe('synthetic-csrf');
});

it('confirms retirement with the current revision rather than deleting the evidence', async () => {
  const f = setup(); await userEvent.click(await screen.findByRole('button', { name: 'Retire asset' }));
  expect(screen.getByText(/Previous findings are retained/)).toBeTruthy(); expect(f.posts).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Asset retired.')).toBeTruthy();
  expect(f.posts[0]?.path).toBe(`assets/${f.data.asset.id}/retire`); expect(f.posts[0]?.headers['If-Match']).toBe('"3"');
});

it('records exact asset/profile revisions and UTC authorization dates after review', async () => {
  const f = setup({ view: 'scopes' });
  await screen.findByRole('option', { name: 'example.test' });
  await userEvent.selectOptions(screen.getByLabelText('Asset'), f.data.asset.id);
  await userEvent.selectOptions(screen.getByLabelText('Profile', { exact: true }), `${f.data.profile.id}:${f.data.profile.revision}`);
  fireEvent.change(screen.getByLabelText('Authorized from (UTC)'), { target: { value: '2026-10-29T10:30' } });
  fireEvent.change(screen.getByLabelText('Expires at (UTC)'), { target: { value: '2026-10-30T10:30' } });
  await userEvent.type(screen.getByLabelText('Authorization reference'), 'CHG-5678');
  await userEvent.click(screen.getByRole('button', { name: 'Review' }));
  expect(screen.getByText('This authorization does not create a recurring scan.')).toBeTruthy(); expect(f.posts).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Authorization saved.')).toBeTruthy();
  expect(f.posts[0]?.body).toMatchObject({ assetId: f.data.asset.id, assetRevision: 3, profileId: f.data.profile.id,
    profileRevision: 4, authorizedFrom: '2026-10-29T10:30:00.000Z', expiresAt: '2026-10-30T10:30:00.000Z', authorityReference: 'CHG-5678' });
});

it('blocks managed execution without server approval but can prepare a manual intake slot', async () => {
  const f = setup({ view: 'runs', role: 'Technician', configure: data => { data.capabilities = { enabled: false, profiles: [] }; } });
  await chooseAuthorization(f.data.scope);
  const managed = await screen.findByRole('button', { name: 'Start managed check' });
  await waitFor(() => expect(managed.hasAttribute('disabled')).toBe(true));
  await userEvent.click(managed); expect(f.posts).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Prepare manual import' }));
  expect(screen.getByText('This creates an import slot. No scanner or network check starts.')).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText(/Import slot prepared/)).toBeTruthy(); expect(f.posts[0]?.path).toBe('runs');
});

it('retries the same approved run identity after an ambiguous network failure', async () => {
  const f = setup({ view: 'runs', role: 'Technician' }); let failed = false;
  f.fault(path => { if (path === 'managed-runs' && !failed) { failed = true; throw new Error('Synthetic lost response'); } return undefined; });
  await chooseAuthorization(f.data.scope);
  await waitFor(() => expect(screen.getByRole('button', { name: 'Start managed check' }).hasAttribute('disabled')).toBe(false));
  await userEvent.click(screen.getByRole('button', { name: 'Start managed check' }));
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  await screen.findByRole('alert');
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Run queued.')).toBeTruthy(); expect(f.posts).toHaveLength(2);
  expect(f.posts[0]?.body?.id).toBe(f.posts[1]?.body?.id); expect(f.posts[1]?.body).toMatchObject({ scopeId: f.data.scope.id, scopeRevision: 2 });
});

it('requests cancellation without claiming that the runner has stopped', async () => {
  const f = setup({ view: 'runs', role: 'Technician', configure: data => { data.run.executionMode = 'managed'; data.run.state = 'queued'; } });
  await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
  await userEvent.click(await screen.findByRole('button', { name: 'Cancel run' }));
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Cancellation requested.')).toBeTruthy();
  expect(await screen.findByText(/Wait for the server to acknowledge the stop/)).toBeTruthy();
  expect(f.posts[0]?.path).toBe(`runs/${f.data.run.id}/cancel`); expect(screen.queryByText('Cancelled', { exact: true })).toBeNull();
});

function selectFile(raw: string, delay?: Promise<ArrayBuffer>) {
  const file = new File([raw], 'synthetic-report.json', { type: 'application/json' });
  const bytes = new TextEncoder().encode(raw);
  Object.defineProperty(file, 'arrayBuffer', { value: () => delay ?? Promise.resolve(bytes.buffer) });
  fireEvent.change(screen.getByLabelText('Select normalized report', { selector: 'input' }), { target: { files: [file] } });
}

it('imports exact report bytes only after review and displays partial unverified coverage', async () => {
  const f = setup({ view: 'runs', role: 'Technician' });
  await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
  await screen.findByRole('button', { name: 'Select normalized report' });
  const raw = JSON.stringify(bindingTemplate(orgId, f.data.run, f.data.scope, f.data.profile, f.data.now), null, 4) + '\n';
  selectFile(raw); await screen.findByRole('dialog', { name: 'Select normalized report' }); expect(f.posts).toHaveLength(0);
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Executed 1/2, skipped 0, unsupported 0, errors 1.', { exact: false })).toBeTruthy();
  expect(f.posts[0]?.raw).toBe(raw); expect(f.posts[0]?.body).not.toHaveProperty('sourceKind');
});

it('preserves duplicate keys for server rejection and never renders the uploaded facts or parse details', async () => {
  const f = setup({ view: 'runs', role: 'Technician' });
  f.fault(() => Response.json({ code: 'schema_violation', detail: 'PRIVATE-SERVER-CANARY' }, { status: 422 }));
  await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
  await screen.findByRole('button', { name: 'Select normalized report' });
  const raw = `{ "organizationId":"${orgId}", "runId":"${f.data.run.id}", "state":"partial", "state":"completed", "facts":"PRIVATE-FILE-CANARY" }`;
  selectFile(raw); await screen.findByRole('dialog', { name: 'Select normalized report' });
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' })); await screen.findByRole('alert');
  expect(f.posts[0]?.raw).toBe(raw); expect(document.body.textContent).not.toContain('PRIVATE-');
  expect(screen.queryByText('Report received.')).toBeNull();
});

it('discards a slow file read when navigating to another organization', async () => {
  const f = setup({ view: 'runs', role: 'Technician' });
  await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
  await screen.findByRole('button', { name: 'Select normalized report' });
  let complete!: (value: ArrayBuffer) => void;
  const delayed = new Promise<ArrayBuffer>(resolve => { complete = resolve; });
  const raw = JSON.stringify(bindingTemplate(orgId, f.data.run, f.data.scope, f.data.profile, f.data.now)); selectFile(raw, delayed);
  await userEvent.click(screen.getByRole('link', { name: 'Other customer' }));
  complete(new TextEncoder().encode(raw).buffer);
  await waitFor(() => expect(screen.queryByText('example.test', { exact: true })).toBeNull());
  expect(screen.queryByRole('dialog')).toBeNull(); expect(f.posts).toHaveLength(0);
});

it('makes inactive organizations read-only even for an administrator', async () => {
  const f = setup({ active: false });
  await userEvent.type(screen.getByLabelText('Hostname'), 'new.example.test');
  expect(screen.getByRole('button', { name: 'Review' }).hasAttribute('disabled')).toBe(true);
  expect(await screen.findByText(/Organization is inactive/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Retire asset' })).toBeNull(); expect(f.posts).toHaveLength(0);
});

it.each(['expired', 'revoked', 'quarantined'])('blocks the first report import under an %s authorization', async state => {
  const f = setup({ view: 'runs', role: 'Technician', configure: data => {
    if (state === 'expired') data.scope.expiresAt = new Date(data.now - 1).toISOString();
    if (state === 'revoked') data.scope.revokedAt = new Date(data.now - 1).toISOString();
    if (state === 'quarantined') data.scope.quarantinedAt = new Date(data.now - 1).toISOString();
  } });
  await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
  await screen.findByText('The asset or authorization is not active for a new run.');
  expect(screen.getByRole('button', { name: 'Select normalized report' }).hasAttribute('disabled')).toBe(true);
  expect(screen.getByRole('button', { name: 'Download import template' }).hasAttribute('disabled')).toBe(true);
  expect(f.posts).toHaveLength(0);
});

it('creates an explicitly reviewed manual profile without assigning server execution approval', async () => {
  const f = setup({ view: 'profiles', configure: data => { data.capabilities = { enabled: false, profiles: [] }; } });
  await userEvent.click(screen.getByText('Advanced: manual import profile'));
  fireEvent.change(screen.getByLabelText('Tool version'), { target: { value: 'fixture-1' } });
  fireEvent.change(screen.getByLabelText('Tool SHA-256'), { target: { value: 'f'.repeat(64) } });
  fireEvent.change(screen.getByLabelText('Rules SHA-256 revision'), { target: { value: 'sha256:' + 'e'.repeat(64) } });
  await userEvent.click(screen.getByRole('button', { name: 'Review' }));
  expect(f.posts).toHaveLength(0); await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Profile saved.')).toBeTruthy();
  expect(f.posts[0]?.path).toBe('profiles'); expect(f.posts[0]?.body).toMatchObject({ adapter: 'checkdmarc', toolVersion: 'fixture-1',
    toolSha256: 'f'.repeat(64), rulesRevision: 'sha256:' + 'e'.repeat(64), checks: ['spf', 'dmarc'] });
  expect(f.posts[0]?.body).not.toHaveProperty('approvalSha256');
});

it('revokes the selected authorization revision only after a concrete review', async () => {
  const f = setup({ view: 'scopes' });
  await userEvent.click(await screen.findByRole('button', { name: 'Revoke authorization' }));
  expect(f.posts).toHaveLength(0); expect(screen.getByText(/active runs stop at the next guard check/)).toBeTruthy();
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(await screen.findByText('Authorization revoked.')).toBeTruthy();
  expect(f.posts[0]?.path).toBe(`scopes/${f.data.scope.id}/revisions/2/revoke`);
});
