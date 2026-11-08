import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CurrentStaff, Finding } from '../api/types';
import { I18nProvider } from '../i18n/i18n';
import { AuthProvider } from '../lib/auth';
import { unreadable } from '../lib/readable-text';
import { AteraTicketDialog, FindingAteraLink, FindingWork } from './FindingAteraLink';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers(); });

const organizationId = '11111111-2222-4333-8444-555555555555';
const findingId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const url = 'https://app.atera.com/new/ticket/48213';
const link = { url, linkedAt: '2026-10-27T23:00:00Z', linkedBy: 'tech' };
const finding = (patch: Partial<Finding> = {}) => ({
  id: findingId, organizationId, checkId: 'M365-007', title: 'Inactive user account', technicalState: 'open', workflowState: 'new',
  subject: { type: 'user', key: organizationId, displayName: 'temp1', deviceId: null }, recommendation: 'Disable or remove the account.',
  reopenedAt: null, ateraTicket: null, ...patch,
} as Finding);

function wrap(role: string, children: React.ReactNode) {
  return <I18nProvider initial="en"><QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <AuthProvider staff={{ entraUserId: 'tech', displayName: 'Technician', roles: [role], csrfToken: 'csrf' } as CurrentStaff}>{children}</AuthProvider>
  </QueryClientProvider></I18nProvider>;
}

function stub(respond?: (url: string, init?: RequestInit) => Response | undefined) {
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const answer = respond?.(path, init);
    if (answer) return answer;
    if (init?.method === 'POST') return new Response(null, { status: 204 });
    if (path.includes('/assessments?')) return Response.json({ items: [{ explanation: 'Last successful sign-in 120 days ago; the limit is 90 days.' }], nextCursor: null });
    return Response.json({ name: 'Fjord AS' });
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function dialog(patch: Partial<Finding> = {}, options: { name?: string; etag?: string | null; onClose?: () => void } = {}) {
  render(wrap('Technician', <AteraTicketDialog finding={finding(patch)} etag={options.etag === undefined ? '"7"' : options.etag}
    subject="temp1" organizationName={'name' in options ? options.name : 'Fjord AS'} onClose={options.onClose ?? vi.fn()} />));
}

const textbox = () => screen.getByRole<HTMLTextAreaElement>('textbox', { name: 'Ticket text' });
const linkField = () => screen.getByRole<HTMLInputElement>('textbox', { name: 'Link or ticket number from Atera' });
const copyStatus = () => document.querySelector('.field [role="status"]')!;
const posts = (fetch: ReturnType<typeof stub>) => fetch.mock.calls.filter(([, init]) => init?.method === 'POST') as unknown as [string, RequestInit][];

describe('the panel section', () => {
  function section(role: string, patch: Partial<Finding> = {}) {
    const onManage = vi.fn();
    render(wrap(role, <FindingAteraLink finding={finding(patch)} onManage={onManage} />));
    return onManage;
  }

  it('says that nothing follows the work yet and where the work belongs', () => {
    section('Technician');
    expect(screen.getByText('No Atera ticket yet.')).toBeTruthy();
    expect(screen.getByText(/Responsible person, deadline and status are there/)).toBeTruthy();
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('shows the ticket as a link in a new tab and says what lives in Atera', async () => {
    const onManage = section('Technician', { ateraTicket: link });
    const anchor = screen.getByRole('link', { name: 'Open Atera ticket #48213 in Atera (new tab)' });
    expect(anchor.getAttribute('href')).toBe(url);
    expect(anchor.getAttribute('target')).toBe('_blank');
    expect(anchor.getAttribute('rel')).toBe('noopener noreferrer');
    expect(anchor.closest('p')?.textContent).toBe('Work is tracked in Atera ticket #48213.');
    expect(screen.getByText(/Responsible person, deadline and status are in Atera/)).toBeTruthy();
    expect(screen.getByText(/Sikkerheit does not read the ticket in Atera/)).toBeTruthy();
    expect(screen.queryByText(/came back/)).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Change or remove the link' }));
    expect(onManage).toHaveBeenCalledOnce();
  });

  it('shows Readers the ticket and no actions', () => {
    const fetch = stub();
    section('Reader', { ateraTicket: link });
    expect(screen.getByRole('link', { name: 'Open Atera ticket #48213 in Atera (new tab)' })).toBeTruthy();
    expect(screen.queryByRole('button')).toBeNull();
    expect(fetch).not.toHaveBeenCalled();
  });

  it('tells a Reader there is no ticket yet, without actions', () => {
    section('Reader');
    expect(screen.getByText('No Atera ticket yet.')).toBeTruthy();
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('reads as the past for a closed finding and warns when the problem came back after the link', () => {
    section('Technician', { ateraTicket: link, technicalState: 'resolved' });
    expect(screen.getByRole('link').closest('p')?.textContent).toBe('Work was tracked in Atera ticket #48213. Close the ticket in Atera if it is still open.');
    cleanup();
    section('Technician', { ateraTicket: link, reopenedAt: '2026-11-02T02:00:00Z' });
    expect(screen.getByText(/The issue came back after the ticket was linked/)).toBeTruthy();
  });

  it('keeps a saved link to another Atera page readable', () => {
    section('Reader', { ateraTicket: { ...link, url: 'https://app.atera.com/new/dashboard' } });
    expect(screen.getByRole('link', { name: 'Open Atera ticket in Atera (new tab)' })).toBeTruthy();
  });

  it('is absent when no ticket is needed and none exists', () => {
    section('Technician', { technicalState: 'resolved' });
    expect(screen.queryByText('Atera ticket')).toBeNull();
    section('Technician', { workflowState: 'risk_accepted' });
    expect(screen.queryByText('Atera ticket')).toBeNull();
  });
});

describe('the work column', () => {
  const cell = (patch: Partial<Finding>) => render(wrap('Reader', <FindingWork finding={finding(patch)} />)).container.textContent;

  it('shows the ticket when there is one', () => {
    expect(cell({ ateraTicket: link })).toBe('Atera ticket #48213');
    expect(screen.getByRole('link').getAttribute('href')).toBe(url);
  });

  it('shows the decision words and otherwise the existing word', () => {
    expect(cell({ workflowState: 'risk_accepted' })).toBe('Risk accepted');
    expect(cell({ workflowState: 'suppressed' })).toBe('Suppressed');
    expect(cell({})).toBe('No ticket');
    expect(cell({ workflowState: 'in_progress' })).toBe('In progress');
  });

  it('shows both when a decided finding still has its ticket', () => {
    expect(cell({ workflowState: 'risk_accepted', ateraTicket: link })).toBe('Risk acceptedAtera ticket #48213');
  });

  it('does not open the panel when the ticket is clicked', async () => {
    const row = vi.fn();
    render(wrap('Reader', <div onClick={row}><FindingWork finding={finding({ ateraTicket: link })} /></div>));
    await userEvent.click(screen.getByRole('link'));
    expect(row).not.toHaveBeenCalled();
  });
});

describe('«Create ticket in Atera»', () => {
  it('shows the steps and the text ready to paste, with the customer, the account and the recommendation', async () => {
    const fetch = stub();
    dialog();
    expect(screen.getByRole('heading', { name: 'Create ticket in Atera' })).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Copy the text' }));
    expect(screen.getAllByRole('listitem').map((item) => item.textContent)).toEqual([
      'Copy the text.', 'Open Atera (new tab), create the ticket and paste the text.', 'Come back here and paste the link or ticket number below.',
    ]);
    const atera = screen.getByRole('link', { name: /Atera \(new tab\)/ });
    expect(atera.getAttribute('href')).toBe('https://app.atera.com/');
    expect(atera.getAttribute('target')).toBe('_blank');
    await waitFor(() => expect(textbox().value).toContain('What is wrong: Last successful sign-in 120 days ago'));
    expect(textbox().readOnly).toBe(true);
    expect(textbox().value.split('\n')[0]).toBe('Fjord AS: Inactive user account (temp1)');
    expect(textbox().value).toContain('What to do: Disable or remove the account.');
    expect(textbox().value).toContain('How the fix is confirmed: The issue closes only when a new Microsoft 365 collection shows that it is fixed.');
    expect(textbox().value).toContain(`${location.origin}/findings?finding=`);
    const [path] = fetch.mock.calls.find(([value]) => value.includes('/assessments?'))!;
    expect(new URL(path, location.origin).searchParams.toString()).toBe('scope=current&checkId=M365-007&subjectType=user&subjectKey=11111111-2222-4333-8444-555555555555&limit=1');
    // The panel's guard: real ids are in the link, none of them may show as a GUID.
    expect(unreadable(document.body.textContent ?? '')).toEqual([]);
    expect(unreadable(textbox().value)).toEqual([]);
    expect(screen.getByText(/Sikkerheit does not create the ticket itself/)).toBeTruthy();
  });

  it('reads the customer when the panel was not given the name', async () => {
    stub();
    dialog({}, { name: undefined });
    await waitFor(() => expect(textbox().value.split('\n')[0]).toBe('Fjord AS: Inactive user account (temp1)'));
    expect(screen.getByRole('checkbox', { name: /belongs to Fjord AS/ })).toBeTruthy();
  });

  it('still gives a text when the explanation cannot be read', async () => {
    const fetch = stub((path) => (path.includes('/assessments?') ? Response.json({ code: 'temporarily_unavailable' }, { status: 503 }) : undefined));
    dialog();
    await waitFor(() => expect(fetch.mock.calls.some(([path]) => path.includes('/assessments?'))).toBe(true));
    await waitFor(() => expect(textbox().value).toContain('What is wrong: Inactive user account'));
    expect(screen.getByRole('button', { name: 'Copy the text' })).toHaveProperty('disabled', false);
  });

  it('says that the text was copied, and goes back to the button after a while', async () => {
    stub();
    const writeText = vi.fn(async () => undefined);
    const user = userEvent.setup();
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } });
    dialog();
    await waitFor(() => expect(textbox().value).toContain('120 days'));
    await user.click(screen.getByRole('button', { name: 'Copy the text' }));
    expect(writeText).toHaveBeenCalledWith(textbox().value);
    expect(await screen.findByRole('button', { name: 'Copied' })).toBeTruthy();
    expect(copyStatus().textContent).toBe('The text has been copied.');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Copy the text' })).toBeTruthy(), { timeout: 3500 });
    expect(copyStatus().textContent).toBe('');
  });

  it('selects the text and says so when the browser refuses the clipboard', async () => {
    stub();
    const user = userEvent.setup();
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: vi.fn(async () => { throw new Error('denied'); }) } });
    dialog();
    await waitFor(() => expect(textbox().value).toContain('120 days'));
    await user.click(screen.getByRole('button', { name: 'Copy the text' }));
    await waitFor(() => expect(copyStatus().textContent).toMatch(/The text is selected/));
    expect(document.activeElement).toBe(textbox());
    expect([textbox().selectionStart, textbox().selectionEnd]).toEqual([0, textbox().value.length]);
  });

  it('saves a pasted number as the Atera page, with the confirmation and the revision', async () => {
    const fetch = stub();
    const onClose = vi.fn();
    const user = userEvent.setup();
    dialog({}, { onClose });
    const save = screen.getByRole('button', { name: 'Link the ticket' });
    expect(save).toHaveProperty('disabled', true);
    await user.type(linkField(), '48213');
    expect(save).toHaveProperty('disabled', true);
    await user.click(screen.getByRole('checkbox', { name: 'I checked that this ticket belongs to Fjord AS and this issue.' }));
    await user.click(save);
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
    const [[path, init]] = posts(fetch) as [[string, RequestInit]];
    expect(path).toBe(`/api/v1/organizations/${organizationId}/findings/${findingId}/atera-link`);
    expect(JSON.parse(String(init.body))).toEqual({ url, customerAndFindingConfirmed: true });
    expect(init.headers).toMatchObject({ 'If-Match': '"7"' });
  });

  it('saves a full link without its query', async () => {
    const fetch = stub();
    const user = userEvent.setup();
    dialog();
    await user.type(linkField(), `${url}?tab=notes`);
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Link the ticket' }));
    await waitFor(() => expect(posts(fetch)).toHaveLength(1));
    expect(JSON.parse(String(posts(fetch)[0]![1].body))).toEqual({ url, customerAndFindingConfirmed: true });
  });

  it('refuses junk at the field, sends nothing and clears the message on the next input', async () => {
    const fetch = stub();
    const onClose = vi.fn();
    const user = userEvent.setup();
    dialog({}, { onClose });
    await user.type(linkField(), 'https://evil.test/ticket/48213');
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Link the ticket' }));
    expect(screen.getByText(/Paste the link to the ticket from Atera/)).toBeTruthy();
    expect(linkField().getAttribute('aria-invalid')).toBe('true');
    expect(linkField().getAttribute('aria-describedby')?.split(' ')[0]).toBe(screen.getByText(/Paste the link to the ticket/).id);
    expect(screen.getByRole('alert').textContent).toMatch(/Paste the link to the ticket/);
    expect(document.activeElement).toBe(linkField());
    expect(posts(fetch)).toHaveLength(0);
    expect(onClose).not.toHaveBeenCalled();
    await user.clear(linkField());
    expect(screen.queryByText(/Paste the link to the ticket/)).toBeNull();
    expect(linkField().hasAttribute('aria-invalid')).toBe(false);
  });

  it('stays open with the service\'s message when the link cannot be saved', async () => {
    const fetch = stub((_, init) => (init?.method === 'POST' ? Response.json({ code: 'revision_mismatch' }, { status: 412 }) : undefined));
    const onClose = vi.fn();
    const user = userEvent.setup();
    dialog({}, { onClose });
    await user.type(linkField(), '48213');
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Link the ticket' }));
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(screen.getByRole('alert').textContent).toBe('Someone else changed this. Reload.');
    expect(onClose).not.toHaveBeenCalled();
    expect(posts(fetch)).toHaveLength(1);
  });

  it('needs the revision of the finding', () => {
    stub();
    dialog({}, { etag: null });
    expect(screen.getByRole('button', { name: 'Link the ticket' })).toHaveProperty('disabled', true);
  });
});

describe('changing a linked ticket', () => {
  function Host({ onClose }: { onClose: () => void }) {
    const [open, setOpen] = useState(true);
    return open ? <AteraTicketDialog finding={finding({ ateraTicket: link })} etag={'"9"'} subject="temp1" organizationName="Fjord AS"
      onClose={() => { setOpen(false); onClose(); }} /> : null;
  }

  it('offers the link, not the steps, and asks for the confirmation again', async () => {
    const fetch = stub();
    const onClose = vi.fn();
    const user = userEvent.setup();
    render(wrap('Technician', <Host onClose={onClose} />));
    expect(screen.getByRole('heading', { name: 'Change or remove the link to the Atera ticket' })).toBeTruthy();
    expect(screen.queryByRole('textbox', { name: 'Ticket text' })).toBeNull();
    expect(screen.queryByRole('list')).toBeNull();
    expect(linkField().value).toBe(url);
    expect(document.activeElement).toBe(linkField());
    expect(screen.getByRole('button', { name: 'Save the link' })).toHaveProperty('disabled', true);
    await user.clear(linkField());
    await user.type(linkField(), '60000');
    await user.click(screen.getByRole('checkbox'));
    await user.click(screen.getByRole('button', { name: 'Save the link' }));
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
    expect(JSON.parse(String(posts(fetch)[0]![1].body))).toEqual({ url: 'https://app.atera.com/new/ticket/60000', customerAndFindingConfirmed: true });
  });

  it('removes only the reference', async () => {
    const fetch = stub();
    const onClose = vi.fn();
    const user = userEvent.setup();
    render(wrap('Technician', <Host onClose={onClose} />));
    await user.click(screen.getByRole('button', { name: 'Remove the link' }));
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
    expect(JSON.parse(String(posts(fetch)[0]![1].body))).toEqual({ url: null, customerAndFindingConfirmed: false });
    expect(posts(fetch)).toHaveLength(1);
  });

  it('closes without a change on Cancel', async () => {
    const fetch = stub();
    const onClose = vi.fn();
    const user = userEvent.setup();
    render(wrap('Technician', <Host onClose={onClose} />));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    expect(onClose).toHaveBeenCalledOnce();
    expect(posts(fetch)).toHaveLength(0);
  });
});
