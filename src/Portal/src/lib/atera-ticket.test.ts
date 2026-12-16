import { describe, expect, it } from 'vitest';
import type { Finding } from '../api/types';
import { dictionaries, translate } from '../i18n/i18n';
import { ateraTicketNumber, findingFromLink, findingLink, groupTicketText, needsTicket, parseAteraLink, ticketText } from './atera-ticket';
import { dash, dot, formatDate } from './format';
import { unreadable } from './readable-text';

const t = (key: string, values?: Record<string, string | number>) => translate('nb', key, values);
const organizationId = '11111111-2222-4333-8444-555555555555';
const findingId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const origin = 'https://sikkerheit.example.no';

const finding = (patch: Partial<Finding> = {}) => ({
  id: findingId, organizationId, checkId: 'WIN-002', title: 'BitLocker på systemdisken er ikke slått på',
  subject: { type: 'volume', key: `${findingId}|C`, displayName: 'RESEPSJON-02 C:', deviceId: organizationId },
  recommendation: 'Slå på BitLocker på systemdisken og lagre gjenopprettingsnøkkelen.', ...patch,
} as Finding);

describe('ticket text', () => {
  const text = ticketText({ finding: finding(), customer: 'Fjord AS', subject: 'RESEPSJON-02 C:', origin,
    explanation: 'Systemdisken er ikke kryptert.' }, t);

  it('names the customer, the PC and what to do, in plain words', () => {
    expect(text.split('\n')[0]).toBe('Fjord AS: BitLocker på systemdisken er ikke slått på (RESEPSJON-02 C:)');
    expect(text).toContain('Gjelder: RESEPSJON-02 C:');
    expect(text).toContain('Hva er galt: Systemdisken er ikke kryptert.');
    expect(text).toContain('Slik retter du det: Slå på BitLocker på systemdisken og lagre gjenopprettingsnøkkelen.');
    expect(text).toContain('Slik bekreftes rettingen: Avviket lukkes først når en ny innsamling fra PC-en viser at det er rettet.');
    expect(text).not.toMatch(/skanning/);
    expect(text).toContain('Bruk «Verifisert løst» for bekreftede rettinger');
    expect(text).toContain('årsaken fra historikken når kontrollen ikke lenger gjelder');
    expect(text).toContain('Hold saken åpen mens et avvik gjenstår eller mangler nytt svar');
  });

  it('holds no GUID, check id or dictionary key, also with real ids in the link', () => {
    expect(unreadable(text)).toEqual([]);
    expect(text).not.toMatch(/\b(M365|WIN|MAC|LIN|SYS|DNS|TLS|SSH|WEB)-\d{3}\b/);
    expect(text).not.toMatch(/undefined|null/);
  });

  it('calls a check by its name and drops an internal id from the service\'s words', () => {
    const value = ticketText({ finding: finding({ checkId: 'M365-005', subject: { type: 'tenant', key: 't', displayName: null, deviceId: null } }),
      customer: 'Fjord AS', subject: 'Hele tenanten', origin,
      explanation: `For mange administratorer. Roller utenfor policyen for M365-002: ${organizationId}.` }, t);
    expect(value).toContain(`Hva er galt: For mange administratorer. Roller utenfor policyen for «${dictionaries.nb['check.M365-002']}»: .`);
    expect(value).not.toContain(organizationId);
  });

  it('falls back to the title and leaves out what it does not have', () => {
    const value = ticketText({ finding: finding({ checkId: 'WIN-021' }), subject: 'RESEPSJON-02 C:', explanation: null, origin }, t);
    expect(value.split('\n')[0]).toBe('BitLocker på systemdisken er ikke slått på (RESEPSJON-02 C:)');
    expect(value).toContain('Hva er galt: BitLocker på systemdisken er ikke slått på');
    expect(value).not.toContain('Hvorfor det er viktig');
  });

  it('says why it matters for a check the portal explains', () => {
    const why = dictionaries.nb['controls.disk-encryption.why'];
    expect(why).toBeTruthy();
    expect(ticketText({ finding: finding(), subject: 'PC', origin }, t)).toContain(`Hvorfor det er viktig: ${why}`);
  });

  it('does not repeat the customer or a name the title already has', () => {
    expect(ticketText({ finding: finding(), customer: 'Fjord AS', subject: 'Fjord AS', origin }, t).split('\n')[0])
      .toBe('Fjord AS: BitLocker på systemdisken er ikke slått på');
    expect(ticketText({ finding: finding({ title: 'BitLocker er av på RESEPSJON-02' }), customer: 'Fjord AS', subject: 'RESEPSJON-02', origin }, t).split('\n')[0])
      .toBe('Fjord AS: BitLocker er av på RESEPSJON-02');
  });

  it('says how the fix is confirmed for each way a check gets a new answer', () => {
    const confirm = (patch: Partial<Finding>) => ticketText({ finding: finding(patch), subject: 'x', origin }, t).split('\n')
      .find((line) => line.startsWith('Slik bekreftes'));
    const noDevice = { type: 'tenant', key: 't', displayName: null, deviceId: null } as const;
    expect(confirm({ checkId: 'M365-003', subject: noDevice })).toContain('innsamling fra Microsoft 365');
    expect(confirm({ checkId: 'SYS-007', subject: noDevice })).toContain('neste planlagte vurdering');
    expect(confirm({ checkId: 'DNS-001', subject: noDevice })).toContain('ny ekstern kontroll');
  });
});

describe('link back to the finding', () => {
  it('opens the same finding and carries no GUID', () => {
    const url = findingLink(origin, finding());
    expect(url).toBe(`${origin}/findings?finding=11111111222243338444555555555555.aaaaaaaabbbb4ccc8dddeeeeeeeeeeee`);
    expect(findingFromLink(new URL(url).searchParams.get('finding'))).toEqual({ organizationId, findingId });
  });

  it.each([null, '', 'junk', 'abc.def', `${organizationId}.${findingId}`, `${'g'.repeat(32)}.${'a'.repeat(32)}`])('ignores %s', (value) => {
    expect(findingFromLink(value)).toBeNull();
  });
});

describe('what a technician pastes', () => {
  const ok = (url: string, number: string) => ({ kind: 'ok', url, number });

  it('takes a ticket number and makes the Atera page of it', () => {
    expect(parseAteraLink('48213')).toEqual(ok('https://app.atera.com/new/ticket/48213', '48213'));
    expect(parseAteraLink('  #48213 ')).toEqual(ok('https://app.atera.com/new/ticket/48213', '48213'));
  });

  it('takes the page of a ticket', () => {
    expect(parseAteraLink('https://app.atera.com/new/ticket/48213')).toEqual(ok('https://app.atera.com/new/ticket/48213', '48213'));
    expect(parseAteraLink('https://APP.ATERA.COM/new/ticket/48213/')).toEqual(ok('https://app.atera.com/new/ticket/48213/', '48213'));
    expect(parseAteraLink('https://app.atera.com:443/new/tickets/7/comments')).toEqual(ok('https://app.atera.com/new/tickets/7/comments', '7'));
  });

  it('takes the ticket, not another number, from a longer path', () => {
    expect(parseAteraLink('https://app.atera.com/new/customer/123/ticket/48213')).toMatchObject({ number: '48213' });
    expect(parseAteraLink('https://app.atera.com/new/support/48213')).toMatchObject({ number: '48213' });
  });

  it('drops a query and a fragment, which the service refuses', () => {
    expect(parseAteraLink('https://app.atera.com/new/ticket/48213?tab=notes#top')).toEqual(ok('https://app.atera.com/new/ticket/48213', '48213'));
    expect(parseAteraLink('https://app.atera.com/Admin#/ticket/48213')).toEqual(ok('https://app.atera.com/new/ticket/48213', '48213'));
  });

  it.each(['', '   '])('treats %j as empty', (value) => {
    expect(parseAteraLink(value)).toEqual({ kind: 'empty' });
  });

  it.each([
    'hei', '12', '1234567890123', '48213 48214', 'ticket 48213', 'app.atera.com/new/ticket/48213',
    'http://app.atera.com/new/ticket/48213', 'https://app.atera.com.evil.test/new/ticket/48213',
    'https://app.atera.com@evil.test/new/ticket/48213', 'https://user:password@app.atera.com/new/ticket/48213',
    'https://app.atera.com:8443/new/ticket/48213', 'https://app.atera.com/', 'https://app.atera.com/new/tickets',
    'https://evil.test/new/ticket/48213', 'https://app.atera.com\\new\\ticket\\48213', 'https://app.atera.com/new/ticket/48213\u0000',
    'javascript:alert(48213)',
    `https://app.atera.com/new/ticket/48213/${'a'.repeat(1000)}`,
  ])('refuses %s', (value) => {
    expect(parseAteraLink(value)).toEqual({ kind: 'invalid' });
  });

  it('reads the number of a saved link and has none for another Atera page', () => {
    expect(ateraTicketNumber('https://app.atera.com/new/ticket/123')).toBe('123');
    expect(ateraTicketNumber('https://app.atera.com/new/dashboard')).toBeNull();
    expect(ateraTicketNumber('not a url')).toBeNull();
  });
});

describe('needsTicket', () => {
  const state = (technicalState: string, workflowState: string, ateraTicket: unknown = null) => ({ technicalState, workflowState, ateraTicket }) as Finding;

  it('offers a ticket only for what someone has to fix and nothing follows yet', () => {
    expect(needsTicket(state('open', 'new'))).toBe(true);
    expect(needsTicket(state('open', 'in_progress'))).toBe(true);
    expect(needsTicket(state('open', 'new', { url: 'https://app.atera.com/new/ticket/1' }))).toBe(false);
    expect(needsTicket(state('resolved', 'new'))).toBe(false);
    expect(needsTicket(state('open', 'risk_accepted'))).toBe(false);
    expect(needsTicket(state('open', 'suppressed'))).toBe(false);
  });
});

it('writes one ticket for a deviation on several PCs: scope, numbered steps without code marks, and the way back to the group', () => {
  const text = groupTicketText({
    organizationId, checkId: 'WIN-018', title: 'Påloggingspolicy oppfyller ikke standarden', customer: 'IRAS', subjects: ['GLENN', 'NILS2022'],
    risk: 'Korte passord gjør gjetting enklere.', steps: ['Kjør `net accounts`.', 'Sett terskel for WIN-018.'],
    route: finding({ checkId: 'WIN-018', subject: { type: 'device', key: 'd', displayName: 'GLENN', deviceId: 'd' } } as Partial<Finding>), origin,
  }, t);
  const lines = text.split('\n');
  expect(lines[0]).toBe('IRAS: Påloggingspolicy oppfyller ikke standarden');
  expect(text).toContain('Omfang: GLENN, NILS2022');
  expect(text).toContain('1. Kjør net accounts.');
  expect(text).toContain(`2. Sett terskel for «${t('check.WIN-018')}».`);
  expect(lines.at(-1)).toBe(`${t('ateraLink.text.link')}: ${origin}/organizations/${organizationId}/findings?check=WIN-018`);
  // The address carries the customer's id; the text a person reads does not.
  expect(unreadable(lines.slice(0, -1).join('\n'))).toEqual([]);
});

it('carries no hidden characters of the page into Atera', () => {
  const hidden = /[\u00a0\u2060]/;
  const text = groupTicketText({
    organizationId, checkId: 'WIN-010', title: 'Tilknytning', customer: 'Fjord Regnskap AS', subjects: ['KONTOR-01'], risk: t('findingHelp.WIN-010.risk'),
    facts: [`KONTOR-01${dot}Ikke tilknyttet`, `LAB-PC-02${dash}${formatDate('2026-12-14T12:00:00Z', 'nb-NO')}`],
    steps: t('findingHelp.WIN-010.steps').split('\n'),
    route: finding({ checkId: 'WIN-010', subject: { type: 'device', key: 'd', displayName: 'KONTOR-01', deviceId: 'd' } } as Partial<Finding>), origin,
  }, t);
  expect(t('findingHelp.WIN-010.steps')).toMatch(hidden);
  expect(text).not.toMatch(hidden);
  expect(text).toContain('KONTOR-01 · Ikke tilknyttet');
  expect(ticketText({ finding: finding(), customer: 'Fjord AS', subject: 'RESEPSJON-02 C:', origin, explanation: `Ledig${dash}4 %` }, t)).not.toMatch(hidden);
});
