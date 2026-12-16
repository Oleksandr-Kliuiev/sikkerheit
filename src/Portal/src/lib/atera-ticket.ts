import type { Finding } from '../api/types';
import { coreControls } from './core-policy';
import { plainSpaces } from './format';
import { verificationRoute } from './verification';

type Translate = (key: string, values?: Record<string, string | number>) => string;

const HOST = 'app.atera.com';
export const ATERA_HOME = `https://${HOST}/`;
const MAX_URL_LENGTH = 1000;
const ticketPage = (number: string) => `https://${HOST}/new/ticket/${number}`;

/** A risk decision ends the work on a finding: nobody is going to fix what the customer accepted or what does not apply. */
export const isDecided = (finding: Pick<Finding, 'workflowState'>) => finding.workflowState === 'risk_accepted' || finding.workflowState === 'suppressed';

type TrackedFinding = Pick<Finding, 'technicalState' | 'workflowState' | 'ateraTicket'> & Partial<Pick<Finding, 'reopenedAt'>>;
export const previousTicket = (finding: TrackedFinding) => Boolean(finding.ateraTicket && finding.reopenedAt &&
  Date.parse(finding.reopenedAt) > Date.parse(finding.ateraTicket.linkedAt));

/** Someone has to fix this and no ticket follows the work yet. */
export const needsTicket = (finding: TrackedFinding) =>
  finding.technicalState === 'open' && !isDecided(finding) && (!finding.ateraTicket || previousTicket(finding));

/** The ticket number in a path of an Atera page: the part after «ticket», otherwise the last number. */
function numberInPath(path: string): string | null {
  const parts = path.split('/').filter(Boolean);
  const ticket = parts.findIndex((part) => /^tickets?$/i.test(part));
  const next = ticket >= 0 ? parts[ticket + 1] : undefined;
  if (next && /^\d+$/.test(next)) return next;
  return parts.filter((part) => /^\d+$/.test(part)).at(-1) ?? null;
}

/** The number of a saved ticket link; a link to another Atera page has none. */
export function ateraTicketNumber(url: string): string | null {
  try {
    return numberInPath(new URL(url).pathname);
  } catch {
    return null;
  }
}

export type ParsedAteraLink = { kind: 'empty' } | { kind: 'invalid' } | { kind: 'ok'; url: string; number: string };

/**
 * What a technician pastes: the page of the ticket on Atera or only its number. The result is what the service accepts
 * (FindingAteraLink.Normalize): HTTPS on app.atera.com, no credentials, no query, no fragment. The extra parts of a link
 * copied from the address bar are dropped here, they never reach the service.
 */
export function parseAteraLink(value: string): ParsedAteraLink {
  const text = value.trim();
  if (!text) return { kind: 'empty' };
  const bare = /^#?(\d{3,12})$/.exec(text);
  if (bare) return { kind: 'ok', url: ticketPage(bare[1]!), number: bare[1]! };
  if (text.length > MAX_URL_LENGTH || /[\s\\\p{Cc}]/u.test(text)) return { kind: 'invalid' };
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return { kind: 'invalid' };
  }
  if (url.protocol !== 'https:' || url.hostname !== HOST || url.port !== '' || url.username !== '' || url.password !== '') {
    return { kind: 'invalid' };
  }
  const inPath = numberInPath(url.pathname);
  if (inPath) return { kind: 'ok', url: `https://${HOST}${url.pathname}`, number: inPath };
  // Older Atera pages keep the ticket after the # (…/Admin#/ticket/48213); the service does not take a fragment.
  const inFragment = numberInPath(url.hash.slice(1));
  return inFragment ? { kind: 'ok', url: ticketPage(inFragment), number: inFragment } : { kind: 'invalid' };
}

const compactId = (id: string) => id.replaceAll('-', '');
const fullId = (hex: string) => `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;

/** The way back from the ticket: opens the panel of this finding in the shared queue. */
export function findingLink(origin: string, finding: Pick<Finding, 'id' | 'organizationId'>): string {
  return `${origin}/findings?finding=${compactId(finding.organizationId)}.${compactId(finding.id)}`;
}

export function findingFromLink(value: string | null): { organizationId: string; findingId: string } | null {
  const match = value ? /^([0-9a-f]{32})\.([0-9a-f]{32})$/i.exec(value) : null;
  return match ? { organizationId: fullId(match[1]!), findingId: fullId(match[2]!) } : null;
}

const CHECK_ID = /\b(?:M365|WIN|MAC|LIN|SYS|DNS|TLS|SSH|WEB)-\d{3}\b/g;
const GUID = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;

/** The ticket is read by people: a check is called by its name and internal ids stay in the portal. */
function plain(text: string, t: Translate): string {
  return text.replace(CHECK_ID, (id) => `«${t(`check.${id}`)}»`).replace(GUID, '').replace(/[ \t]{2,}/g, ' ').trim();
}

export interface TicketTextInput {
  finding: Pick<Finding, 'id' | 'organizationId' | 'checkId' | 'title' | 'subject' | 'recommendation'>;
  /** The customer's name; the subject line starts with it. */
  customer?: string;
  /** The PC, account or tenant in words (subjectText). */
  subject: string;
  /** The explanation of the current assessment: what is wrong on this PC or account. */
  explanation?: string | null;
  origin: string;
}

/** Why a check matters, for the checks the portal explains on «Kontrollene» (the core controls). */
function whyItMatters(checkId: string, t: Translate): string | null {
  const control = coreControls.find((item) => (item.checks as string[]).includes(checkId));
  if (!control) return null;
  const key = `controls.${control.slug}.why`;
  const text = t(key);
  return text === key ? null : text;
}

/**
 * The text for the Atera ticket. The first line works as its title. The language is the technician's, so the labels
 * and the service's own title and recommendation agree.
 */
export function ticketText({ finding, customer, subject, explanation, origin }: TicketTextInput, t: Translate): string {
  const title = plain(finding.title, t);
  const why = whyItMatters(finding.checkId, t);
  const what = plain(explanation?.trim() || finding.title, t);
  const named = !subject || subject === customer || title.includes(subject);
  const heading = [customer ? `${customer}: ${title}` : title, named ? '' : `(${subject})`].filter(Boolean).join(' ');
  return plainSpaces([
    heading,
    '',
    `${t('findings.subject')}: ${subject}`,
    `${t('ateraLink.text.what')}: ${what}`,
    ...(why ? [`${t('ateraLink.text.why')}: ${plain(why, t)}`] : []),
    `${t('ateraLink.text.fix')}: ${plain(finding.recommendation, t)}`,
    `${t('ateraLink.text.confirm')}: ${t(`ateraLink.confirmBy.${verificationRoute(finding).kind}`)}`,
    t('ateraLink.text.close'),
    '',
    `${t('ateraLink.text.link')}: ${findingLink(origin, finding)}`,
  ].join('\n'));
}

export interface GroupTicketInput {
  organizationId: string;
  checkId: Finding['checkId'];
  title: string;
  customer?: string;
  /** The PCs or accounts in words, in the order of the facts table. */
  subjects: string[];
  facts?: string[];
  requirement?: string | null;
  links?: { finding: Finding; subject: string }[];
  /** Why the deviation matters (the risk of the dialog). */
  risk: string | null;
  steps: string[];
  route: Finding;
  origin: string;
}

/** The deviation of a check at a customer, as one row in the list and one dialog; the way back from a group ticket. */
export function groupLink(origin: string, organizationId: string, checkId: string): string {
  return `${origin}/organizations/${encodeURIComponent(organizationId)}/findings?check=${encodeURIComponent(checkId)}`;
}

/** One ticket for a check on several PCs or accounts: the scope, the risk, the numbered steps and the way back. */
export function groupTicketText({ organizationId, checkId, title, customer, subjects, facts = [], links, requirement, risk, steps, route, origin }: GroupTicketInput, t: Translate): string {
  const heading = plain(customer ? `${customer}: ${title}` : title, t);
  return plainSpaces([
    heading,
    '',
    `${t('ateraLink.text.scope')}: ${subjects.join(', ')}`,
    ...facts,
    ...(requirement ? [requirement] : []),
    ...(risk ? [`${t('ateraLink.text.why')}: ${plain(risk, t)}`] : []),
    `${t('ateraLink.text.fix')}:`,
    ...steps.map((step, index) => `${index + 1}. ${checkId === 'WIN-017' ? step.replaceAll('`', '') : plain(step.replaceAll('`', ''), t)}`),
    `${t('ateraLink.text.confirm')}: ${t(`ateraLink.confirmBy.${verificationRoute(route).kind}`)}`,
    t('ateraLink.text.close'),
    '',
    ...(links ? links.map(({ finding, subject }) =>
      `${t('ateraLink.text.link')} (${subject}): ${findingLink(origin, finding)}`) : [`${t('ateraLink.text.link')}: ${groupLink(origin, organizationId, checkId)}`]),
  ].join('\n'));
}
