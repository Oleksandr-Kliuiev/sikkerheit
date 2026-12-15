import { coreControls } from './core-policy';

type Translate = (key: string, values?: Record<string, string | number>) => string;

/** What the dialog of a deviation explains: the risk, how to check by hand, the steps, and what closes it. */
export interface FindingHelp {
  risk: string | null;
  /** May hold `code` between backticks: a command to run or a setting path. */
  verify: string | null;
  steps: string[];
  closes: string | null;
  note: string | null;
}

/** Checks with their own texts in the portal (findingHelp.<check>.*); the list is checked against the dictionaries in tests. */
export const helpedChecks = [
  'DNS-001', 'DNS-002', 'DNS-003', 'DNS-004', 'DNS-005', 'LIN-001', 'LIN-002', 'LIN-007', 'LIN-008', 'M365-001',
  'M365-002', 'M365-003', 'M365-004', 'M365-005', 'M365-006', 'M365-008', 'M365-009', 'M365-010', 'M365-011',
  'M365-012', 'MAC-001', 'MAC-002', 'MAC-003', 'MAC-004', 'MAC-005', 'MAC-009', 'SSH-001', 'SYS-002', 'SYS-003',
  'SYS-004', 'SYS-005', 'SYS-006', 'SYS-007', 'SYS-008', 'SYS-009', 'SYS-010', 'SYS-011', 'SYS-012', 'TLS-001',
  'TLS-002', 'TLS-003', 'TLS-004', 'TLS-005', 'WEB-001', 'WEB-002', 'WEB-003', 'WIN-001', 'WIN-002', 'WIN-003',
  'WIN-004', 'WIN-005', 'WIN-006', 'WIN-007', 'WIN-008', 'WIN-009', 'WIN-010', 'WIN-012', 'WIN-013', 'WIN-014',
  'WIN-016', 'WIN-017', 'WIN-018', 'WIN-019', 'WIN-020', 'WIN-021', 'WIN-022', 'WIN-023', 'WIN-024', 'WIN-025',
  'WIN-026', 'MAC-011', 'WIN-027', 'MAC-012', 'WIN-028', 'WIN-029', 'WIN-030', 'WIN-031', 'WIN-032', 'WIN-033', 'MAC-013', 'WIN-034', 'WIN-035', 'MAC-006', 'MAC-014', 'MAC-015',
] as const;

function text(t: Translate, key: string): string | null {
  const value = t(key);
  return value === key || value.trim() === '' ? null : value;
}

/**
 * The help of a check. Own texts first; a core control falls back to the texts of «Kontrollene» (why, fix, verify), and
 * a check without either to the service's recommendation. An empty part is left out, never shown as a blank heading.
 */
export function findingHelp(checkId: string, recommendation: string, t: Translate): FindingHelp {
  const own = (part: string) => text(t, `findingHelp.${checkId}.${part}`);
  const control = coreControls.find((item) => (item.checks as string[]).includes(checkId));
  const fromControl = (part: string) => (control ? text(t, `controls.${control.slug}.${part}`) : null);
  const steps = own('steps')?.split('\n').map((step) => step.trim()).filter(Boolean)
    ?? [fromControl('fix') ?? recommendation].filter((step): step is string => Boolean(step?.trim()));
  return {
    risk: own('risk') ?? fromControl('why'),
    verify: own('verify'),
    steps,
    closes: own('closes') ?? text(t, 'findingHelp.closesDefault'),
    note: own('note'),
  };
}

/** A command longer than this does not fit a line of text: it is a block of its own, selected whole with one click. */
const longCommand = 60;

export interface CodePart {
  text: string;
  code: boolean;
  /** A long command stands on its own, under the words about it. */
  block?: true;
  /** What touches a short command, a bracket or a full stop, and goes to the next line with it. */
  before?: string;
  after?: string;
}

/**
 * Splits `code` out of a text so it can be shown as code. Around a block the bracket before it and the punctuation after
 * it would stand alone on a line, so they are left out.
 */
export function codeParts(value: string): CodePart[] {
  const parts: CodePart[] = [];
  let rest = 0;
  const words = (text: string) => { if (text) parts.push({ text, code: false }); };
  for (const match of value.matchAll(/([^\s`]*)`([^`]+)`([^\s`]*)/g)) {
    const [whole, before = '', text = '', after = ''] = match;
    const lead = value.slice(rest, match.index);
    rest = match.index + whole.length;
    if (text.length > longCommand) {
      words((lead + before).replace(/\s*\($/, ''));
      parts.push({ text, code: true, block: true });
      rest -= after.length;
      rest += /^[).,;:]*\s*/.exec(value.slice(rest))![0].length;
    } else {
      words(lead);
      parts.push({ text, code: true, ...(before && { before }), ...(after && { after }) });
    }
  }
  words(value.slice(rest));
  return parts;
}
