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
  'M365-001', 'M365-006', 'SYS-003', 'SYS-004', 'WIN-007', 'WIN-008', 'WIN-010', 'WIN-016', 'WIN-017', 'WIN-018', 'WIN-020',
  'WIN-021', 'WIN-022', 'WIN-024',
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

/** Splits `code` out of a text so it can be shown as code. */
export function codeParts(value: string): { text: string; code: boolean }[] {
  return value.split('`').map((part, index) => ({ text: part, code: index % 2 === 1 })).filter((part) => part.text !== '');
}
