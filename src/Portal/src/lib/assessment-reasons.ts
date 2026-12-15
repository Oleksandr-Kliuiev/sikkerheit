import type { Assessment } from '../api/types';
import { formatDateTime } from './format';

type Translate = (key: string, values?: Record<string, string | number>) => string;
export const withReasons = new Set(['WIN-007', 'WIN-008', 'WIN-017', 'WIN-018', 'WIN-020', 'SYS-005', 'SYS-006']);
/** What a rule against attacks (ASR) does on the PC, in words: facts.asr.<mode>. */
const ruleModes = new Set(['audit', 'warn', 'disabled', 'block']);
const labels: Record<string, string> = {
  admin: 'adminMembers', cloudProtection: 'cloud', tamperProtected: 'tamper', blockAtFirstSeen: 'firstSeen',
  puaProtection: 'pua', exclusionCount: 'exclusions', asr: 'asr', uacEnabled: 'uac', inactivitySeconds: 'inactivity',
  minimumPasswordLength: 'minLength', lockoutThreshold: 'lockout', password: 'accountsWithoutPassword',
};

export function reasonLines(a: Assessment, t: Translate, locale: string, sid = (value: string) => value): string[] {
  if (a.result !== 'fail') return [];
  return (a.reasons ?? []).map(({ code, subject, actual, required }) => {
    const label = t(labels[code] ? `facts.col.${labels[code]}` : `cause.${code}`);
    const who = subject === code || subject === a.checkId ? '' : `${subject.startsWith('S-') ? sid(subject) : subject} · `;
    function display(value: string) {
      if (value === 'on' || value === 'off') return t(`facts.value.${value}`);
      // The service sends this one as UTC without a zone («2026-12-06 07:14»).
      const since = code === 'rebootSince' ? Date.parse(value.replace(' ', 'T') + ':00Z') : NaN;
      if (Number.isFinite(since)) return formatDateTime(new Date(since).toISOString(), locale);
      if (code === 'asr' && ruleModes.has(value)) return t(`facts.asr.${value}`);
      if (value.includes('T') && Number.isFinite(Date.parse(value))) return formatDateTime(value, locale);
      if (code === 'inactivitySeconds') return value + ' s';
      if (code === 'backupAge') return value + ' h';
      if (code === 'restoreAge' || code === 'retention') return t('cause.days', { count: value });
      return value;
    }
    const limit = ['minimumPasswordLength', 'retention'].includes(code) ? '≥ ' :
      ['inactivitySeconds', 'lockoutThreshold', 'exclusionCount', 'backupAge', 'restoreAge'].includes(code) ? '≤ ' : '';
    const measured = actual == null ? null : display(actual);
    // «Venter på omstart siden 6. desember» is one sentence; the other labels are a name with its value after a dot.
    const values = [...(code === 'rebootSince' && measured ? [`${label} ${measured}`] : [label, measured]),
      required == null ? null : t('cause.required', { value: limit + display(required) })];
    return who + values.filter(Boolean).join(' · ');
  });
}
