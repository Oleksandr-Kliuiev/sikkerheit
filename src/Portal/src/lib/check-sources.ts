import type { PolicyConfiguration } from '../api/types';

/** Where a check's answer comes from, in the words of «Slik fungerer Sikkerheit». */
export type CheckSource = 'agent' | 'm365' | 'atera' | 'open' | 'backup' | 'directory';

/** The standard of every client (owner decisions 2026-11-30 and 2026-12-01); a client's policy may only collect more often. */
export const STANDARD_SCAN_HOURS = 4;
export const STANDARD_M365_HOUR = 3;

export function sourceOf(checkId: string): CheckSource {
  if (checkId.startsWith('M365-')) return 'm365';
  if (checkId === 'SYS-004') return 'atera';
  if (checkId === 'SYS-005' || checkId === 'SYS-006') return 'backup';
  if (checkId === 'SYS-011' || checkId === 'SYS-012') return 'directory';
  // SPF/DKIM/DMARC of the tenant's domains and the external domain checks read public DNS.
  if (checkId === 'SYS-009' || /^(DNS|TLS|SSH|WEB)-/.test(checkId)) return 'open';
  // SYS-001…003 and the rest are judged from what the program on the PC reports (SYS-003 against Microsoft's update list).
  return 'agent';
}

/** How often a check gets new data, as a dictionary key and its values; the policy's own schedule where it has one. */
export function frequencyOf(checkId: string, policy?: PolicyConfiguration): { key: string; values?: Record<string, string | number> } {
  const source = sourceOf(checkId);
  if (source === 'agent') return { key: 'how.often.pcsWhen', values: { hours: Math.min(policy?.agent.scanIntervalHours ?? STANDARD_SCAN_HOURS, STANDARD_SCAN_HOURS) } };
  if (source === 'm365') return { key: 'how.often.m365When', values: { hour: String(policy?.m365.collectionHourLocal ?? STANDARD_M365_HOUR).padStart(2, '0') } };
  if (source === 'atera') return { key: 'how.often.ateraWhen' };
  if (source === 'open') return { key: 'how.often.domainsWhen' };
  // Backups and the domain controller report when their own upload runs; Sikkerheit does not fetch them on a schedule.
  return { key: 'how.often.uploadWhen' };
}
