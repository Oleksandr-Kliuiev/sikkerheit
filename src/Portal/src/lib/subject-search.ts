import type { Device, Finding } from '../api/types';

/** A PC or an account found by «Søk eller gå til». */
export interface SubjectHit {
  kind: 'device' | 'account';
  key: string;
  title: string;
  organizationId: string;
  /** Open deviations on this PC (its volumes included) or on this account. */
  open: number;
  to: string;
}

const customer = (organizationId: string) => `/organizations/${encodeURIComponent(organizationId)}`;

/**
 * PCs and accounts whose name contains the query. A PC opens its dialog on the customer's «Enheter»; an account opens its
 * own list of open deviations at that customer. Accounts are known only through their open deviations:
 * the service keeps no list of the accounts that are fine.
 */
export function searchSubjects(
  text: string,
  devices: readonly { organizationId: string; devices: readonly Pick<Device, 'id' | 'displayName'>[] }[],
  findings: readonly Pick<Finding, 'organizationId' | 'checkId' | 'subject' | 'severity' | 'openedAt'>[],
  customers?: ReadonlyMap<string, string>,
): SubjectHit[] {
  const q = text.trim().toLowerCase();
  if (q.length < 2) return [];
  const words = q.split(/\s+/);
  function matches(name: string, id: string) {
    const title = name.toLowerCase();
    const customerName = customers?.get(id)?.toLowerCase() ?? '';
    return words.some((word) => title.includes(word)) &&
      words.every((word) => title.includes(word) || customerName.includes(word));
  }
  const openByDevice = new Map<string, number>();
  const accounts = new Map<string, { title: string; organizationId: string; findings: typeof findings[number][] }>();
  for (const finding of findings) {
    const { subject } = finding;
    if (subject.deviceId) openByDevice.set(subject.deviceId, (openByDevice.get(subject.deviceId) ?? 0) + 1);
    if (subject.type !== 'user') continue;
    const key = `${finding.organizationId}:${subject.key}`;
    const entry = accounts.get(key) ?? { title: subject.displayName ?? subject.key, organizationId: finding.organizationId, findings: [] };
    entry.findings.push(finding);
    accounts.set(key, entry);
  }
  const hits: SubjectHit[] = [];
  for (const { organizationId, devices: list } of devices) {
    for (const device of list) {
      if (!matches(device.displayName, organizationId)) continue;
      hits.push({
        kind: 'device', key: `device:${device.id}`, title: device.displayName, organizationId, open: openByDevice.get(device.id) ?? 0,
        to: `${customer(organizationId)}/devices?device=${encodeURIComponent(device.id)}`,
      });
    }
  }
  for (const [key, account] of accounts) {
    if (!matches(account.title, account.organizationId)) continue;
    hits.push({
      kind: 'account', key: `account:${key}`, title: account.title, organizationId: account.organizationId, open: account.findings.length,
      to: `${customer(account.organizationId)}/findings?account=${encodeURIComponent(account.findings[0]!.subject.key)}`,
    });
  }
  // A name that starts with the query comes before one that only contains it; then by name.
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  return hits.sort((a, b) =>
    Number(!a.title.toLowerCase().startsWith(q)) - Number(!b.title.toLowerCase().startsWith(q)) || collator.compare(a.title, b.title));
}
