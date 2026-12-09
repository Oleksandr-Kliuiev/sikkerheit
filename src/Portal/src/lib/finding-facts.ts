import type { components } from '../api/schema';
import type { Assessment, Finding } from '../api/types';

type Translate = (key: string, values?: Record<string, string | number>) => string;
type Evidence = Record<string, unknown>;
type DeviceCheckReview = components['schemas']['DeviceCheckReview'];

/** One cell of the facts table; `bad` marks the value that breaks the standard. */
export interface FactCell {
  text: string;
  bad?: boolean;
  /** SIDs, ids and versions: shown in the monospace face. */
  mono?: boolean;
}

export interface FactRow {
  finding: Finding;
  subject: string;
  cells: FactCell[];
}

export interface FactTable {
  /** Column headings after the subject column. */
  columns: string[];
  rows: FactRow[];
}

export interface FactInput {
  findings: Finding[];
  /** The current assessment of each finding's subject, by finding id. */
  assessments: Map<string, Assessment | null | undefined>;
  /** Parameters of the check in the customer's policy (or the standard). */
  parameters: Record<string, unknown>;
  /** WIN-016: the software review of each PC, by device id. */
  reviews?: Map<string, DeviceCheckReview | undefined>;
  subject: (finding: Finding) => string;
  t: Translate;
  locale: string;
  now?: number;
}

const record = (value: unknown): Evidence => (value && typeof value === 'object' && !Array.isArray(value) ? value as Evidence : {});
const list = (value: unknown): Evidence[] => (Array.isArray(value) ? value.map(record) : []);
const num = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null);
const bool = (value: unknown): boolean | null => (typeof value === 'boolean' ? value : null);
const str = (value: unknown): string | null => (typeof value === 'string' && value !== '' ? value : null);

function dateText(value: unknown, locale: string): string | null {
  const text = str(value);
  if (!text || Number.isNaN(Date.parse(text))) return null;
  return new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short', year: 'numeric' }).format(new Date(text));
}

/** The relative id at the end of a SID: 500 is the built-in administrator, 1000+ are accounts made on the PC. */
export const relativeId = (sid: string) => sid.split('-').at(-1) ?? sid;

type Columns = (input: FactInput) => string[];
type Cells = (evidence: Evidence, finding: Finding, input: FactInput) => FactCell[];

const unknown = (t: Translate): FactCell => ({ text: t('facts.value.unknown') });

function onOff(value: boolean | null, required: boolean, t: Translate): FactCell {
  if (value === null) return unknown(t);
  return { text: t(value ? 'facts.value.on' : 'facts.value.off'), bad: required && !value };
}

const formatters: Partial<Record<Finding['checkId'], { columns: Columns; cells: Cells }>> = {
  'M365-001': {
    columns: ({ t }) => [t('facts.col.methods'), t('facts.col.accountEnabled')],
    cells: (e, _f, { t }) => {
      const methods = Array.isArray(e.methodKinds) ? e.methodKinds.filter((m): m is string => typeof m === 'string') : [];
      const onlyPassword = methods.every((m) => m === 'password');
      return [
        { text: onlyPassword ? t('facts.value.passwordOnly') : methods.join(', '), bad: onlyPassword },
        { text: t(bool(e.accountEnabled) ? 'facts.value.yes' : 'facts.value.no') },
      ];
    },
  },
  'M365-006': {
    columns: ({ t }) => [t('facts.col.consentPolicies')],
    cells: (e, _f, { t }) => {
      const policies = Array.isArray(e.permissionGrantPolicies) ? e.permissionGrantPolicies.filter((p): p is string => typeof p === 'string') : [];
      return [policies.length ? { text: policies.join(', '), mono: true, bad: true } : { text: t('facts.value.none') }];
    },
  },
  'WIN-007': {
    columns: ({ t }) => [t('facts.col.lastBoot'), t('facts.col.daysSinceBoot'), t('facts.col.rebootRequired')],
    cells: (e, _f, { t, locale, now = Date.now(), parameters }) => {
      const boot = str(e.lastBootAt);
      const days = boot ? Math.max(0, Math.floor((now - Date.parse(boot)) / 86_400_000)) : null;
      const warn = num(parameters.warnDays) ?? 3;
      return [
        { text: dateText(boot, locale) ?? t('facts.value.unknown') },
        days === null ? unknown(t) : { text: String(days), bad: days > warn },
        { text: t(bool(e.rebootRequired) ? 'facts.value.yes' : 'facts.value.no'), bad: bool(e.rebootRequired) === true },
      ];
    },
  },
  'WIN-008': {
    columns: ({ t }) => [t('facts.col.adminMembers'), t('facts.col.sids')],
    cells: (e, _f, { t }) => {
      const members = list(e.members).filter((m) => m.kind !== 'builtin_administrator' && m.kind !== 'well_known');
      const counts = new Map<string, number>();
      for (const member of members) counts.set(String(member.kind), (counts.get(String(member.kind)) ?? 0) + 1);
      const summary = [...counts].map(([kind, count]) => t(`facts.member.${kind}.${count === 1 ? 'one' : 'other'}`, { count })).join(', ');
      return [
        { text: summary || t('facts.value.none'), bad: members.length > 0 },
        { text: members.map((m) => String(m.sid)).join('\n') || '—', mono: true },
      ];
    },
  },
  'WIN-010': {
    columns: ({ t }) => [t('facts.col.joinType'), t('facts.col.tenant')],
    cells: (e, _f, { t }) => [
      { text: t(`facts.join.${str(e.joinType) ?? 'unknown'}`), bad: e.joinType === 'not_joined' || e.joinType === 'domain_joined' },
      { text: str(e.tenantId) ?? '—', mono: Boolean(str(e.tenantId)) },
    ],
  },
  'WIN-017': {
    columns: ({ t }) => [t('facts.col.pua'), t('facts.col.tamper'), t('facts.col.cloud'), t('facts.col.asr')],
    cells: (e, _f, { t, parameters }) => {
      const asr = list(e.asrRules).filter((rule) => rule.action === 'block' || rule.action === 'warn' || rule.action === 'audit');
      const required = Array.isArray(parameters.requiredAsrRuleIds) ? parameters.requiredAsrRuleIds.length : 0;
      return [
        onOff(bool(e.puaProtection), parameters.requirePuaProtection !== false, t),
        onOff(bool(e.tamperProtected), parameters.requireTamperProtection !== false, t),
        onOff(bool(e.cloudProtection), parameters.requireCloudProtection !== false, t),
        { text: t('facts.value.rules', { count: asr.length }), bad: asr.length < required },
      ];
    },
  },
  'WIN-018': {
    columns: ({ t }) => [t('facts.col.inactivity'), t('facts.col.minLength'), t('facts.col.lockout'), t('facts.col.uac')],
    cells: (e, _f, { t, parameters }) => {
      const maxInactivity = num(parameters.maxInactivitySeconds) ?? 900;
      const minLength = num(parameters.minimumPasswordLength) ?? 14;
      const maxLockout = num(parameters.maxLockoutThreshold) ?? 10;
      const inactivity = num(e.inactivitySeconds);
      const length = num(e.minimumPasswordLength);
      const lockout = num(e.lockoutThreshold);
      return [
        inactivity === null ? unknown(t) : inactivity === 0 ? { text: t('facts.value.notSet'), bad: true }
          : { text: t('facts.value.minutes', { count: Math.round(inactivity / 60) }), bad: inactivity > maxInactivity },
        length === null ? unknown(t) : { text: t('facts.value.characters', { count: length }), bad: length < minLength },
        lockout === null ? unknown(t) : lockout === 0 ? { text: t('facts.value.notSet'), bad: true }
          : { text: t('facts.value.afterAttempts', { count: lockout }), bad: lockout > maxLockout },
        onOff(bool(e.uacEnabled), parameters.requireUac !== false, t),
      ];
    },
  },
  'WIN-020': {
    columns: ({ t }) => [t('facts.col.accountsWithoutPassword'), t('facts.col.sids')],
    cells: (e, _f, { t }) => {
      const accounts = list(e.accounts).filter((a) => a.disabled === false
        && (a.passwordRequired === false || relativeId(String(a.sid)) === '501'));
      return [
        { text: accounts.map((a) => t('facts.value.localAccount', { rid: relativeId(String(a.sid)) })).join(', ') || t('facts.value.none'),
          bad: accounts.length > 0 },
        { text: accounts.map((a) => String(a.sid)).join('\n') || '—', mono: true },
      ];
    },
  },
  'WIN-021': {
    columns: ({ t }) => [t('facts.col.lapsPolicy'), t('facts.col.passwordAge'), t('facts.col.lastBackup')],
    cells: (e, _f, { t, locale, parameters }) => {
      const source = str(e.policySource) ?? 'none';
      const age = num(e.passwordAgeDays);
      const maxAge = num(parameters.maxPasswordAgeDays) ?? 30;
      return [
        { text: t(`facts.laps.${source}`), bad: source === 'none' || source === 'legacy' },
        age === null ? { text: '—' } : { text: t('facts.value.days', { count: age }), bad: age > maxAge },
        { text: dateText(e.lastBackupAt, locale) ?? '—', bad: !str(e.lastBackupAt) && source !== 'none' },
      ];
    },
  },
  'WIN-022': {
    columns: ({ t }) => [t('facts.col.vbs'), t('facts.col.hvci'), t('facts.col.credentialGuard')],
    cells: (e, _f, { t, parameters }) => [
      onOff(bool(e.vbsRunning), parameters.requireVbs !== false, t),
      onOff(bool(e.hvciRunning), parameters.requireHvci !== false, t),
      onOff(bool(e.credentialGuardRunning), parameters.requireCredentialGuard === true, t),
    ],
  },
  'WIN-024': {
    columns: ({ t }) => [t('facts.col.broadRules'), t('facts.col.rulesInspected'), t('facts.col.unresolvedRules')],
    cells: (e, _f, { t }) => {
      const broad = num(e.broadManagementAllowCount);
      return [
        broad === null ? unknown(t) : { text: String(broad), bad: broad > 0 },
        { text: String(num(e.rulesInspected) ?? '—') },
        { text: String(num(e.unresolvedRuleCount) ?? '—') },
      ];
    },
  },
  'SYS-003': {
    columns: ({ t }) => [t('facts.col.build'), t('facts.col.updateLevel'), t('facts.col.expectedLevel'), t('facts.col.missingKb')],
    cells: (e, _f, { t }) => {
      const build = num(e.branchBuild);
      const ubr = num(e.ubr);
      return [
        { text: build === null ? '—' : ubr === null ? String(build) : `${build}.${ubr}`, mono: true },
        { text: str(e.deviceSecurityMonth) ?? t('facts.value.unknown'), bad: (num(e.monthsBehind) ?? 0) > 0 },
        { text: str(e.expectedSecurityMonth) ?? '—' },
        { text: str(e.missingKb) ?? '—', mono: Boolean(str(e.missingKb)), bad: Boolean(str(e.missingKb)) },
      ];
    },
  },
};

/** SYS-004: one row per Atera agent that has no Sikkerheit agent; the subject is the customer, not a PC. */
function coverageTable(input: FactInput): FactTable {
  const { t, findings, assessments } = input;
  const rows: FactRow[] = [];
  for (const finding of findings) {
    const evidence = record(assessments.get(finding.id)?.evidence);
    const missing = list(evidence.devices).filter((device) => device.agent === 'missing' || device.agent === 'stale');
    for (const device of missing) {
      rows.push({
        finding,
        subject: t('facts.value.ateraAgent', { id: String(device.ateraAgentId) }),
        cells: [{ text: t(`facts.agent.${String(device.agent)}`), bad: true }],
      });
    }
  }
  return { columns: [t('facts.col.agentState')], rows };
}

/**
 * SYS-009: one row per domain of the customer. SPF, DKIM and DMARC decide the result; MTA-STS and TLS reporting are facts
 * only (owner decision 2026-12-09) and are never marked as failing. Null means a domain without mail (no MX).
 */
function domainTable(input: FactInput): FactTable {
  const { t, findings, assessments, subject } = input;
  const mail = (value: unknown): FactCell => {
    const text = str(value) ?? 'unknown';
    return { text: t(`facts.mail.${text}`), bad: text === 'fail' };
  };
  const rows: FactRow[] = [];
  for (const finding of findings) {
    const assessment = assessments.get(finding.id);
    const domains = list(record(assessment?.evidence).domains);
    if (domains.length === 0) {
      rows.push({ finding, subject: subject(finding),
        cells: [{ text: assessment?.explanation ?? (assessments.has(finding.id) ? t('facts.value.noEvidence') : t('common.loading')) }] });
      continue;
    }
    for (const domain of domains) {
      const mtaSts = str(domain.mtaSts);
      const tlsRpt = str(domain.tlsRpt);
      rows.push({
        finding, subject: String(domain.name),
        cells: [mail(domain.spf), mail(domain.dkim), mail(domain.dmarc),
          // Older results have no MTA-STS/TLS-RPT yet: «—» until the next nightly check.
          { text: mtaSts ? t(`facts.mtaSts.${mtaSts}`) : domain.mtaSts === null ? t('facts.mail.noMail') : '—' },
          { text: tlsRpt ? t(`facts.tlsRpt.${tlsRpt}`) : domain.tlsRpt === null ? t('facts.mail.noMail') : '—' }],
      });
    }
  }
  return { columns: ['SPF', 'DKIM', 'DMARC', 'MTA-STS', t('facts.col.tlsRpt')], rows };
}

/** WIN-016: the outdated programs from the PC's software review (name, installed and current version). */
function softwareTable(input: FactInput): FactTable {
  const { t, findings, reviews, subject, assessments } = input;
  const rows = findings.map((finding): FactRow => {
    const deviceId = finding.subject.deviceId ?? finding.subject.key;
    const products = reviews?.get(deviceId)?.software?.products.filter((product) => product.status === 'outdated') ?? [];
    const names = products.map((product) => `${product.name} ${product.installedVersion ?? '?'} → ${product.targetVersion ?? '?'}`);
    return {
      finding, subject: subject(finding),
      cells: [names.length
        ? { text: names.join('\n'), bad: true, mono: true }
        : { text: assessments.get(finding.id)?.explanation ?? t('facts.value.unknown') }],
    };
  });
  return { columns: [t('facts.col.outdatedPrograms')], rows };
}

/**
 * The facts of a group as a table: one row per PC or account, the values the rule judged, the failing ones marked.
 * A check without its own columns shows the service's explanation of the current result.
 */
export function factTable(checkId: Finding['checkId'], input: FactInput): FactTable {
  if (checkId === 'SYS-004') return coverageTable(input);
  if (checkId === 'WIN-016') return softwareTable(input);
  if (checkId === 'SYS-009') return domainTable(input);
  const { t, findings, assessments, subject } = input;
  const formatter = formatters[checkId];
  if (!formatter) {
    return {
      columns: [t('facts.col.result')],
      rows: findings.map((finding) => ({
        finding, subject: subject(finding),
        cells: [{ text: assessments.get(finding.id)?.explanation ?? (assessments.has(finding.id) ? '—' : t('common.loading')) }],
      })),
    };
  }
  return {
    columns: formatter.columns(input),
    rows: findings.map((finding) => {
      const assessment = assessments.get(finding.id);
      const evidence = assessment?.evidence;
      // Expired evidence (older than 90 days) or no current result: the explanation is all the service still has.
      const cells = evidence ? formatter.cells(record(evidence), finding, input)
        : [{ text: assessment?.explanation ?? (assessments.has(finding.id) ? t('facts.value.noEvidence') : t('common.loading')) }];
      return { finding, subject: subject(finding), cells };
    }),
  };
}

export const hasFactColumns = (checkId: string) => checkId in formatters || ['SYS-004', 'SYS-009', 'WIN-016'].includes(checkId);
