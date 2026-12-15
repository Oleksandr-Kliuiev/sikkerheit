import { reasonLines, withReasons } from './assessment-reasons';
import { nonblockingAsr } from './finding-guidance';
import { arrow } from './format';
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
  /** The facts of `text` one by one when there are several, and what is said of all of them. */
  facts?: string[];
  note?: string;
}

/** Several facts under one another in a cell. */
function several(facts: string[]): Pick<FactCell, 'text' | 'facts'> {
  return { text: facts.join('\n'), ...(facts.length > 1 ? { facts } : {}) };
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
  evaluatedOnly?: boolean;
  /** The current results could not be read: a row says nothing about them instead of «Laster …» for good. */
  unread?: boolean;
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

/** Relative ids Windows and Active Directory always give the same account or group (facts.rid.<id>). */
const knownRelativeIds = new Set(['500', '501', '503', '504', '512', '513', '514', '515', '518', '519', '520']);

/**
 * The object id of an Entra account or group from its SID (S-1-12-1-a-b-c-d): the four numbers are the bytes of the id,
 * so the technician can look the account up in the Entra admin center.
 */
export function entraObjectId(sid: string): string | null {
  const match = /^S-1-12-1-(\d+)-(\d+)-(\d+)-(\d+)$/.exec(sid);
  if (!match) return null;
  const [a, b, c, d] = match.slice(1).map(Number) as [number, number, number, number];
  if ([a, b, c, d].some((part) => part > 0xffffffff)) return null;
  const hex = (value: number, length: number) => value.toString(16).padStart(length, '0');
  const bytes = (value: number) => [0, 8, 16, 24].map((shift) => hex((value >>> shift) & 0xff, 2)).join('');
  return `${hex(a, 8)}-${hex(b & 0xffff, 4)}-${hex(b >>> 16, 4)}-${bytes(c).slice(0, 4)}-${bytes(c).slice(4)}${bytes(d)}`;
}

/**
 * A SID with what can be said about it without the account name (the agent sends SIDs only): the name of a well-known
 * relative id, or the Entra object id.
 */
export function sidText(sid: string, t: Translate): string {
  const entra = entraObjectId(sid);
  if (entra) return `${sid}\n${t('facts.value.entraObject', { id: entra })}`;
  const rid = relativeId(sid);
  return sid.startsWith('S-1-5-21-') && knownRelativeIds.has(rid) ? `${sid}\n${t(`facts.rid.${rid}`)}` : sid;
}

/** The consent policies Microsoft ships (facts.consent.<kind>), by the id after «ManagePermissionGrantsForSelf.». */
const consentPolicyKinds: Record<string, string> = {
  'microsoft-user-default-legacy': 'legacy',
  'microsoft-user-default-recommended': 'recommended',
  'microsoft-user-default-low': 'low',
  'microsoft-user-default-allow-consent-apps': 'mailApps',
  'microsoft-user-default-allow-consent-mail-apps': 'mailApps',
};
const consentPrefix = 'ManagePermissionGrantsForSelf.';

/**
 * The latest check gave no answer (the collection timed out, the source is missing): the deviation stays open on the last
 * answered check, and the row says so instead of showing the reason as if it were the deviation.
 */
function unanswered(assessment: Assessment | null | undefined, t: Translate): FactCell | null {
  if (assessment?.result !== 'unknown') return null;
  return { text: t('facts.value.notCheckedNow', { reason: assessment.explanation }) };
}

/** A row without the facts of its check: what the service still knows, or that the read is on its way. */
function withoutFacts(finding: Finding, input: FactInput, answered: string): FactCell[] {
  const { assessments, t } = input;
  return [{ text: assessments.get(finding.id)?.explanation
    ?? (assessments.has(finding.id) ? answered : input.unread ? '—' : t('common.loading')) }];
}

/** The sign-in methods the collection tells apart (evidence.methodKinds), each with a name in facts.method.<kind>. */
export const methodKinds = ['password', 'microsoft_authenticator', 'fido2', 'windows_hello_for_business', 'platform_credential',
  'software_oath', 'hardware_oath', 'phone', 'external', 'email', 'temporary_access_pass', 'qr_code_pin', 'other'];
const methodName = (kind: string, t: Translate) => (methodKinds.includes(kind) ? t(`facts.method.${kind}`) : kind);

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
        { text: onlyPassword ? t('facts.value.passwordOnly') : methods.map((kind) => methodName(kind, t)).join(', '), bad: onlyPassword },
        { text: t(bool(e.accountEnabled) ? 'facts.value.yes' : 'facts.value.no') },
      ];
    },
  },
  'M365-006': {
    columns: ({ t }) => [t('facts.col.consentPolicies'), t('facts.col.consentPolicyIds')],
    cells: (e, _f, { t, parameters }) => {
      const policies = Array.isArray(e.permissionGrantPolicies) ? e.permissionGrantPolicies.filter((p): p is string => typeof p === 'string') : [];
      if (policies.length === 0) return [{ text: t('facts.value.none') }, { text: '—' }];
      const allowed = (Array.isArray(parameters.allowedPermissionGrantPolicies) ? parameters.allowedPermissionGrantPolicies : [])
        .map((policy) => String(policy).toLowerCase());
      const own = policies.filter((policy) => policy.startsWith(consentPrefix));
      const kind = (policy: string) => consentPolicyKinds[policy.slice(consentPrefix.length).toLowerCase()] ?? 'custom';
      // What the users may consent to, in words; the policies for resources an app owner manages are not user consent.
      const words = (own.length ? own : policies).map((policy) => (policy.startsWith(consentPrefix) ? t(`facts.consent.${kind(policy)}`) : policy));
      const breaks = own.some((policy) => kind(policy) !== 'mailApps' && !allowed.includes(policy.toLowerCase()));
      return [
        { ...several([...new Set(words)]), bad: breaks },
        { ...several(policies.map((policy) => (policy.startsWith(consentPrefix) ? policy.slice(consentPrefix.length) : policy))), mono: true },
      ];
    },
  },
  'WIN-007': {
    columns: ({ t }) => [t('facts.col.lastBoot'), t('facts.col.daysSinceBoot'), t('facts.col.rebootRequired')],
    cells: (e, _f, { t, locale, now = Date.now() }) => {
      const boot = str(e.lastBootAt);
      const days = boot ? Math.max(0, Math.floor((now - Date.parse(boot)) / 86_400_000)) : null;
      return [
        { text: dateText(boot, locale) ?? t('facts.value.unknown') },
        days === null ? unknown(t) : { text: String(days) },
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
        { ...(members.length ? several(members.map((m) => sidText(String(m.sid), t))) : { text: '—' }), mono: true },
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
    columns: ({ t }) => [t('facts.col.pua'), t('facts.col.tamper'), t('facts.col.cloud'), t('facts.col.firstSeen'), t('facts.col.exclusions'), t('facts.col.asr')],
    cells: (e, _f, { t, parameters }) => {
      const asr = list(e.asrRules).filter(rule => rule.action === 'block');
      const badRules = nonblockingAsr(e, parameters);
      const exclusions = num(e.exclusionCount), maximum = num(parameters.maxExclusions);
      return [
        onOff(bool(e.puaProtection), parameters.requirePuaProtection !== false, t),
        onOff(bool(e.tamperProtected), parameters.requireTamperProtection !== false, t),
        onOff(bool(e.cloudProtection), parameters.requireCloudProtection !== false, t),
        onOff(bool(e.blockAtFirstSeen), parameters.requireBlockAtFirstSeen === true, t),
        { text: exclusions === null ? '—' : String(exclusions), bad: exclusions !== null && maximum !== null && exclusions > maximum },
        { text: badRules.length ? badRules.join(', ') : t('facts.value.rules', { count: asr.length }), bad: badRules.length > 0 },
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
          : { text: inactivity % 60 ? `${inactivity} s` : t('facts.value.minutes', { count: inactivity / 60 }), bad: inactivity > maxInactivity },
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
      if (accounts.length === 0) return [{ text: t('facts.value.none'), bad: false }, { text: '—', mono: true }];
      return [
        { ...several(accounts.map((a) => {
          const rid = relativeId(String(a.sid));
          return knownRelativeIds.has(rid) ? t(`facts.rid.${rid}`) : t('facts.value.localAccount', { rid });
        })), bad: true },
        { ...several(accounts.map((a) => String(a.sid))), mono: true },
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

/** Agent states of SYS-004 that are a gap: the PC is in Atera, and Sikkerheit has no current data from it. */
const coverageGaps = new Set(['unmapped', 'missing', 'stale', 'conflict']);

/**
 * SYS-004: one row per PC in Atera without current data from the Sikkerheit agent; the subject is the customer, not a PC.
 * The PC is named as Atera names it; results stored before the name was kept show the Atera agent id.
 */
function coverageTable(input: FactInput): FactTable {
  const { t, findings, assessments } = input;
  const rows: FactRow[] = [];
  for (const finding of findings) {
    const assessment = assessments.get(finding.id);
    const evidence = record(assessment?.evidence);
    const gaps = list(evidence.devices).filter((device) => coverageGaps.has(String(device.agent)))
      // Named PCs first, by name; rows of older results without a name last, by agent id.
      .sort((a, b) => Number(!str(a.name)) - Number(!str(b.name)) || (str(a.name) ?? '').localeCompare(str(b.name) ?? '')
        || String(a.ateraAgentId).localeCompare(String(b.ateraAgentId), undefined, { numeric: true }));
    for (const device of gaps) {
      rows.push({
        finding,
        subject: str(device.name) ?? t('facts.value.ateraAgent', { id: String(device.ateraAgentId) }),
        cells: [{ text: t(`facts.agent.${String(device.agent)}`), bad: true },
          { text: String(device.ateraAgentId), mono: true }],
      });
    }
    // PCs with the Sikkerheit agent that Atera does not list, and a result without rows: never an empty table.
    const unmatched = num(evidence.unmatchedAgentCount) ?? 0;
    if (unmatched > 0) {
      rows.push({ finding, subject: input.subject(finding), cells: [{ text: t('facts.value.notInAtera', { count: unmatched }), bad: true }] });
    } else if (gaps.length === 0) {
      rows.push({ finding, subject: input.subject(finding), cells: withoutFacts(finding, input, t('facts.value.noEvidence')) });
    }
  }
  return { columns: [t('facts.col.agentState'), t('facts.col.ateraAgentId')], rows };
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
      rows.push({ finding, subject: subject(finding), cells: withoutFacts(finding, input, t('facts.value.noEvidence')) });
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

/**
 * WIN-016: the outdated programs from the PC's software review (name, installed and current version). Without the review
 * the service's explanation names them («Må oppdateres: Google Chrome 141 → 142»).
 */
function softwareTable(input: FactInput): FactTable {
  const { t, findings, reviews, subject, assessments } = input;
  const rows = findings.map((finding): FactRow => {
    const deviceId = finding.subject.deviceId ?? finding.subject.key;
    const products = reviews?.get(deviceId)?.software?.products.filter((product) => product.status === 'outdated') ?? [];
    const names = products.map((product) => `${product.name} ${product.installedVersion ?? '?'}${arrow}${product.targetVersion ?? '?'}`);
    const noAnswer = unanswered(assessments.get(finding.id), t);
    return {
      finding, subject: subject(finding),
      cells: noAnswer ? [noAnswer] : names.length
        ? [{ ...several(names), bad: true, mono: true }]
        : withoutFacts(finding, input, t('facts.value.unknown')),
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
  if (withReasons.has(checkId) && (input.evaluatedOnly || findings.some(f => assessments.get(f.id)?.reasons))) {
    return {
      columns: [t('facts.col.result')],
      rows: findings.map(finding => {
        const a = assessments.get(finding.id);
        const reasons = a ? reasonLines(a, t, input.locale, sid => sidText(sid, t)) : [];
        const version = a?.evaluatedPolicyVersion;
        const policy = version ? t('cause.policy', { version }) : '';
        const suffix = policy && ' · ' + policy;
        const cell: FactCell = unanswered(a, t) ?? (reasons.length > 1 ? { text: reasons.join('\n') + suffix, facts: reasons, note: policy, bad: true }
          : reasons.length ? { text: reasons[0]! + suffix, bad: true }
            : { text: (a?.explanation ? a.explanation + ' ' : '') + t('facts.value.noEvidence') + suffix });
        return { finding, subject: subject(finding), cells: [cell] };
      }),
    };
  }
  const formatter = formatters[checkId];
  if (!formatter) {
    return {
      columns: [t('facts.col.result')],
      rows: findings.map((finding) => {
        const noAnswer = unanswered(assessments.get(finding.id), t);
        return { finding, subject: subject(finding), cells: noAnswer ? [noAnswer] : withoutFacts(finding, input, '—') };
      }),
    };
  }
  return {
    columns: formatter.columns(input),
    rows: findings.map((finding) => {
      const assessment = assessments.get(finding.id);
      const evidence = assessment?.evidence;
      const noAnswer = unanswered(assessment, t);
      if (noAnswer) return { finding, subject: subject(finding), cells: [noAnswer] };
      // Expired evidence (older than 90 days) or no current result: the explanation is all the service still has.
      const cells = evidence ? formatter.cells(record(evidence), finding, input)
        : withoutFacts(finding, input, t('facts.value.noEvidence'));
      return { finding, subject: subject(finding), cells };
    }),
  };
}

export const hasFactColumns = (checkId: string) => checkId in formatters || ['SYS-004', 'SYS-009', 'WIN-016'].includes(checkId);
