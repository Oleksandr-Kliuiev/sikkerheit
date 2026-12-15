import type { Finding } from '../api/types';
import type { FactInput, FactTable } from './finding-facts';
import { findingHelp, type FindingHelp } from './finding-help';

const defenderSwitches = [
  ['cloudProtection', 'requireCloudProtection', 'cloud'], ['tamperProtected', 'requireTamperProtection', 'tamper'],
  ['blockAtFirstSeen', 'requireBlockAtFirstSeen', 'firstSeen'], ['puaProtection', 'requirePuaProtection', 'pua'],
] as const;

export function nonblockingAsr(evidence: Record<string, unknown>, parameters: Record<string, unknown>): string[] {
  const required = parameters.requiredAsrRuleIds;
  if (!Array.isArray(required) || !Array.isArray(evidence.asrRules)) return [];
  const rules = evidence.asrRules;
  return required.filter((id): id is string => {
    const matches = rules.filter(rule => rule?.id === id);
    return typeof id === 'string' && matches.length === 1 && ['audit', 'warn', 'disabled'].includes(matches[0].action);
  });
}

/** Each cause on a line of its own, in the risk and in the checks by hand: several PCs read as one paragraph otherwise. */
function defenderHelp(input: FactInput, base: FindingHelp): FindingHelp {
  const { t, parameters } = input;
  const risks = new Set<string>(), checks = new Set<string>(), steps = new Set<string>();
  for (const finding of input.findings) {
    const a = input.assessments.get(finding.id);
    const e = a?.evidence;
    if (a?.result !== 'fail' || !e) continue;
    if (input.evaluatedOnly || a.reasons) {
      for (const reason of a.reasons ?? []) {
        const key = defenderSwitches.find(([field]) => field === reason.code)?.[2] ??
          (reason.code === 'exclusionCount' ? 'exclusions' : reason.code === 'asr' ? 'asr' : null);
        if (!key) continue;
        const prefix = input.findings.length === 1 ? '' : input.subject(finding) + ' — ';
        risks.add(prefix + t(`guide.defender.${key}.risk`));
        checks.add(prefix + t(`guide.defender.${key}.verify`));
        steps.add(prefix + t(`guide.defender.${key}.fix`, { ids: reason.subject, max: reason.required ?? '' }));
      }
      continue;
    }
    const failures: string[] = defenderSwitches.filter(([field, required]) =>
      e[field] === false && parameters[required] === true).map(([, , label]) => label);
    if (typeof e.exclusionCount === 'number' && typeof parameters.maxExclusions === 'number' && e.exclusionCount > parameters.maxExclusions) failures.push('exclusions');
    const ids = nonblockingAsr(e, parameters);
    if (ids.length) failures.push('asr');
    for (const key of failures) {
      risks.add(t(`guide.defender.${key}.risk`));
      checks.add(t(`guide.defender.${key}.verify`));
      const action = t(`guide.defender.${key}.fix`, { ids: ids.join(', '), max: String(parameters.maxExclusions) });
      steps.add(input.findings.length === 1 ? action : input.subject(finding) + ' — ' + action);
    }
  }
  return { ...base, risk: [...risks].join('\n'), verify: [...checks].join('\n'),
    steps: steps.size ? [...steps] : [t('guide.defender.inspect')], note: null };
}

function domainHelp(input: FactInput, base: FindingHelp): FindingHelp {
  const verify: string[] = [], steps: string[] = [];
  for (const finding of input.findings) {
    const assessment = input.assessments.get(finding.id);
    const domains: unknown = assessment?.evidence?.domains;
    if (assessment?.result !== 'fail' || !Array.isArray(domains)) continue;
    for (const domain of domains) {
      const name = domain?.name;
      if (typeof name !== 'string' || name.length > 253 || !name.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) continue;
      for (const protocol of ['dmarc', 'spf', 'dkim'] as const) {
        if (domain[protocol] !== 'fail') continue;
        const lookups = protocol === 'dkim' ? ['selector1', 'selector2'].map(selector => 'cname ' + selector + '._domainkey.' + name)
          : ['txt ' + (protocol === 'dmarc' ? '_dmarc.' : '') + name];
        verify.push(lookups.map(lookup => '`nslookup -type=' + lookup + '`').join(' · '));
        steps.push(name + ' · ' + input.t(`guide.mail.${protocol}`));
      }
    }
  }
  return { ...base, verify: verify.join('\n') || null, steps: steps.length ? steps : [input.t('guide.mail.inspect')], note: null };
}

/** Use the same facts and the same subjects in the technician's dialog and in the ticket. */
export function guidanceFor(checkId: Finding['checkId'], input: FactInput, policyKnown: boolean, phoneAccepted?: unknown): FindingHelp {
  const { t, findings, parameters, assessments } = input;
  const base = findingHelp(checkId, findings[0]?.recommendation ?? '', t);
  if (checkId === 'WIN-008') return { ...base, steps: [t('cause.allowed')] };
  if (checkId === 'WIN-020') {
    const steps: string[] = [];
    const risks = new Set<string>();
    for (const row of findings) {
      const answer = assessments.get(row.id);
      if (answer?.result !== 'fail') continue;
      for (const reason of answer.reasons ?? []) {
        if (reason.code !== 'guest' && reason.code !== 'password') continue;
        risks.add(t(`cause.${reason.code}Risk`));
        steps.push(input.subject(row) + ' — ' + t(`cause.${reason.code}Fix`, { sid: reason.subject }));
      }
    }
    return steps.length ? { ...base, risk: [...risks].join('\n'), steps } : base;
  }
  if (checkId === 'SYS-009') return domainHelp(input, base);
  if (checkId === 'WIN-017') return defenderHelp(input, base);
  if (checkId === 'M365-002') {
    const strict = parameters.phishingResistantRegistrationRequired === true;
    const mode = !policyKnown ? 'policy' : strict ? 'resistant' : 'standard';
    const members: Finding[] = [], guests: Finding[] = [], unconfirmed: Finding[] = [];
    for (const finding of findings) {
      const assessment = assessments.get(finding.id);
      if (assessment?.result !== 'fail' || assessment.freshness === 'stale') unconfirmed.push(finding);
      else if (assessment.evidence?.userType === 'Guest') guests.push(finding);
      else members.push(finding);
    }
    const steps: string[] = [], risks: string[] = [];
    function describe(rows: Finding[], risk: string, action: string) {
      if (!rows.length) return;
      const scope = rows.length < findings.length ? rows.map(input.subject).join(', ') + ' — ' : '';
      risks.push(scope + risk);
      steps.push(scope + action);
    }
    describe(unconfirmed, t('guide.mfa.unconfirmedRisk'), t('guide.mfa.unconfirmedFix'));
    describe(guests, t('guide.mfa.guestRisk'), t('guide.mfa.guest'));
    describe(members, t(`guide.mfa.${mode}.risk`), t(`guide.mfa.${mode}.fix`));
    return { ...base, note: t(`guide.mfa.${mode}.requirement`) +
      (mode === 'standard' && phoneAccepted === true ? ' ' + t('guide.mfa.phone') : ''),
      risk: risks.join('\n'), steps };
  }
  if (checkId === 'WIN-016') {
    const risks = findings.flatMap(f => {
      const a = assessments.get(f.id);
      if (a?.result !== 'fail' || !a.explanation) return [];
      return [findings.length > 1 ? input.subject(f) + ' — ' + a.explanation : a.explanation];
    });
    return { ...base, risk: risks.join('\n') || t('guide.software.inspect') };
  }
  return base;
}

export function ticketFacts(checkId: string, table: FactTable): string[] {
  return table.rows.flatMap(row => {
    const cells = row.cells;
    if (checkId === 'WIN-016') return (cells[0]?.text ?? '').split('\n').filter(Boolean).map(line => row.subject + ' · ' + line);
    const significant = cells.flatMap((cell, idx) => cell.bad ? [table.columns[idx] + ' — ' + cell.text] : []);
    if (!significant.length && cells.length === 1) significant.push(cells[0]!.text);
    return significant.length ? [row.subject + ' · ' + significant.join(', ')] : [];
  });
}
