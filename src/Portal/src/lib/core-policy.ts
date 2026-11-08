import type { PolicyConfiguration } from '../api/types';
import generatedDefaults from './policy-defaults.g.json';
import metadata from './policy-template-fields.g.json';
import { unsafeText } from '../components/UnwantedSoftwareRules';

export type CheckId = keyof PolicyConfiguration['checks'];

const defaults = generatedDefaults as PolicyConfiguration;
const core = metadata.core;

/** The four areas and 18 controls of the core, generated from the contract catalog. */
export const coreAreas = core.areas;
export const coreControls = core.controls as { slug: string; area: string; checks: CheckId[] }[];
export const corePrerequisites = core.prerequisites as CheckId[];
export const enabledReasonMax = core.enabledReasonMax;

const coreIds = new Set<string>(coreControls.flatMap((control) => control.checks));
const dataChecks = new Set<string>(core.dataPrerequisites);

export const isCore = (id: string) => coreIds.has(id);
/** Data the checks are judged on: active with them, never a decision of a technician. */
export const isDataPrerequisite = (id: string) => dataChecks.has(id);
/** Off by default: turning it on for a customer takes a reason. */
export const needsReason = (id: string) => !isCore(id) && !isDataPrerequisite(id);

export const offByDefaultChecks = (Object.keys(defaults.checks) as CheckId[]).filter(needsReason);

const isServerCheck = (id: string) => id.startsWith('SYS-');

/** A server check is on while the policy has an entry for it; the others are on when listed in activeCheckIds. */
export function isActive(configuration: PolicyConfiguration, id: CheckId): boolean {
  return isServerCheck(id) ? configuration.checks[id] !== undefined : configuration.activeCheckIds.includes(id as never);
}

function ensure(draft: PolicyConfiguration, id: CheckId, stored?: PolicyConfiguration) {
  if (!draft.checks[id]) Object.assign(draft.checks, { [id]: structuredClone(stored?.checks[id] ?? defaults.checks[id]) });
  if (!isServerCheck(id) && !draft.activeCheckIds.includes(id as never)) draft.activeCheckIds.push(id as never);
}

/** Turns a check on in a draft, together with the data it depends on. */
export function activateCheck(draft: PolicyConfiguration, id: CheckId, reason?: string, stored?: PolicyConfiguration) {
  ensure(draft, id, stored);
  const kept = reason ?? stored?.checks[id]?.enabledReason;
  if (kept && needsReason(id)) draft.checks[id]!.enabledReason = kept;
  if (id.startsWith('MAC-')) ensure(draft, 'MAC-008', stored);
  if (id.startsWith('LIN-')) ensure(draft, 'LIN-010', stored);
  if (id === 'WIN-016') ensure(draft, 'WIN-015', stored);
}

/** Turns a check off in a draft: a server check loses its entry, any other check its place in activeCheckIds and its reason. */
export function deactivateCheck(draft: PolicyConfiguration, id: CheckId) {
  if (isServerCheck(id)) {
    delete draft.checks[id];
    return;
  }
  draft.activeCheckIds = draft.activeCheckIds.filter((value) => value !== id) as PolicyConfiguration['activeCheckIds'];
  if (draft.checks[id]) delete draft.checks[id]!.enabledReason;
  // The Linux inventory has no use without a Linux check; the Mac and Windows data stay for the core.
  if (id.startsWith('LIN-') && !draft.activeCheckIds.some((value) => value.startsWith('LIN-') && value !== 'LIN-010')) {
    draft.activeCheckIds = draft.activeCheckIds.filter((value) => value !== 'LIN-010') as PolicyConfiguration['activeCheckIds'];
  }
}

/** A reason the server will accept: not empty, within the limit and without characters that are not safe text. */
export function validReason(reason: string): boolean {
  const text = reason.trim();
  return text.length > 0 && text.length <= enabledReasonMax && !unsafeText(text);
}
