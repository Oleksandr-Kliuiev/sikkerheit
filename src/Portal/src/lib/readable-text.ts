import { dictionaries } from '../i18n/i18n';

const keys = new Set(Object.keys(dictionaries.nb));
/** Contract codes a reader must never see as such: why there is no answer, what happened to a finding, its work state. */
const codes = new Set([...keys].flatMap((key) => {
  const match = /^(?:reason|cause|event|workflow|audit\.action)\.(.+)$/.exec(key);
  return match && /[_.]/.test(match[1]!) ? [match[1]!] : [];
}));

/**
 * What would make a page unreadable: a dictionary key instead of its text, a GUID, a contract code, or a value that
 * was never filled in. Used by the page tests (and mirrored in tools/portal/audit_explanations.mjs for the browser).
 */
export function unreadable(text: string): string[] {
  const found: string[] = [];
  for (const token of text.match(/\b[a-z][a-zA-Z0-9]*(?:\.[a-zA-Z0-9_-]+)+\b/g) ?? []) if (keys.has(token)) found.push(`key ${token}`);
  for (const token of text.match(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi) ?? []) found.push(`id ${token}`);
  for (const token of text.match(/\b[a-z][a-z0-9]*(?:[_.][a-z0-9]+)+\b/g) ?? []) if (codes.has(token)) found.push(`code ${token}`);
  for (const token of text.match(/\[object Object\]|\bundefined\b|\bNaN\b/g) ?? []) found.push(`value ${token}`);
  return found;
}
