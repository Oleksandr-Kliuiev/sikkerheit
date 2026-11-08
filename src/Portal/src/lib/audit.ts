type Translate = (key: string, values?: Record<string, string | number>) => string;

/** What happened, in words (audit.action.<code>); null for a code the portal does not know yet. */
export function auditActionText(action: string, t: Translate): string | null {
  const key = `audit.action.${action}`;
  const text = t(key);
  return text === key ? null : text;
}

/** What it happened to (audit.target.<type>); null for an unknown type. */
export function auditTargetText(type: string, t: Translate): string | null {
  const key = `audit.target.${type}`;
  const text = t(key);
  return text === key ? null : text;
}

/** The start of a long id, enough to tell two rows apart; the whole id goes in the title. */
export function shortId(id: string): string {
  return id.length > 12 ? id.slice(0, 8) : id;
}
