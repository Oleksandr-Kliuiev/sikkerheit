type Translate = (key: string, values?: Record<string, string | number>) => string;

/**
 * One line of a finding's history in plain words, such as «Løst: ny innsamling viser at problemet er borte» instead of
 * «Løst (endring hos kunden)». Every pair the contract allows has a text (history.<eventType>.<cause>); an unexpected
 * pair keeps the short form.
 */
export function historyText(eventType: string, cause: string, t: Translate, details: { state?: string | null; actor?: string | null } = {}): string {
  const key = `history.${eventType}.${cause}`;
  const state = details.state ? t(`workflow.${details.state}`) : '';
  const text = t(key, { state, actor: details.actor || t('history.someone') });
  const line = text === key ? `${t(`event.${eventType}`)} (${t(`cause.${cause}`)})` : text;
  // A change of work outside a work event (a reopened finding goes back to «Ny») is said in words, not with an arrow.
  return state && eventType !== 'workflow_changed' ? line + t('history.workAfter', { state }) : line;
}
