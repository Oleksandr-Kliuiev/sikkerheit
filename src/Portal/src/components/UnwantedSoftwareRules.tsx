import { useId } from 'react';
import { useI18n } from '../i18n/i18n';
import { Button } from './ui';

export type UnwantedRule = { name: string; publisher: string | null; severity: 'warning' | 'critical' };

const MAX_RULES = 200;

/** Text the contract refuses (safe_text): control and direction characters and angle brackets. */
export function unsafeText(text: string): boolean {
  return [...text].some((char) => {
    const code = char.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code <= 0x9f) || (code >= 0x200b && code <= 0x200f) || (code >= 0x202a && code <= 0x202e)
      || (code >= 0x2066 && code <= 0x2069) || char === '<' || char === '>';
  });
}

export function rulesValid(rules: UnwantedRule[]): boolean {
  return rules.length <= MAX_RULES && rules.every((rule) => rule.name.trim().length > 0 && rule.name.length <= 120
    && !unsafeText(rule.name) && (rule.publisher === null || (rule.publisher.length <= 120 && !unsafeText(rule.publisher))));
}

/**
 * The SYS-010 list (03 «Правило SYS-010»): a program matches when its name contains «name» and its publisher «publisher»,
 * case-insensitive. The list holds no client data, so shared policy templates carry it.
 */
export function UnwantedSoftwareRules({ rules, onChange, disabled = false }: {
  rules: UnwantedRule[]; onChange: (rules: UnwantedRule[]) => void; disabled?: boolean;
}) {
  const { t } = useI18n();
  const id = useId();
  const set = (index: number, patch: Partial<UnwantedRule>) => onChange(rules.map((rule, i) => (i === index ? { ...rule, ...patch } : rule)));
  return (
    <fieldset className="unwanted-rules" aria-describedby={`${id}-help`}>
      <legend>{t('unwanted.title')}</legend>
      <p className="help" id={`${id}-help`}>{t('unwanted.help')}</p>
      {rules.length > 0 && (
        <ul className="unwanted-list">
          {rules.map((rule, index) => {
            const label = rule.name.trim() || t('unwanted.numbered', { n: String(index + 1) });
            return (
              <li key={index} className="unwanted-row">
                <div className="field">
                  <label htmlFor={`${id}-name-${index}`}>{t('unwanted.name')}</label>
                  <input id={`${id}-name-${index}`} maxLength={120} required disabled={disabled} value={rule.name}
                    aria-invalid={!rule.name.trim() || unsafeText(rule.name) ? true : undefined}
                    onChange={(event) => set(index, { name: event.target.value })} />
                </div>
                <div className="field">
                  <label htmlFor={`${id}-publisher-${index}`}>{t('unwanted.publisher')}</label>
                  <input id={`${id}-publisher-${index}`} maxLength={120} disabled={disabled} value={rule.publisher ?? ''}
                    aria-invalid={rule.publisher && unsafeText(rule.publisher) ? true : undefined}
                    onChange={(event) => set(index, { publisher: event.target.value === '' ? null : event.target.value })} />
                </div>
                <div className="field">
                  <label htmlFor={`${id}-severity-${index}`}>{t('unwanted.severity')}</label>
                  <select id={`${id}-severity-${index}`} disabled={disabled} value={rule.severity}
                    onChange={(event) => set(index, { severity: event.target.value as UnwantedRule['severity'] })}>
                    <option value="warning">{t('severity.warning')}</option>
                    <option value="critical">{t('severity.critical')}</option>
                  </select>
                </div>
                <Button variant="link" disabled={disabled} aria-label={t('unwanted.removeNamed', { name: label })}
                  onClick={() => onChange(rules.filter((_, i) => i !== index))}>{t('unwanted.remove')}</Button>
              </li>
            );
          })}
        </ul>
      )}
      {!rulesValid(rules) && <p className="help unwanted-invalid">{t('unwanted.invalid')}</p>}
      {rules.length < MAX_RULES && (
        <div>
          <Button disabled={disabled} onClick={() => onChange([...rules, { name: '', publisher: null, severity: 'warning' }])}>
            {t('unwanted.add')}
          </Button>
        </div>
      )}
    </fieldset>
  );
}
