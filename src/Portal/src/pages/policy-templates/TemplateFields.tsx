import { MacVersionField } from './MacVersionField';
import defaults from '../../lib/policy-defaults.g.json';
import metadata from '../../lib/policy-template-fields.g.json';
import type { PolicyConfiguration } from '../../api/types';
import { Field } from '../../components/ui';
import { StringListInput } from '../../components/StringListInput';
import { UnwantedSoftwareRules, type UnwantedRule } from '../../components/UnwantedSoftwareRules';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { isActive, needsReason, type CheckId } from '../../lib/core-policy';
import { extractTemplateContent, templateCheckIds, type TemplateScope } from '../../lib/shared-policy-templates';

const labels: Record<string, string> = { phoneMethodsAccepted: 'phoneAccepted', deviceAlternativeAccepted: 'deviceAlternative',
  trustedLocationsExclusionAccepted: 'trustedLocations', minGlobalAdmins: 'minAdmins', maxGlobalAdmins: 'maxAdmins',
  phishingResistantRegistrationRequired: 'phishingResistantRegistration', maxLockSeconds: 'maxLockSeconds',
  maxPasswordDelaySeconds: 'maxPasswordDelaySeconds' };
/**
 * The settings of the checks of one scope. In a customer's policy `onToggle` decides what turning a check on takes (a reason outside
 * the core), and `settingsOnly` leaves on and off, mode and freshness to the table of the core and shows the parameters alone.
 */
export function TemplateFields({ configuration, scope, onChange, only, onToggle, settingsOnly = false }: {
  configuration: PolicyConfiguration; scope: TemplateScope; onChange: (next: PolicyConfiguration) => void;
  only?: string[]; onToggle?: (id: CheckId, on: boolean) => void; settingsOnly?: boolean;
}) {
  const { t } = useI18n();
  const portable = extractTemplateContent(configuration, scope);
  const ids = templateCheckIds(scope).filter(id => !only || only.includes(id));
  const otherMacChecksActive = configuration.activeCheckIds.some(id => id.startsWith('MAC-') && id !== 'MAC-008');
  const otherLinuxChecksActive = configuration.activeCheckIds.some(id => id.startsWith('LIN-') && id !== 'LIN-010');
  function update(id: CheckId, change: (draft: PolicyConfiguration) => void) { const draft = structuredClone(configuration);
    if (!draft.checks[id]) Object.assign(draft.checks, { [id]: structuredClone(defaults.checks[id]) });
    change(draft); onChange(draft); }
  const hasParameters = (id: CheckId) => Object.keys((portable.checks as Record<string, { parameters: Record<string, unknown> }>)[id]!.parameters).length > 0;
  const labelOf = (name: string) => t(labels[name] ? `policy.${labels[name]}` : `policy.param.${name}`);
  return <div className="template-checks">{ids.filter((id) => !settingsOnly || hasParameters(id)).map((id) => {
    const parameters = Object.entries({ ...(id === 'M365-002' ? { phishingResistantRegistrationRequired: false } : {}),
      ...(portable.checks as Record<string, { parameters: Record<string, unknown> }>)[id]!.parameters } as Record<string, unknown>);
    const flags = parameters.filter(([, value]) => typeof value === 'boolean');
    const switchable = !settingsOnly && !id.startsWith('SYS-');
    const setParameter = (name: string, next: unknown) => update(id, (draft) => Object.assign(draft.checks[id]!.parameters, { [name]: next }));
    return <details key={id} className="template-check">
    <summary>{t(`check.${id}`)} <span className="muted whole">({id})</span>
      {onToggle && needsReason(id) && <span className="badge badge-neutral policy-off-badge">{t('policy.offByDefault')}</span>}</summary>
    {onToggle && isActive(configuration, id) && configuration.checks[id]?.enabledReason
      && <p className="help">{t('policy.reasonShown', { reason: configuration.checks[id]!.enabledReason! })}</p>}
    <div className="template-fields">
      {/* Yes and no stand together above the fields: a box beside a field is level neither with its label nor with the field. */}
      {(switchable || flags.length > 0) && <div className="checks">
      {switchable && <label className="check"><input type="checkbox" aria-label={`${t('policy.active')}: ${t(`check.${id}`)} (${id})`}
        disabled={id === 'WIN-011' || (id === 'MAC-008' && otherMacChecksActive) || (id === 'LIN-010' && otherLinuxChecksActive)}
        checked={configuration.activeCheckIds.includes(id as PolicyConfiguration['activeCheckIds'][number])}
        onChange={(event) => onToggle ? onToggle(id, event.target.checked) : update(id, (draft) => {
          if (event.target.checked && id.startsWith('MAC-') && !draft.activeCheckIds.includes('MAC-008')) draft.activeCheckIds.push('MAC-008');
          if (event.target.checked && id.startsWith('LIN-') && !draft.activeCheckIds.includes('LIN-010')) draft.activeCheckIds.push('LIN-010');
          if (event.target.checked && id === 'WIN-016' && !draft.activeCheckIds.includes('WIN-015')) draft.activeCheckIds.push('WIN-015');
          draft.activeCheckIds = (event.target.checked ? [...draft.activeCheckIds, id]
            : draft.activeCheckIds.filter((value) => value !== id)) as PolicyConfiguration['activeCheckIds'];
        })} />{t('policy.active')}</label>}
      {flags.map(([name, value]) => <label className="check" key={name}><input type="checkbox" checked={value as boolean}
        onChange={(event) => setParameter(name, event.target.checked)} /><Whole text={labelOf(name)} /></label>)}
      </div>}
      {!settingsOnly && <Field label={t('policy.mode')}>{(fieldId) => <select id={fieldId} value={(configuration.checks[id] ?? defaults.checks[id]).assessmentMode}
        onChange={(event) => update(id, (draft) => { draft.checks[id]!.assessmentMode = event.target.value as 'assessed' | 'informational'; })}>
        {(metadata.constraints as Record<string, { modes: string[] }>)[id]!.modes.map((mode) => <option key={mode} value={mode}>{t(mode === 'assessed' ? 'policy.modeAssessed' : 'policy.modeInformational')}</option>)}
      </select>}</Field>}
      {!settingsOnly && <Field label={t('policy.freshness')}>{(fieldId) => <input id={fieldId} type="number" min={1} max={720} required
        value={(configuration.checks[id] ?? defaults.checks[id]).freshnessWindowHours}
        onChange={(event) => update(id, (draft) => { draft.checks[id]!.freshnessWindowHours = Number(event.target.value); })} />}</Field>}
      {parameters.filter(([, value]) => typeof value !== 'boolean').map(([name, value]) => {
        const label = labelOf(name);
        const set = (next: unknown) => setParameter(name, next);
        if (id === 'MAC-014' && name === 'minimumVersions') return <MacVersionField key={name}
          targets={value as { bundleId: string; minimumVersion: string }[]} onChange={set} />;
        if (id === 'SYS-010' && name === 'rules') return <UnwantedSoftwareRules key={name} rules={value as UnwantedRule[]} onChange={set} />;
        if (Array.isArray(value) && name !== 'requiredProfiles') return <Field key={name} label={label}>
          {(fieldId) => <StringListInput id={fieldId} value={value as string[]} invalidMessage={t('policy.invalidList')}
            onChange={set} validate={entries => {
            const spec = (metadata.constraints as Record<string, { parameters: Record<string,
              { maxItems?: number; items?: { enum?: string[]; pattern?: string } }> }>)[id]!.parameters[name];
            return entries.length <= (spec?.maxItems ?? 100)
              && entries.every(entry => (!spec?.items?.enum || spec.items.enum.includes(entry))
                && (!spec?.items?.pattern || new RegExp(spec.items.pattern).test(entry)));
          }} />}
        </Field>;
        if (Array.isArray(value)) return <fieldset key={name}><legend>{label}</legend>{['domain', 'private', 'public'].map((profile) => <label className="check" key={profile}>
          <input type="checkbox" checked={value.includes(profile)} onChange={(event) => set(event.target.checked
            ? [...value, profile] : value.filter((entry) => entry !== profile))} />{t(`policy.profile.${profile}`)}</label>)}</fieldset>;
        const bounds = (metadata.constraints as Record<string, { parameters: Record<string, { minimum?: number; maximum?: number }> }>)[id]!.parameters[name];
        return <Field key={name} label={label}>{(fieldId) => <input id={fieldId} type="number" required min={bounds?.minimum} max={bounds?.maximum} step={1} value={value as number}
          onChange={(event) => set(Number(event.target.value))} />}</Field>;
      })}
    </div>
  </details>; })}</div>;
}
