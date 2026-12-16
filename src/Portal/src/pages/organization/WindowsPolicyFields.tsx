import { useState } from 'react';
import type { PolicyConfiguration } from '../../api/types';
import { Field } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { isCore } from '../../lib/core-policy';

type CheckId = keyof PolicyConfiguration['checks'];
type Group = 'agent' | CheckId;
type Spec = { group: Group; name: string; kind: 'number' | 'boolean' | 'list' | 'rids' | 'uuid'; min?: number; max?: number };
// Only a client's exceptions (owner decision 2026-12-01): thresholds, the agent's schedule and required settings are the standard
// for every client and are not edited here.
const specs: Spec[] = [
  { group: 'WIN-003', name: 'approvedProviders', kind: 'list', max: 50 },
  { group: 'WIN-003', name: 'defenderApproved', kind: 'boolean' },
  { group: 'WIN-005', name: 'approvedFirewallProviders', kind: 'list', max: 20 },
  { group: 'WIN-008', name: 'allowBuiltinAdministrator', kind: 'boolean' },
  { group: 'WIN-008', name: 'allowedDomainRids', kind: 'rids', max: 20 },
  { group: 'WIN-008', name: 'allowedSids', kind: 'list', max: 100 },
  { group: 'WIN-008', name: 'maxOtherLocalAccounts', kind: 'number', min: 0, max: 10 },
  { group: 'WIN-010', name: 'expectedTenantId', kind: 'uuid' },
];

function ListParameter({ id, value, spec, onChange }: { id: string; value: unknown[]; spec: Spec; onChange: (value: unknown[]) => void }) {
  const { t } = useI18n();
  const saved = value.join('\n');
  const [text, setText] = useState(saved);
  const [accepted, setAccepted] = useState(saved);
  if (saved !== accepted) { setAccepted(saved); setText(saved); }
  return <textarea id={id} rows={3} value={text}
    onChange={(event) => {
      const raw = event.target.value;
      setText(raw);
      const items = raw.split('\n').map((line) => line.trim()).filter(Boolean);
      const valid = items.length <= (spec.max ?? 100) && new Set(items).size === items.length
        && items.every((item) => spec.kind === 'rids' ? /^\d+$/.test(item) && Number.isSafeInteger(Number(item)) && Number(item) >= 500
          : spec.name === 'allowedSids' ? /^S-1-\d+(-\d+)+$/.test(item) : item.length <= 120);
      event.target.setCustomValidity(valid ? '' : t('policy.invalidList'));
      if (valid) {
        const parsed = spec.kind === 'rids' ? items.map(Number) : items;
        setAccepted(parsed.join('\n'));
        onChange(parsed);
      }
    }} />;
}

/** The Windows exceptions of a client; the API still enforces cross-field constraints. */
export function WindowsPolicyFields({ configuration, disabled, update, part }: {
  configuration: PolicyConfiguration;
  disabled: boolean;
  update: (change: (draft: PolicyConfiguration) => void) => void;
  /** The exceptions of the core or those of the other checks. */
  part: 'core' | 'more';
}) {
  const { t } = useI18n();
  const groups = [...new Set(specs.map((spec) => spec.group))].filter((group) => isCore(group as CheckId) === (part === 'core'));
  return <>
    {groups.map((group) => {
      const own = specs.filter((spec) => spec.group === group);
      const flags = own.filter((spec) => spec.kind === 'boolean');
      const parameters = (group === 'agent' ? configuration.agent : configuration.checks[group].parameters) as unknown as Record<string, unknown>;
      const set = (name: string, next: unknown) => update((draft) => {
        Object.assign(group === 'agent' ? draft.agent : draft.checks[group].parameters, { [name]: next });
      });
      return <fieldset key={group} className="form-grid" disabled={disabled}>
      <legend><Whole text={group === 'agent' ? t('policy.agent') : `${t(`check.${group}`)} (${group})`} /></legend>
      {/* Yes and no stand above the fields, as in the sections of the other checks. */}
      {flags.length > 0 && <div className="checks">{flags.map((spec) => <label className="check" key={spec.name}>
        <input type="checkbox" checked={Boolean(parameters[spec.name])} onChange={(event) => set(spec.name, event.target.checked)} />
        <Whole text={t(`policy.param.${spec.name}`)} />
      </label>)}</div>}
      {own.filter((spec) => spec.kind !== 'boolean').map((spec) => {
        const value = parameters[spec.name];
        const change = (next: unknown) => set(spec.name, next);
        return <Field key={spec.name} label={t(`policy.param.${spec.name}`)}>
          {(fieldId) => spec.kind === 'list' || spec.kind === 'rids'
              ? <ListParameter id={fieldId} value={value as unknown[]} spec={spec} onChange={change} />
              : spec.kind === 'uuid'
                ? <input id={fieldId} value={(value as string | null) ?? ''} pattern="[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
                  onChange={(event) => change(event.target.value.trim() || null)} />
                : <input id={fieldId} type="number" required min={spec.min} max={spec.max} step={1} value={value as number}
                  onChange={(event) => change(Number(event.target.value))} />}
        </Field>;
      })}
    </fieldset>; })}
  </>;
}
