import type { PolicyConfiguration } from '../../api/types';
import defaults from '../../lib/policy-defaults.g.json';
import { Field } from '../../components/ui';
import { StringListInput } from '../../components/StringListInput';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { isCore } from '../../lib/core-policy';
import { TemplateFields } from '../policy-templates/TemplateFields';

type CheckId = keyof PolicyConfiguration['checks'];
const checks = [...Array.from({ length: 6 }, (_, i) => `SYS-${String(i + 4).padStart(3, '0')}`), 'SYS-011', 'SYS-012'];
const privateLists: [CheckId, string][] = [
  ['SYS-005', 'expectedWorkloadIds'], ['SYS-006', 'expectedWorkloadIds'],
  ['SYS-007', 'expectedMailboxIds'], ['SYS-007', 'allowedForwardingMailboxIds'],
  ['SYS-008', 'expectedMailboxIds'], ['SYS-008', 'allowedSmtpMailboxIds'], ['SYS-009', 'expectedDomains'],
  ['M365-011', 'allowedApplicationIds'],
];
export function AssuranceFields({ configuration, disabled, update, part }: {
  configuration: PolicyConfiguration; disabled: boolean;
  update: (change: (draft: PolicyConfiguration) => void) => void;
  part: 'core' | 'more';
}) {
  const { t } = useI18n();
  // A server check outside the core is on while the policy has an entry for it; its settings are shown only then.
  const shown = checks.filter((id) => part === 'core' ? isCore(id) : !isCore(id) && configuration.checks[id as CheckId]);
  const lists = privateLists.filter(([id]) => part === 'core' ? isCore(id) : !isCore(id) && (!id.startsWith('SYS-') || configuration.checks[id]));
  if (shown.length === 0 && lists.length === 0 && part !== 'core') return null;
  const ateraCustomer = (configuration.checks['SYS-004']?.parameters as { ateraCustomerId?: string | null } | undefined)?.ateraCustomerId;
  return <fieldset disabled={disabled} className="security-settings">
    <legend><Whole text={t('assurance.settings')} /></legend><p className="help"><Whole text={t('assurance.help')} /></p>
    <TemplateFields configuration={configuration} scope="all" only={shown} settingsOnly={part === 'core'}
      onChange={next => update(draft => Object.assign(draft, next))} />
    {part === 'core' && <Field label={t('assurance.ateraCustomer')} help={t('assurance.ateraCustomerHelp')}>
      {fieldId => <input id={fieldId} inputMode="numeric" maxLength={20} value={ateraCustomer ?? ''}
        aria-invalid={ateraCustomer && !/^[1-9][0-9]{0,19}$/.test(ateraCustomer) ? true : undefined}
        onChange={event => update(draft => {
          if (!draft.checks['SYS-004']) Object.assign(draft.checks, { 'SYS-004': structuredClone(defaults.checks['SYS-004']) });
          const value = event.target.value.trim();
          Object.assign(draft.checks['SYS-004']!.parameters, { ateraCustomerId: value === '' ? null : value });
        })} />}
    </Field>}
    {lists.map(([id, name]) => {
      const values = (configuration.checks[id]?.parameters as Record<string, unknown> | undefined)?.[name] as string[] | undefined;
      return <Field key={`${id}.${name}`} label={`${t(`check.${id}`)} — ${t(`policy.param.${name}`)}`}>
        {fieldId => <StringListInput id={fieldId} value={values ?? []} invalidMessage={t('policy.invalidList')}
          validate={entries => entries.length <= (name === 'expectedDomains' ? 100 : 2000) && entries.every(value =>
            name === 'expectedDomains' ? value.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]+$/.test(value)
            : name === 'expectedWorkloadIds' ? /^[A-Za-z0-9_.:-]{1,120}$/.test(value)
              : /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value))}
          onChange={entries => update(draft => {
            if (!draft.checks[id]) Object.assign(draft.checks, { [id]: structuredClone(defaults.checks[id]) });
            Object.assign(draft.checks[id]!.parameters, { [name]: entries });
          })} />}
      </Field>;
    })}
  </fieldset>;
}
