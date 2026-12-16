import { useState } from 'react';
import type { PolicyConfiguration } from '../../api/types';
import generatedDefaults from '../../lib/policy-defaults.g.json';
import { Field, Notice } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { StringListInput } from '../../components/StringListInput';
import { useI18n } from '../../i18n/i18n';
import { formatDateTime } from '../../lib/format';
import type { CheckId } from '../../lib/core-policy';
import { validKevPreview } from '../../lib/software-catalog';
import { TemplateFields } from '../policy-templates/TemplateFields';

const windows = [...Array.from({ length: 11 }, (_, i) => `WIN-${String(i + 15).padStart(3, '0')}`), 'SYS-010']
  .filter((id) => id !== 'WIN-015' && id !== 'WIN-016');
const cloud = ['M365-008', 'M365-009', 'M365-010', 'M365-011', 'M365-012'];
const defaults = generatedDefaults as PolicyConfiguration;
type Catalog = NonNullable<PolicyConfiguration['checks']['WIN-016']>['parameters']['catalog'];

export function SecurityExpansionFields({ configuration, disabled, update, part, onToggle }: {
  configuration: PolicyConfiguration; disabled: boolean;
  update: (change: (draft: PolicyConfiguration) => void) => void;
  part: 'core' | 'more'; onToggle?: (id: CheckId, on: boolean) => void;
}) {
  const { t, locale } = useI18n();
  const [importError, setImportError] = useState(false);
  const replace = (next: PolicyConfiguration) => update(draft => Object.assign(draft, next));
  const catalog = configuration.checks['WIN-016']?.parameters.catalog;
  if (part === 'more') return <fieldset disabled={disabled} className="security-settings">
    <legend>{t('security.settings')}</legend>
    {/* SYS-010 is on while the policy has an entry for it: its rules are edited only then. */}
    {/* Every client runs these (standard policy): only their settings are edited here. */}
    <TemplateFields configuration={configuration} scope="windows" only={windows.filter((id) => id !== 'SYS-010' || configuration.checks['SYS-010'])}
      onChange={replace} onToggle={onToggle} settingsOnly={!onToggle} />
    <p className="help">{t('security.cloudHelp')}</p>
    <TemplateFields configuration={configuration} scope="m365" only={cloud} onChange={replace} onToggle={onToggle} />
    <Field label={t('security.expectedDevices')} help={t('security.expectedDevicesHelp')}>
      {fieldId => <StringListInput id={fieldId}
        value={configuration.checks['M365-009']?.parameters.expectedEntraDeviceIds ?? []}
        invalidMessage={t('policy.invalidList')}
        validate={ids => ids.length <= 2000 && ids.every(id => /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id))}
        onChange={ids => {
          update(draft => {
            draft.checks['M365-009'] ??= structuredClone(defaults.checks['M365-009']!);
            draft.checks['M365-009'].parameters.expectedEntraDeviceIds = ids.map(id => id.toLowerCase());
          });
        }} />}
    </Field>
  </fieldset>;
  return <fieldset disabled={disabled} className="security-settings">
    <legend><Whole text={`${t('check.WIN-016')} (WIN-016)`} /></legend>
    <TemplateFields configuration={configuration} scope="windows" only={['WIN-016']} onChange={replace} settingsOnly />
    <Field label={t('security.catalogImport')} help={t('security.catalogHelp')}>
      {fieldId => <input id={fieldId} type="file" accept=".json,application/json" onChange={async event => {
        const file = event.target.files?.[0];
        if (!file) return;
        try {
          if (file.size > 2 * 1024 * 1024) throw new Error('size');
          const value: unknown = JSON.parse(await file.text());
          if (!value || typeof value !== 'object' || !('revision' in value) || typeof value.revision !== 'string'
            || !('publishedAt' in value) || typeof value.publishedAt !== 'string' || !Number.isFinite(Date.parse(value.publishedAt))
            || !('products' in value) || !Array.isArray(value.products) || value.products.length > 100) throw new Error('shape');
          if ('kev' in value && !validKevPreview(value.kev)) throw new Error('kev-preview');
          update(draft => {
            draft.checks['WIN-016'] ??= structuredClone(defaults.checks['WIN-016']!);
            draft.checks['WIN-016'].parameters.catalog = value as Catalog;
          });
          setImportError(false);
        } catch { setImportError(true); }
      }} />}
    </Field>
    {importError && <Notice tone="bad">{t('security.catalogInvalid')}</Notice>}
    {catalog && <p className="help">{t('security.catalogLoaded', { count: catalog.products.length })}</p>}
    {catalog?.kev && <p className="help wrap"><Whole text={t('security.kevSummary', { revision: catalog.kev.catalogVersion,
      count: catalog.kev.entries.length, released: formatDateTime(catalog.kev.dateReleased, locale),
      retrieved: formatDateTime(catalog.kev.retrievedAt, locale), sha256: catalog.kev.sha256 })} /></p>}
  </fieldset>;
}
