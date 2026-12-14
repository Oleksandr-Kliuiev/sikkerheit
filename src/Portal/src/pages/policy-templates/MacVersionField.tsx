import { StringListInput } from '../../components/StringListInput';
import { Field } from '../../components/ui';
import { useI18n } from '../../i18n/i18n';

type Target = { bundleId: string; minimumVersion: string };

function valid(entries: string[]) {
  const ids = new Set<string>();
  if (entries.length > 100) return false;
  return entries.every(entry => {
    const fields = entry.split(/\s+/);
    const [id, version] = fields;
    if (fields.length !== 2 || !id || !version || !/^[a-zA-Z0-9._-]{1,160}$/.test(id) || ids.has(id.toLowerCase())) return false;
    ids.add(id.toLowerCase());
    return version.length <= 64 && /^\d+(?:\.\d+){0,7}$/.test(version) && version.split('.').every(part => Number(part) <= 2147483647);
  });
}

export function MacVersionField({ targets, onChange }: { targets: Target[]; onChange: (targets: Target[]) => void }) {
  const { t } = useI18n();
  return <Field label={t('policy.param.minimumVersions')} help={t('health.versionsHelp')}>
    {id => <StringListInput id={id} value={targets.map(item => item.bundleId + ' ' + item.minimumVersion)}
      validate={valid} invalidMessage={t('health.versionsError')} onChange={entries => onChange(entries.map(line => {
        const [bundleId, minimumVersion] = line.split(/\s+/);
        return { bundleId: bundleId!, minimumVersion: minimumVersion! };
      }))} />}
  </Field>;
}
