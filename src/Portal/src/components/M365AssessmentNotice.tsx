import { usePolicyRevisions } from '../api/hooks';
import { useI18n } from '../i18n/i18n';
import { ErrorMessage, Notice } from './ui';

export function M365AssessmentNotice({ organizationId }: { organizationId: string }) {
  const { t } = useI18n();
  const policies = usePolicyRevisions(organizationId);
  const policy = policies.data?.items.slice().sort((a, b) => b.version - a.version)[0];
  const active = policy?.configuration.activeCheckIds.filter(id => id.startsWith('M365-')) ?? [];
  const disabled = active.length > 0 && active.every(id => policy?.configuration.checks[id]?.assessmentMode === 'informational');
  return <>
    <ErrorMessage error={policies.error} />
    {disabled && <Notice><div><strong>{t('assessment.disabled')}</strong><p>{t('assessment.disabledHelp')}</p></div></Notice>}
  </>;
}
