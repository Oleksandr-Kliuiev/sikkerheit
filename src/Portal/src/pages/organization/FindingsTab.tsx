import { Segments } from '../../components/Segments';
import { useSearchParams } from 'react-router';
import { useOrganization } from '../../api/hooks';
import { FindingGroups } from '../../components/FindingGroups';
import { FindingsList } from '../../components/Findings';
import { useI18n } from '../../i18n/i18n';
import { useOrganizationId } from './OrganizationLayout';

/**
 * A customer's deviations. «Per kontroll» is the default since the owner review of 2026-12-07: one row per check with the
 * facts and steps in a dialog. «Alle rader» keeps the list of single findings with its filters (closed, accepted risk).
 */
export function FindingsTab() {
  const id = useOrganizationId();
  const { t } = useI18n();
  const organization = useOrganization(id);
  const [params, setParams] = useSearchParams();
  const account = params.get('account');
  if (account) return <FindingGroups organizationId={id} organizationName={organization.data?.name} account={account} />;
  const rows = params.get('view') === 'rows';
  function choose(next: boolean) {
    setParams((current) => {
      const updated = new URLSearchParams(current);
      if (next) updated.set('view', 'rows');
      else updated.delete('view');
      updated.delete('check');
      return updated;
    }, { replace: true });
  }
  return (
    <>
      <Segments className="findings-view-switch segmented-auto" aria-label={t('groups.viewLabel')}>
        <button type="button" className="segment" aria-pressed={!rows} onClick={() => choose(false)}>{t('groups.viewGroups')}</button>
        <button type="button" className="segment" aria-pressed={rows} onClick={() => choose(true)}>{t('groups.viewRows')}</button>
      </Segments>
      {rows ? <FindingsList organizationId={id} /> : <FindingGroups organizationId={id} organizationName={organization.data?.name} />}
    </>
  );
}
