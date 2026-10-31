import { Suspense, useEffect } from 'react';
import { Link, NavLink, Outlet, useParams } from 'react-router';
import { useOrganization, useOrganizations } from '../../api/hooks';
import { CustomerStateBadge } from '../../components/CustomerCard';
import { ScreenBoundary } from '../../components/ErrorBoundary';
import { Icon } from '../../components/Icon';
import { Badge, ErrorMessage, Loading } from '../../components/ui';
import { M365AssessmentNotice } from '../../components/M365AssessmentNotice';
import { useI18n } from '../../i18n/i18n';
import { formatDateTime } from '../../lib/format';
import { rememberHeroCustomer } from '../../lib/motion';
import { customerState } from '../../lib/overview';
import { useNow } from '../../lib/use-now';

export function useOrganizationId(): string {
  const { organizationId } = useParams();
  return organizationId ?? '';
}

export function OrganizationLayout() {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const organization = useOrganization(id);
  // The list the rail already reads; it gives the state for the header without another request.
  const overview = useOrganizations().data?.find((item) => item.organization.id === id);
  const now = useNow();
  // Going back to the customers or the overview, this customer's card or tile takes the header's place.
  useEffect(() => rememberHeroCustomer(id), [id]);
  const tabs = ['overview', 'findings', 'assessments', 'devices', 'external-checks', 'password-audit', 'quality', 'reports', 'policy', 'settings'] as const;
  return (
    <>
      <ErrorMessage error={organization.error} onRetry={() => void organization.refetch()} />
      {organization.isPending && <Loading />}
      {organization.data && (
        <>
          <nav className="crumbs" aria-label={t('orgs.crumbs')}>
            <Link to="/organizations" viewTransition>{t('orgs.title')}</Link>
            <Icon name="chevron" />
            <span aria-current="page">{organization.data.name}</span>
          </nav>
          <div className="page-header customer-hero">
            <div>
              <div className="hero-title">
                <h1>{organization.data.name}</h1>
                {overview && organization.data.status === 'active' && <CustomerStateBadge state={customerState(overview, now)} />}
              </div>
              <p className="muted">
                {organization.data.timezone} · {t(`language.${organization.data.reportLanguage}`)}
                {organization.data.status !== 'active' && (
                  <>
                    {' · '}
                    <Badge tone="warn">{t(`orgStatus.${organization.data.status}`)}</Badge>
                  </>
                )}
                {organization.data.deletionDueAt && <> · {t('settings.deletionDue', { time: formatDateTime(organization.data.deletionDueAt, locale) })}</>}
              </p>
            </div>
          </div>
          <nav className="tabs" aria-label={organization.data.name}>
            {tabs.map((tab) => (
              <NavLink key={tab} to={tab === 'overview' ? `/organizations/${id}` : `/organizations/${id}/${tab}`} end>
                {t(`tabs.${tab}`)}
              </NavLink>
            ))}
          </nav>
          <M365AssessmentNotice organizationId={id} />
          <ScreenBoundary>
            <Suspense fallback={<Loading />}>
              <Outlet context={organization.data} />
            </Suspense>
          </ScreenBoundary>
        </>
      )}
    </>
  );
}
