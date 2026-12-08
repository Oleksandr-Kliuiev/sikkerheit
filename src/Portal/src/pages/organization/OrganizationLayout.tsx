import { Suspense, useEffect, useRef } from 'react';
import { Link, NavLink, Outlet, useLocation, useParams } from 'react-router';
import { useOrganization, useOrganizations } from '../../api/hooks';
import { CustomerStateBadge } from '../../components/CustomerCard';
import { ScreenBoundary } from '../../components/ErrorBoundary';
import { Icon } from '../../components/Icon';
import { Badge, ErrorMessage, Loading } from '../../components/ui';
import { M365AssessmentNotice } from '../../components/M365AssessmentNotice';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { formatDateTime } from '../../lib/format';
import { rememberHeroCustomer } from '../../lib/motion';
import { customerState } from '../../lib/overview';
import { useNarrow } from '../../lib/use-narrow';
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
  const { isAdmin, canWork } = useAuth();
  const { pathname } = useLocation();
  const more = useRef<HTMLDetailsElement>(null);
  // The daily work in the row; the rest one step away under «Mer» (on a phone also Rapporter and Policy, so nothing
  // hides behind a sideways scroll). Settings hold only Admin actions.
  const narrow = useNarrow();
  const daily = ['overview', 'findings', 'devices', 'reports', 'policy'];
  const primary = narrow ? daily.slice(0, 3) : daily;
  const secondary = [...(narrow ? daily.slice(3) : []), 'revisions', 'backups', ...(canWork ? ['directory'] : []), 'assessments', 'external-checks',
    ...(isAdmin ? ['settings'] : [])];
  const path = (tab: string) => (tab === 'overview' ? `/organizations/${id}` : `/organizations/${id}/${tab}`);
  const current = secondary.find((tab) => pathname === path(tab) || pathname.startsWith(`${path(tab)}/`));
  const tabRow = useRef<HTMLDivElement>(null);
  // The menu closes after a choice, on a click outside and on Escape; on a narrow screen the row scrolls to the tab of
  // the page (sideways only, the page itself does not move).
  useEffect(() => {
    if (more.current) more.current.open = false;
    const row = tabRow.current;
    const active = row?.querySelector<HTMLElement>('a.active');
    if (!row || !active) return;
    const bounds = row.getBoundingClientRect();
    const tab = active.getBoundingClientRect();
    if (tab.left < bounds.left || tab.right > bounds.right) row.scrollLeft += tab.left - bounds.left - (bounds.width - tab.width) / 2;
  }, [pathname, organization.data]);
  useEffect(() => {
    const close = (event: MouseEvent | KeyboardEvent) => {
      const menu = more.current;
      if (!menu?.open) return;
      if (event instanceof KeyboardEvent ? event.key === 'Escape' : !menu.contains(event.target as Node)) {
        menu.open = false;
        if (event instanceof KeyboardEvent) menu.querySelector('summary')?.focus();
      }
    };
    document.addEventListener('click', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('click', close);
      document.removeEventListener('keydown', close);
    };
  }, []);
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
                {organization.data.timezone} · {t('organization.reportLanguage', { language: t(`language.${organization.data.reportLanguage}`) })}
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
          <nav className="tabs-row" aria-label={organization.data.name}>
            <div className="tabs" ref={tabRow}>
              {primary.map((tab) => (
                <NavLink key={tab} to={path(tab)} end>{t(`tabs.${tab}`)}</NavLink>
              ))}
              {current && <NavLink to={path(current)}>{t(`tabs.${current}`)}</NavLink>}
            </div>
            {/* Closes when focus leaves it, so it never covers the control that gets focus next (WCAG 2.4.11). */}
            <details className="tab-more" ref={more} onBlur={(event) => {
              if (!event.currentTarget.contains(event.relatedTarget as Node | null)) event.currentTarget.open = false;
            }}>
              <summary>{t('tabs.more')}<Icon name="chevron" className="tab-more-chevron" /></summary>
              <ul className="tab-more-menu">
                {secondary.map((tab) => (
                  <li key={tab}><NavLink to={path(tab)} end>{t(`tabs.${tab}`)}</NavLink></li>
                ))}
              </ul>
            </details>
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
