import { CustomerMark } from '../../components/CustomerMark';
import { Suspense, useEffect, useRef } from 'react';
import { Link, NavLink, Outlet, useLocation, useParams } from 'react-router';
import { useOrganization, useOrganizations } from '../../api/hooks';
import { CustomerStateBadge } from '../../components/CustomerCard';
import { ScreenBoundary } from '../../components/ErrorBoundary';
import { Icon, type IconName } from '../../components/Icon';
import { Badge, ErrorMessage, Loading } from '../../components/ui';
import { M365AssessmentNotice } from '../../components/M365AssessmentNotice';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { dot, formatDateTime } from '../../lib/format';
import { rememberHeroCustomer } from '../../lib/motion';
import { customerState } from '../../lib/overview';
import { useMatches } from '../../lib/use-narrow';
import { useNow } from '../../lib/use-now';

const tabIcons: Record<string, IconName> = {
  overview: 'overview', findings: 'queue', devices: 'laptop', reports: 'report', policy: 'shield', revisions: 'history',
  backups: 'cloud', directory: 'staff', assessments: 'pulse', 'external-checks': 'external', settings: 'settings',
};

export function useOrganizationId(): string {
  const { organizationId } = useParams();
  return organizationId ?? '';
}

export function OrganizationLayout() {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const organization = useOrganization(id);
  const overview = useOrganizations().data?.find((item) => item.organization.id === id);
  const now = useNow();
  // Going back to the customers or the overview, this customer's card or tile takes the header's place.
  useEffect(() => rememberHeroCustomer(id), [id]);
  const { isAdmin, canWork } = useAuth();
  const { pathname } = useLocation();
  const more = useRef<HTMLDetailsElement>(null);
  // The daily work in the row; the rest one step away under «Mer» (on a phone also Rapporter and Policy, so nothing
  // hides behind a sideways scroll). Settings hold only Admin actions.
  const narrow = useMatches('(max-width: 939px)');
  const daily = ['overview', 'findings', 'devices', 'reports', 'policy'];
  const primary = narrow ? daily.slice(0, 3) : daily;
  const secondary = [...(narrow ? daily.slice(3) : []), 'revisions', 'backups', ...(canWork ? ['directory'] : []), 'assessments', 'external-checks',
    ...(isAdmin ? ['settings'] : [])];
  const path = (tab: string) => (tab === 'overview' ? `/organizations/${id}` : `/organizations/${id}/${tab}`);
  const current = secondary.find((tab) => pathname === path(tab) || pathname.startsWith(`${path(tab)}/`));
  useEffect(() => {
    if (more.current) more.current.open = false;
  }, [pathname]);
  useEffect(() => {
    const close = (event: MouseEvent | KeyboardEvent | FocusEvent) => {
      const menu = more.current;
      if (!menu?.open) return;
      // WebKit focuses the surrounding <main tabIndex={-1}> on pointer down inside a link.
      // An outside click still dismisses the menu, but the link must receive its click first.
      if (event instanceof FocusEvent && event.target instanceof Element && event.target.contains(menu)) return;
      if (event instanceof KeyboardEvent ? event.key === 'Escape' : !menu.contains(event.target as Node)) {
        menu.open = false;
        if (event instanceof KeyboardEvent) menu.querySelector('summary')?.focus();
      }
    };
    document.addEventListener('focusin', close);
    document.addEventListener('click', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('focusin', close);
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
          <nav className="crumbs customer-crumbs" aria-label={t('orgs.crumbs')}>
            <Link to="/organizations" viewTransition>{t('orgs.title')}</Link>
            <Icon name="chevron" />
            {current ? (
              <>
                <Link to={path('overview')}>{organization.data.name}</Link>
                <Icon name="chevron" />
                <span className="current-tool" aria-current="page">{t(`tabs.${current}`)}</span>
              </>
            ) : <span aria-current="page">{organization.data.name}</span>}
          </nav>
          <div className="page-header customer-hero">
            <div>
              <div className="hero-title">
                <CustomerMark name={organization.data.name} />
                <h1>{organization.data.name}</h1>
                {overview && organization.data.status === 'active' && <CustomerStateBadge state={customerState(overview, now)} />}
              </div>
              <p className="muted">
                {organization.data.timezone}{dot}{t('organization.reportLanguage', { language: t(`language.${organization.data.reportLanguage}`) })}
                {organization.data.status !== 'active' && (
                  <>
                    {dot}
                    <Badge tone="warn">{t(`orgStatus.${organization.data.status}`)}</Badge>
                  </>
                )}
                {organization.data.deletionDueAt && <>{dot}{t('settings.deletionDue', { time: formatDateTime(organization.data.deletionDueAt, locale) })}</>}
              </p>
            </div>
          </div>
          <nav className="tabs-row" aria-label={organization.data.name}>
            <div className="tabs">
              {primary.map((tab) => (
                <NavLink key={tab} to={path(tab)} aria-label={tab === 'reports' ? t('ux.forCustomer', { name: organization.data.name }) : undefined} viewTransition end><Icon name={tabIcons[tab]!} />{t(`tabs.${tab}`)}</NavLink>
              ))}
            </div>
            <details className="tab-more" ref={more}>
              <summary className={current ? 'other-active' : undefined}>
                {current ? t(`tabs.${current}`) : t('tabs.more')}<Icon name="chevron" className="tab-more-chevron" />
              </summary>
              <ul className="tab-more-menu">
                {secondary.map((tab) => (
                  <li key={tab}><NavLink to={path(tab)} aria-label={tab === 'reports' ? t('ux.forCustomer', { name: organization.data.name }) : undefined} viewTransition end><Icon name={tabIcons[tab]!} />{t(`tabs.${tab}`)}</NavLink></li>
                ))}
              </ul>
            </details>
          </nav>
          <M365AssessmentNotice organizationId={id} />
          <div className="customer-workspace" data-area={pathname.split('/')[3] || 'overview'}>
            <ScreenBoundary>
              <Suspense fallback={<Loading />}>
                <Outlet key={organization.data.id} context={organization.data} />
              </Suspense>
            </ScreenBoundary>
          </div>
        </>
      )}
    </>
  );
}
