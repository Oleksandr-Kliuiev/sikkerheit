import { rememberPosition } from '../lib/use-leave-guard';
import { MountainMark } from './Brand';
import { Segments } from './Segments';
import { useQueryClient } from '@tanstack/react-query';
import { Suspense, useEffect, useLayoutEffect, useMemo, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router';
import { post } from '../api/client';
import { useAllOpenFindings, useOrganizations } from '../api/hooks';
import { useI18n } from '../i18n/i18n';
import { groupKey } from '../lib/finding-groups';
import { useAuth } from '../lib/auth';
import { usePreferences, type MotionChoice, type ThemeChoice } from '../lib/preferences';
import { useMatches } from '../lib/use-narrow';
import { CommandPalette, paletteShortcut } from './CommandPalette';
import { ScreenBoundary } from './ErrorBoundary';
import { Icon, type IconName } from './Icon';
import { Loading } from './ui';
import { LanguageSelect } from './LanguageSelect';

interface Item {
  to: string;
  label: string;
  icon: IconName;
  count?: number;
}

const menuId = 'account-menu';

function initials(name: string | null | undefined): string {
  const parts = (name ?? '').trim().split(/\s+/).filter(Boolean);
  return parts.length ? parts.slice(0, 2).map((part) => part[0]!.toUpperCase()).join('') : '?';
}

function closeMenu() {
  const menu = document.getElementById(menuId) as (HTMLElement & { hidePopover?: () => void }) | null;
  try {
    menu?.hidePopover?.();
  } catch {
    // Already closed.
  }
}

/** The same four destinations in the desktop header and the phone tab bar. */
export function Layout() {
  const { t, language } = useI18n();
  const { pathname, key: entry } = useLocation();
  useLayoutEffect(rememberPosition, [entry]);
  const organizations = useOrganizations();
  const { theme, setTheme } = usePreferences();
  const darkSystem = useMatches('(prefers-color-scheme: dark)');
  const dark = theme === 'dark' || (theme === 'system' && darkSystem);
  // Observe the queue cache without requesting every finding on unrelated pages.
  const findings = useAllOpenFindings(language, false);
  const open = useMemo(() => findings.data && !findings.isError
    ? new Set(findings.data.map(groupKey)).size : undefined,
  [findings.data, findings.isError]);
  useEffect(() => {
    const parts = pathname.split('/').filter(Boolean);
    const customer = parts[0] === 'organizations' && parts[1]
      ? organizations.data?.find((item) => item.organization.id === parts[1])?.organization.name : undefined;
    const tab = parts[2] === 'reports' && parts[3] === 'new' ? 'builder.title' : `tabs.${parts[2] ?? 'overview'}`;
    const title = parts[0] === 'organizations' && parts[1]
      ? `${customer ?? t('nav.organizations')} — ${t(tab) === tab ? t('nav.organizations') : t(tab)}`
      : t(parts[0] === 'findings' ? 'nav.findings' : parts[0] === 'staff' ? 'nav.staff' : parts[0] === 'overview' ? 'nav.overview'
        : parts[0] === 'reports' ? 'nav.reports' : parts[0] === 'help' ? 'how.title'
        : parts[0] === 'windows-releases' ? 'nav.releases' : parts[0] === 'installation' ? 'nav.installation' : 'nav.organizations');
    document.title = `${title} — ${t('app.name')}`;
  }, [pathname, t, organizations.data]);
  // ⌘K / Ctrl+K opens «Søk eller gå til» anywhere in the portal; the same keys close it again.
  const [palette, setPalette] = useState(false);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPalette((value) => !value);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  const shortcut = paletteShortcut();

  const main: Item[] = [
    { to: '/overview', label: t('nav.overview'), icon: 'overview' },
    { to: '/findings', label: t('nav.findings'), icon: 'queue', count: open },
    { to: '/organizations', label: t('nav.organizations'), icon: 'customers' },
    { to: '/reports', label: t('nav.reports'), icon: 'report' },
  ];
  const admin: Item[] = [
    { to: '/installation', label: t('nav.installation'), icon: 'download' },
    { to: '/windows-releases', label: t('nav.releases'), icon: 'releases' },
    { to: '/staff', label: t('nav.staff'), icon: 'staff' },
  ];
  const help: Item = { to: '/help', label: t('nav.help'), icon: 'help' };

  return (
    <div className="shell">
      <a className="skip-link" href="#main">{t('nav.skip')}</a>
      <header className="portal-header">
        <div className="portal-bar">
          <NavLink to="/overview" viewTransition className="portal-home" aria-label={t('nav.home')}>
            <MountainMark />
            {t('app.name')}
          </NavLink>
          <nav className="portal-nav" aria-label={t('nav.main')}>
            {main.map((item) => (
              <NavLink key={item.to} to={item.to} aria-label={item.to === '/reports' ? t('ux.allCustomers') : undefined} viewTransition>
                <Icon name={item.icon} />
                <span className="nav-label">{item.label}
                  {item.count !== undefined && item.count > 0 && <>{' '}<span className="nav-count">{item.count}</span></>}</span>
              </NavLink>
            ))}
          </nav>
          <div className="portal-actions">
            <button type="button" className="portal-search" onClick={event => {
              event.currentTarget.focus({ preventScroll: true });
              setPalette(true);
            }} aria-label={t('palette.open')}
              aria-keyshortcuts={shortcut.startsWith('⌘') ? 'Meta+K' : 'Control+K'}>
              <Icon name="search" />
              <span aria-hidden="true">{t('nav.search')}</span>
              <kbd aria-hidden="true">{shortcut}</kbd>
            </button>
            <button type="button" className="icon-button theme-toggle" onClick={(event) => setTheme(dark ? 'light' : 'dark', event.currentTarget)}
              aria-label={t(dark ? 'theme.useLight' : 'theme.useDark')} title={t(dark ? 'theme.useLight' : 'theme.useDark')}>
              <Icon name={dark ? 'sun' : 'moon'} />
            </button>
            <AccountButton />
          </div>
        </div>
      </header>
      <main id="main" className="content" tabIndex={-1}>
        <ScreenBoundary>
          <Suspense fallback={<Loading />}>
            <Outlet />
          </Suspense>
        </ScreenBoundary>
      </main>
      <nav className="tabbar" aria-label={t('nav.main')}>
        {main.map((item) => (
          <NavLink key={item.to} to={item.to} aria-label={item.to === '/reports' ? t('ux.allCustomers') : undefined} viewTransition className="tab-link">
            <span className="tab-pill" aria-hidden="true"><Icon name={item.icon} /></span>
            <span>{item.to === '/findings' ? t('nav.queueShort') : item.to === '/reports' ? t('nav.reportsShort') : item.label}</span>
          </NavLink>
        ))}
        <button type="button" className="tab-link" popoverTarget={menuId}>
          <span className="tab-pill" aria-hidden="true"><Icon name="menu" /></span>
          <span>{t('nav.menu')}</span>
        </button>
      </nav>
      <AccountMenu admin={admin} help={help} />
      <CommandPalette open={palette} pages={[...main, help, ...admin]} onClose={() => setPalette(false)} />
    </div>
  );
}

function AccountButton() {
  const { t } = useI18n();
  const { staff } = useAuth();
  const roles = staff.roles.map((role) => t(`role.${role}`)).join(', ');
  return (
    <button type="button" className="account-button" popoverTarget={menuId}
      aria-label={t('account.open', { name: staff.displayName ?? staff.entraUserId, roles })}>
      <span className="avatar" aria-hidden="true">{initials(staff.displayName)}</span>
    </button>
  );
}

function AccountMenu({ admin, help }: { admin: Item[]; help: Item }) {
  const { t } = useI18n();
  const { staff, canWork } = useAuth();
  const { theme, motion, setTheme, setMotion } = usePreferences();
  const client = useQueryClient();
  const themes: ThemeChoice[] = ['system', 'light', 'dark'];
  const motions: MotionChoice[] = ['system', 'reduced'];

  async function signOut() {
    try {
      await post('/auth/logout', {});
    } finally {
      client.clear();
      window.location.assign('/');
    }
  }

  return (
    <div id={menuId} popover="auto" className="account-menu" role="dialog" aria-label={t('account.title')}>
      <div className="account-head">
        <span className="avatar" aria-hidden="true">{initials(staff.displayName)}</span>
        <span className="account-text">
          <span className="account-name">{staff.displayName ?? staff.entraUserId}</span>
          <span className="account-role">{staff.roles.map((role) => t(`role.${role}`)).join(', ')}</span>
        </span>
      </div>
      <nav className="menu-section" aria-label={t('ux.references')}>
        <p className="menu-label">{t('ux.references')}</p>
        {[help, ...admin.filter(item => item.to !== '/installation')].map((item) => (
          <NavLink key={item.to} to={item.to} viewTransition className="menu-item" onClick={closeMenu}>
            <Icon name={item.icon} />{item.label}
            {item !== help && <small className="muted">{t('ux.readOnly')}</small>}
          </NavLink>
        ))}
      </nav>
      <nav className="account-admin" aria-label={t('nav.admin')}>
        <p className="menu-label">{t('nav.admin')}</p>
        {admin.filter(item => item.to === '/installation').map((item) => (
          <NavLink key={item.to} to={item.to} viewTransition className="menu-item" onClick={closeMenu}>
            <Icon name={item.icon} />{item.label}{!canWork && <small className="muted">{t('ux.readOnly')}</small>}
          </NavLink>
        ))}
      </nav>
      <div className="menu-section" role="group" aria-labelledby="theme-label">
        <p className="menu-label" id="theme-label">{t('theme.label')}</p>
        <Segments className="segmented-full">
          {themes.map((value) => (
            <button key={value} type="button" className="segment" aria-pressed={theme === value} onClick={(event) => setTheme(value, event.currentTarget)}>
              {t(`theme.${value}`)}
            </button>
          ))}
        </Segments>
      </div>
      <div className="menu-section" role="group" aria-labelledby="motion-label">
        <p className="menu-label" id="motion-label">{t('motion.label')}</p>
        <Segments className="segmented-full">
          {motions.map((value) => (
            <button key={value} type="button" className="segment" aria-pressed={motion === value} onClick={() => setMotion(value)}>
              {t(`motion.${value}`)}
            </button>
          ))}
        </Segments>
        <p className="help">{t(motion === 'reduced' ? 'motion.reducedHelp' : 'motion.systemHelp')}</p>
      </div>
      <div className="menu-section">
        <p className="menu-label">{t('language.label')}</p>
        <LanguageSelect />
      </div>
      <div className="menu-section">
        <button type="button" className="menu-item" onClick={() => void signOut()}>
          <Icon name="logout" />{t('user.signOut')}
        </button>
      </div>
    </div>
  );
}
