import { useQueryClient } from '@tanstack/react-query';
import { Suspense, useEffect, useMemo, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router';
import { post } from '../api/client';
import { useOrganizations } from '../api/hooks';
import { useI18n } from '../i18n/i18n';
import { useAuth } from '../lib/auth';
import { summarize } from '../lib/overview';
import { usePreferences, type MotionChoice, type ThemeChoice } from '../lib/preferences';
import { useNow } from '../lib/use-now';
import { Logo } from './Brand';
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
  alert?: boolean;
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

/** Rail with the Vardahei logo on wide screens, a top bar and bottom tabs on phones; the account menu is a popover. */
export function Layout() {
  const { t } = useI18n();
  const { pathname } = useLocation();
  const organizations = useOrganizations();
  const now = useNow();
  const summary = useMemo(() => summarize(organizations.data ?? [], now), [organizations.data, now]);
  useEffect(() => {
    const parts = pathname.split('/').filter(Boolean);
    const customer = parts[0] === 'organizations' && parts[1]
      ? organizations.data?.find((item) => item.organization.id === parts[1])?.organization.name : undefined;
    const tab = parts[2] === 'reports' && parts[3] === 'new' ? 'builder.title' : `tabs.${parts[2] ?? 'overview'}`;
    const title = parts[0] === 'organizations' && parts[1]
      ? `${customer ?? t('nav.organizations')} — ${t(tab) === tab ? t('nav.organizations') : t(tab)}`
      : t(parts[0] === 'findings' ? 'nav.findings' : parts[0] === 'staff' ? 'nav.staff' : parts[0] === 'overview' ? 'nav.overview'
        : parts[0] === 'reports' ? 'nav.reports' : parts[0] === 'help' ? 'help.title' : parts[0] === 'since' ? 'since.title'
        : parts[0] === 'controls' ? 'controls.title'
        : parts[0] === 'policy-templates' ? 'library.title' : parts[0] === 'report-templates' ? 'reportTemplates.title' : parts[0] === 'windows-releases' ? 'nav.releases' : 'nav.organizations');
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

  const open = summary.critical + summary.warning;
  const main: Item[] = [
    { to: '/overview', label: t('nav.overview'), icon: 'overview' },
    { to: '/findings', label: t('nav.findings'), icon: 'queue', count: organizations.data ? open : undefined, alert: summary.critical > 0 },
    { to: '/organizations', label: t('nav.organizations'), icon: 'customers' },
    { to: '/reports', label: t('nav.reports'), icon: 'report' },
  ];
  const admin: Item[] = [
    { to: '/policy-templates', label: t('library.nav'), icon: 'templates' },
    { to: '/report-templates', label: t('reportTemplates.nav'), icon: 'reportTemplates' },
    { to: '/windows-releases', label: t('nav.releases'), icon: 'releases' },
    { to: '/staff', label: t('nav.staff'), icon: 'staff' },
  ];
  // The rail lists help with the daily pages; on phones the four tabs stay, and help is in the menu.
  const help: Item = { to: '/help', label: t('nav.help'), icon: 'help' };
  // What changed since the last weekly report; on phones it is in the menu, the tab bar keeps four tabs.
  const since: Item = { to: '/since', label: t('nav.since'), icon: 'history' };
  // The 18 controls explained; in the rail after the customers, on phones in the menu.
  const controls: Item = { to: '/controls', label: t('nav.controls'), icon: 'shield' };
  const railPages = [main[0]!, since, main[1]!, main[2]!, controls, main[3]!, help];

  return (
    <div className="shell">
      <a className="skip-link" href="#main">{t('nav.skip')}</a>
      <aside className="rail" aria-label={t('app.name')}>
        <NavLink to="/overview" viewTransition className="brand" aria-label={t('nav.home')}>
          <Logo />
          <span className="brand-product">{t('app.name')}</span>
        </NavLink>
        <button type="button" className="rail-search" onClick={() => setPalette(true)} aria-label={t('palette.open')}
          aria-keyshortcuts={shortcut.startsWith('⌘') ? 'Meta+K' : 'Control+K'}>
          <Icon name="search" />
          <span className="rail-label" aria-hidden="true">{t('palette.open')}</span>
          <kbd className="rail-kbd" aria-hidden="true">{shortcut}</kbd>
        </button>
        <nav className="rail-nav" aria-label={t('nav.main')}>
          {railPages.map((item) => <RailLink key={item.to} item={item} />)}
          <p className="rail-group"><span className="rail-group-text">{t('nav.admin')}</span></p>
          {admin.map((item) => <RailLink key={item.to} item={item} />)}
        </nav>
        <AccountButton className="rail-account" />
      </aside>
      <div className="shell-main">
        <header className="topbar">
          <NavLink to="/overview" viewTransition className="brand" aria-label={t('nav.home')}>
            <Logo />
            <span className="brand-product">{t('app.name')}</span>
          </NavLink>
          <button type="button" className="icon-button topbar-search" onClick={() => setPalette(true)} aria-label={t('palette.open')}>
            <Icon name="search" />
          </button>
          <AccountButton className="topbar-account" compact />
        </header>
        <main id="main" className="content" tabIndex={-1}>
          <ScreenBoundary>
            <Suspense fallback={<Loading />}>
              <Outlet />
            </Suspense>
          </ScreenBoundary>
        </main>
      </div>
      <nav className="tabbar" aria-label={t('nav.main')}>
        {main.map((item) => (
          <NavLink key={item.to} to={item.to} viewTransition className="tab-link">
            <span className="tab-pill" aria-hidden="true"><Icon name={item.icon} /></span>
            <span>{item.to === '/findings' ? t('nav.queueShort') : item.to === '/reports' ? t('nav.reportsShort') : item.label}</span>
          </NavLink>
        ))}
        <button type="button" className="tab-link" popoverTarget={menuId}>
          <span className="tab-pill" aria-hidden="true"><Icon name="menu" /></span>
          <span>{t('nav.menu')}</span>
        </button>
      </nav>
      <AccountMenu admin={admin} help={help} since={since} controls={controls} />
      <CommandPalette open={palette} pages={[...railPages, ...admin]} onClose={() => setPalette(false)} />
    </div>
  );
}

function RailLink({ item }: { item: Item }) {
  return (
    <NavLink to={item.to} viewTransition className="rail-link">
      <span className="rail-pill" aria-hidden="true" />
      <Icon name={item.icon} />
      <span className="rail-label">{item.label}</span>
      {item.count !== undefined && item.count > 0 && (
        <span className="rail-count">{item.alert && <span className="rail-dot" aria-hidden="true" />}{item.count}</span>
      )}
    </NavLink>
  );
}

function AccountButton({ className, compact = false }: { className: string; compact?: boolean }) {
  const { t } = useI18n();
  const { staff } = useAuth();
  const roles = staff.roles.map((role) => t(`role.${role}`)).join(', ');
  return (
    <button type="button" className={`account-button ${className}`} popoverTarget={menuId}
      aria-label={t('account.open', { name: staff.displayName ?? staff.entraUserId, roles })}>
      <span className="avatar" aria-hidden="true">{initials(staff.displayName)}</span>
      {!compact && (
        <span className="account-text" aria-hidden="true">
          <span className="account-name">{staff.displayName ?? staff.entraUserId}</span>
          <span className="account-role">{roles}</span>
        </span>
      )}
    </button>
  );
}

function AccountMenu({ admin, help, since, controls }: { admin: Item[]; help: Item; since: Item; controls: Item }) {
  const { t } = useI18n();
  const { staff } = useAuth();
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
      <div className="menu-section">
        {[since, controls, help].map((item) => (
          <NavLink key={item.to} to={item.to} viewTransition className="menu-item" onClick={closeMenu}>
            <Icon name={item.icon} />{item.label}
          </NavLink>
        ))}
      </div>
      <nav className="account-admin" aria-label={t('nav.admin')}>
        <p className="menu-label">{t('nav.admin')}</p>
        {admin.map((item) => (
          <NavLink key={item.to} to={item.to} viewTransition className="menu-item" onClick={closeMenu}>
            <Icon name={item.icon} />{item.label}
          </NavLink>
        ))}
      </nav>
      <div className="menu-section" role="group" aria-labelledby="theme-label">
        <p className="menu-label" id="theme-label">{t('theme.label')}</p>
        <div className="segmented-control segmented-full">
          {themes.map((value) => (
            <button key={value} type="button" className="segment" aria-pressed={theme === value} onClick={() => setTheme(value)}>
              {t(`theme.${value}`)}
            </button>
          ))}
        </div>
      </div>
      <div className="menu-section" role="group" aria-labelledby="motion-label">
        <p className="menu-label" id="motion-label">{t('motion.label')}</p>
        <div className="segmented-control segmented-full">
          {motions.map((value) => (
            <button key={value} type="button" className="segment" aria-pressed={motion === value} onClick={() => setMotion(value)}>
              {t(`motion.${value}`)}
            </button>
          ))}
        </div>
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
