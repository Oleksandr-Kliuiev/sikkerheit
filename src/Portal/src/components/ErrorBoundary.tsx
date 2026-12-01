import { Component, type ReactNode } from 'react';
import { useLocation } from 'react-router';
import { useI18n } from '../i18n/i18n';

interface BoundaryProps {
  children: ReactNode;
  /** A new value (the next page) starts clean. */
  resetKey?: string;
  fallback: (retry: () => void) => ReactNode;
}

interface BoundaryState {
  failed: boolean;
  key?: string;
}

/**
 * Without a boundary one failing component unmounts the whole portal and leaves a blank window. React reports the
 * caught error to the console itself.
 */
class Boundary extends Component<BoundaryProps, BoundaryState> {
  override state: BoundaryState = { failed: false, key: this.props.resetKey };

  static getDerivedStateFromError(): Partial<BoundaryState> {
    return { failed: true };
  }

  static getDerivedStateFromProps(props: BoundaryProps, state: BoundaryState): Partial<BoundaryState> | null {
    return props.resetKey === state.key ? null : { failed: false, key: props.resetKey };
  }

  override render() {
    return this.state.failed ? this.props.fallback(() => this.setState({ failed: false })) : this.props.children;
  }
}

const reload = () => window.location.reload();

/** A page that failed: the menu and the other pages keep working, and the next page starts clean. */
export function ScreenBoundary({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const { pathname } = useLocation();
  return (
    <Boundary resetKey={pathname} fallback={(retry) => (
      <div className="message message-bad screen-error" role="alert">
        <span><strong>{t('error.screen')}</strong> {t('error.screenHelp')}</span>
        <span className="button-row">
          <button type="button" className="button button-secondary" onClick={retry}>{t('common.retry')}</button>
          <button type="button" className="button button-link" onClick={reload}>{t('error.reload')}</button>
        </span>
      </div>
    )}>
      {children}
    </Boundary>
  );
}

/** The content of a panel that failed; its title and close button stay, the page behind it stays too. */
export function PanelBoundary({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  return (
    <Boundary fallback={() => (
      <div className="dialog-body">
        <div className="message message-bad" role="alert">{t('error.panel')}</div>
      </div>
    )}>
      {children}
    </Boundary>
  );
}

/** The last resort, when the frame itself failed: only a reload helps. */
export function AppBoundary({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  return (
    <Boundary fallback={() => (
      <main className="content">
        <div className="message message-bad" role="alert">
          <span><strong>{t('error.app')}</strong> {t('error.appHelp')}</span>
          <button type="button" className="button button-link" onClick={reload}>{t('error.reload')}</button>
        </div>
      </main>
    )}>
      {children}
    </Boundary>
  );
}
