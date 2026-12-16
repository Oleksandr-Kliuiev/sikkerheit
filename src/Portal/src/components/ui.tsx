import { cloneElement, isValidElement, useCallback, useEffect, useId, useRef, useState, type ButtonHTMLAttributes, type KeyboardEventHandler, type ReactNode, type Ref } from 'react';
import { ApiError } from '../api/client';
import { useI18n } from '../i18n/i18n';
import { prefersReducedMotion } from '../lib/motion';
import { PanelBoundary } from './ErrorBoundary';
import { Icon, type IconName, severityIcon } from './Icon';
import { ToastOutlet } from './Toasts';
import { Whole } from './Whole';

type Tone = 'neutral' | 'good' | 'warn' | 'bad' | 'info';

export function Button({
  variant = 'secondary',
  busy = false,
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'secondary' | 'danger' | 'link'; busy?: boolean; ref?: Ref<HTMLButtonElement> }) {
  return (
    <button type="button" {...props} className={`button button-${variant} ${props.className ?? ''}`} disabled={props.disabled || busy}
      aria-busy={busy || undefined}>
      {children}
    </button>
  );
}

export function Badge({ tone = 'neutral', children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

/** Severity is never colour alone: an octagon for critical, a triangle for warning, and the word. */
export function SeverityBadge({ severity, resolved = false }: { severity: string; resolved?: boolean }) {
  const { t } = useI18n();
  if (resolved) {
    // «Lukket», not «Løst»: a policy change or a retired PC closes a finding too; only a fresh pass is verified.
    return <span className="badge badge-info badge-icon"><Icon name="check" />{t('technical.resolved')}</span>;
  }
  return (
    <span className={`badge badge-${severityTone(severity)} badge-icon`}>
      <Icon name={severityIcon(severity)} />
      {t(`severity.${severity}`)}
    </span>
  );
}

export function PageHeading({ title, lead, icon, children, className = '' }: {
  title: string; lead?: string; icon: IconName; children?: ReactNode; className?: string;
}) {
  return (
    <div className={`page-header tool-header ${className}`}>
      <div className="tool-heading">
        <span className="tool-mark"><Icon name={icon} /></span>
        <div>
          <h1 tabIndex={-1}><Whole text={title} /></h1>
          {lead && <p className="page-sub"><Whole text={lead} /></p>}
        </div>
      </div>
      {children}
    </div>
  );
}

export function Section({ title, icon, actions, children, id }: { icon?: IconName; title?: ReactNode; actions?: ReactNode; children: ReactNode; id?: string }) {
  return (
    <section className="card" aria-labelledby={title && id ? id : undefined}>
      {(title || actions) && (
        <header className="card-header">
          {title && <h2 id={id} className={icon ? 'section-name' : undefined}>
            {icon && <span className="section-mark"><Icon name={icon} /></span>}
            {typeof title === 'string' ? <Whole text={title} /> : title}
          </h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Loading() {
  const { t } = useI18n();
  return (
    <p className="muted loading-status" role="status">
      <Icon name="refresh" className="spin" />
      {t('common.loading')}
    </p>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty"><Icon name="queue" />{children}</p>;
}

/** The localized text of an API problem; unknown errors become the generic message. */
export function useProblemText() {
  const { t } = useI18n();
  return (error: unknown): string => {
    if (error instanceof ApiError) {
      const text = t(`problem.${error.code}`);
      return text === `problem.${error.code}` ? t('problem.temporarily_unavailable') : text;
    }
    return t('problem.temporarily_unavailable');
  };
}

export function ErrorMessage({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const { t } = useI18n();
  const problem = useProblemText();
  if (!error) {
    return null;
  }
  return (
    <div className="message message-bad" role="alert">
      <span className="problem-text"><Icon name="warning" />{problem(error)}</span>
      {onRetry && (
        <Button variant="link" onClick={onRetry}>
          {t('common.retry')}
        </Button>
      )}
    </div>
  );
}

export function Notice({ tone = 'info', children }: { tone?: Tone; children: ReactNode }) {
  return (
    <div className={`message message-${tone}`} role={tone === 'bad' ? 'alert' : 'status'}>
      {children}
    </div>
  );
}

export function Field({ label, help, children }: { label: ReactNode; help?: ReactNode; children: (id: string) => ReactNode }) {
  const id = useId();
  const helpId = useId();
  const control = children(id);
  // The help belongs to the control for assistive technology too; a control's own error stays first.
  const described = help && isValidElement<{ 'aria-describedby'?: string }>(control) && typeof control.type === 'string'
    ? cloneElement(control, { 'aria-describedby': [control.props['aria-describedby'], helpId].filter(Boolean).join(' ') })
    : control;
  return (
    <div className="field">
      <label htmlFor={id}>{typeof label === 'string' ? <Whole text={label} /> : label}</label>
      {described}
      {help && <p id={helpId} className="help">{typeof help === 'string' ? <Whole text={help} /> : help}</p>}
    </div>
  );
}

export function Facts({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="facts">
      {items.map(([term, value], index) => (
        <div key={index} className="fact">
          <dt>{term}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * A modal dialog on the native <dialog> element: focus trap, Escape, backdrop and focus return come from the browser.
 * The drawer variant slides in from the right (a sheet from below on phones) and plays its exit on the content it
 * still holds before onClose runs; with reduced motion it closes at once.
 */
export function Dialog({ open, title, onClose, children, footer, wide = false, variant = 'modal', header, onKeyDown, closeOnBackdrop = false, className: extra }: {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  variant?: 'modal' | 'drawer' | 'group';
  onKeyDown?: KeyboardEventHandler<HTMLDialogElement>;
  /** Content above the title in the header (badges of a finding). */
  header?: ReactNode;
  /** A click on the dimmed page around the dialog closes it (a dialog that only shows; never one with a form). */
  closeOnBackdrop?: boolean;
  className?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const footerRef = useRef<HTMLElement>(null);
  const { t } = useI18n();
  const titleId = useId();
  const [closing, setClosing] = useState(false);
  const timer = useRef<number | null>(null);
  useEffect(() => () => {
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = null;
  }, [open]);
  const requestClose = useCallback(() => {
    if (timer.current !== null) return;
    if (variant === 'modal' || prefersReducedMotion()) {
      onClose();
      return;
    }
    setClosing(true);
    timer.current = window.setTimeout(() => {
      timer.current = null;
      setClosing(false);
      onClose();
    }, variant === 'drawer' ? 170 : 260);
  }, [onClose, variant]);
  useEffect(() => {
    if (!open) {
      return;
    }
    // Runs before showModal moves focus. A dialog that unmounts while open skips the browser's focus return,
    // so focus goes back to the opener here.
    const opener = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null;
    return () => {
      if (opener?.isConnected) opener.focus({ preventScroll: true });
    };
  }, [open]);
  const body = useRef<HTMLDivElement>(null);
  const [scrolls, setScrolls] = useState(false);
  useEffect(() => {
    // A long text with nothing to press in it scrolls for the keyboard too: the body itself takes the focus.
    const element = body.current;
    if (!open || !element || typeof ResizeObserver === 'undefined') return;
    const measure = () => setScrolls(element.scrollHeight > element.clientHeight + 1
      && !element.querySelector('a[href], summary, :is(button, input, select, textarea):not(:disabled)'));
    const size = new ResizeObserver(measure);
    const content = new MutationObserver(measure);
    size.observe(element);
    content.observe(element, { childList: true, subtree: true, attributeFilter: ['disabled'] });
    return () => { size.disconnect(); content.disconnect(); };
  }, [open]);
  const hasFooter = Boolean(footer);
  useEffect(() => {
    // Notices in the dialog sit just above its actions; the bar grows with an error or a hint.
    const dialog = ref.current;
    const bar = footerRef.current;
    if (!dialog || !bar || typeof ResizeObserver === 'undefined') {
      dialog?.style.removeProperty('--footer-height');
      return;
    }
    const observer = new ResizeObserver(() => dialog.style.setProperty('--footer-height', `${bar.offsetHeight}px`));
    observer.observe(bar);
    return () => observer.disconnect();
  }, [open, hasFooter]);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) {
      return;
    }
    if (open && !dialog.open) {
      // Capture the row before showModal moves focus into the top layer. Deep links open from the centre.
      if (variant === 'group' && !prefersReducedMotion()) {
        const row = document.activeElement?.closest('.finding-row, .attention-item, .row-subject, tr.clickable');
        const rect = row?.getBoundingClientRect();
        if (rect) {
          dialog.style.setProperty('--row-x', `${rect.left + rect.width / 2 - window.innerWidth / 2}px`);
          dialog.style.setProperty('--row-y', `${rect.top + rect.height / 2 - window.innerHeight / 2}px`);
        }
      }
      dialog.showModal?.();
    } else if (!open && dialog.open) {
      dialog.close?.();
    }
  }, [open, variant]);
  const className = ['dialog', wide ? 'dialog-wide' : '', variant === 'drawer' ? 'dialog-drawer' : '', closing ? 'dialog-closing' : '', extra ?? '']
    .filter(Boolean).join(' ');
  return (
    <dialog ref={ref} className={className} aria-labelledby={open ? titleId : undefined} onClose={event => { if (event.target === event.currentTarget && open) onClose(); }} onKeyDown={onKeyDown}
      onClick={closeOnBackdrop ? (event) => {
        // The backdrop belongs to the <dialog> element: a click outside its box lands on the dialog itself.
        if (event.target !== event.currentTarget) return;
        const box = event.currentTarget.getBoundingClientRect();
        const outside = event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom;
        if (outside) requestClose();
      } : undefined}
      onCancel={(event) => {
        if (event.target !== event.currentTarget) return;
        event.preventDefault();
        requestClose();
      }}>
      {open && (
        <>
          <header className="dialog-header">
            <div className="dialog-heading">
              {header}
              <h2 id={titleId}>{typeof title === 'string' ? <Whole text={title} /> : title}</h2>
            </div>
            <button type="button" className="icon-button dialog-close" onClick={requestClose} aria-label={t('common.close')}>
              <Icon name="close" />
            </button>
          </header>
          <PanelBoundary>
            <div ref={body} className="dialog-body" {...(scrolls ? { tabIndex: 0, role: 'group', 'aria-labelledby': titleId } : {})}>{children}</div>
            {footer && <footer ref={footerRef} className="dialog-footer">{footer}</footer>}
          </PanelBoundary>
          <ToastOutlet />
        </>
      )}
    </dialog>
  );
}

export function severityTone(severity: string): Tone {
  return severity === 'critical' ? 'bad' : 'warn';
}

export function resultTone(result: string | null | undefined): Tone {
  switch (result) {
    case 'pass':
      return 'good';
    case 'fail':
      return 'bad';
    case 'unknown':
      return 'warn';
    default:
      return 'neutral';
  }
}
