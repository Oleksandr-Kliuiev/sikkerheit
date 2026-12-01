import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { useI18n } from '../i18n/i18n';
import { prefersReducedMotion } from '../lib/motion';
import { Icon } from './Icon';

type Tone = 'info' | 'good' | 'warn';
interface ToastInput { text: string; tone?: Tone; undo?: () => void }
interface Toast extends ToastInput { id: number }

interface Toasts {
  show: (toast: ToastInput) => void;
  dismiss: (id: number) => void;
  toast: Toast | null;
  leaving: boolean;
  /** The outlet of the newest open dialog; '' means the page region. */
  host: string;
  register: (outlet: string) => () => void;
}

const ToastContext = createContext<Toasts | null>(null);
const noop = () => undefined;

export function useToast(): (toast: ToastInput) => void {
  return useContext(ToastContext)?.show ?? noop;
}

/**
 * One notice at a time. The ring counts down (4.5 s, 7 s with «Angre») and pauses while pointed at or focused
 * (WCAG 2.2.1). A modal dialog makes the rest of the page inert, so an open dialog shows the notice in its own
 * region (ToastOutlet in Dialog); otherwise the page region does.
 */
export function ToastProvider({ children }: { children: ReactNode }) {
  const sequence = useRef(0);
  const outlets = useRef<string[]>([]);
  const [host, setHost] = useState('');
  const [toast, setToast] = useState<Toast | null>(null);
  const [leaving, setLeaving] = useState(false);

  const show = useCallback((input: ToastInput) => {
    sequence.current += 1;
    setLeaving(false);
    setToast({ ...input, id: sequence.current });
  }, []);

  const dismiss = useCallback((id: number) => {
    if (prefersReducedMotion()) {
      setToast((current) => (current?.id === id ? null : current));
      return;
    }
    setLeaving(true);
    window.setTimeout(() => setToast((current) => (current?.id === id ? null : current)), 170);
  }, []);

  const register = useCallback((outlet: string) => {
    outlets.current = [...outlets.current, outlet];
    setHost(outlet);
    return () => {
      outlets.current = outlets.current.filter((item) => item !== outlet);
      setHost(outlets.current.at(-1) ?? '');
    };
  }, []);

  const value = useMemo(() => ({ show, dismiss, toast, leaving, host, register }), [show, dismiss, toast, leaving, host, register]);
  return (
    <ToastContext.Provider value={value}>
      {children}
      <PageOutlet />
    </ToastContext.Provider>
  );
}

function ToastCard({ context }: { context: Toasts }) {
  const { t } = useI18n();
  const { toast, leaving, dismiss } = context;
  if (!toast) return null;
  return (
    <div key={toast.id} className={`toast toast-${toast.tone ?? 'info'}${leaving ? ' toast-leaving' : ''}`}>
      <Icon name={toast.tone === 'good' ? 'ok' : toast.tone === 'warn' ? 'warning' : 'info'} />
      <span className="toast-text">{toast.text}</span>
      {toast.undo && (
        <button type="button" className="toast-undo" onClick={() => { toast.undo?.(); dismiss(toast.id); }}>
          {t('toast.undo')}
        </button>
      )}
      <svg className="toast-ring" viewBox="0 0 20 20" aria-hidden="true">
        <circle className="toast-ring-track" cx="10" cy="10" r="8" />
        <circle className={`toast-ring-time${toast.undo ? ' toast-ring-long' : ''}`} data-timer="" cx="10" cy="10" r="8"
          onAnimationEnd={() => dismiss(toast.id)} />
      </svg>
      <button type="button" className="icon-button" aria-label={t('common.close')} onClick={() => dismiss(toast.id)}>
        <Icon name="close" />
      </button>
    </div>
  );
}

/** The page region: a manual popover, so it stays above the sticky bars and the phone tabs. */
function PageOutlet() {
  const context = useContext(ToastContext);
  const region = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const element = region.current as (HTMLDivElement & { showPopover?: () => void }) | null;
    try {
      if (element?.showPopover && !element.matches(':popover-open')) element.showPopover();
    } catch {
      // Without the popover API the region stays in the page flow.
    }
  }, []);
  return (
    <div ref={region} className="toasts" popover="manual" role="status">
      {context && context.host === '' && <ToastCard context={context} />}
    </div>
  );
}

/** A live region inside a dialog; it exists before a notice arrives, so screen readers announce it. */
export function ToastOutlet() {
  const context = useContext(ToastContext);
  const outlet = useId();
  const register = context?.register;
  useEffect(() => register?.(outlet), [register, outlet]);
  return (
    <div className="toasts toasts-dialog" role="status">
      {context && context.host === outlet && <ToastCard context={context} />}
    </div>
  );
}
