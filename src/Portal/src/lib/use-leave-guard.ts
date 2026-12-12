import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router';

type Pending = { to: string } | { delta: number };

interface Guard {
  leaveTo: (to: string) => void;
  popState: (event: PopStateEvent) => void;
}

/** The guard of the page that is open. */
let current: Guard | null = null;

// Listeners of window run in the order they were added, and the router adds its own when it mounts: this one has to be there first.
// Close one layer per Back gesture. The URL stays on the underlying list until the dialog accepts dismissal.
let restoring = false;
let position = 0;
let routedDialog = false;
export function rememberPosition() {
  const search = new URLSearchParams(window.location.search);
  routedDialog = search.has('finding') || search.has('device');
  position = (window.history.state as { idx?: number } | null)?.idx ?? 0;
}
window.addEventListener('popstate', (event) => {
  if (restoring) {
    restoring = false;
    event.stopImmediatePropagation();
    return;
  }
  const target = (event.state as { idx?: number } | null)?.idx;
  const dialogs = document.querySelectorAll<HTMLDialogElement>('dialog[open]');
  const top = dialogs.item(dialogs.length - 1);
  if (!current && routedDialog && dialogs.length === 1 && !top?.matches('.palette')) return;
  if (top && target !== undefined && target < position) {
    event.stopImmediatePropagation();
    restoring = true;
    window.history.go(position - target);
    const active = document.activeElement?.closest('dialog[open]') ?? top;
    active.dispatchEvent(new Event('cancel', { cancelable: true }));
    return;
  }
  current?.popState(event);
});

/** Takes over a navigation made in code while a page has unsaved work; false when nothing guards it. */
export function interceptLeave(to: string): boolean {
  if (!current) return false;
  current.leaveTo(to);
  return true;
}

/**
 * Unsaved work is not lost by accident: a link inside the portal and the browser's back and forward ask first, and the browser itself
 * asks before a reload or a closed tab. The portal runs on BrowserRouter, where useBlocker does not exist, so this stands in front of it.
 */
export function useLeaveGuard(active: boolean) {
  const navigate = useNavigate();
  const [pending, setPending] = useState<Pending | null>(null);
  const released = useRef(false);
  const lastField = useRef<HTMLElement | null>(null);

  useLayoutEffect(() => {
    if (!active) return;
    released.current = false;
    lastField.current = null;
    const rememberField = () => {
      const field = document.activeElement;
      if (field instanceof HTMLElement && field.matches('main input, main textarea, main select') &&
          !field.closest('.palette, dialog')) lastField.current = field;
    };
    rememberField();
    document.addEventListener('focusin', rememberField);
    // React Router numbers the history entries it writes; a step back or forward is the difference.
    const initialPosition = (window.history.state as { idx?: number } | null)?.idx;
    let undoing = false;

    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (!released.current) event.preventDefault();
    };
    const click = (event: MouseEvent) => {
      if (released.current || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>('a[href]') : null;
      if (!link || (link.target && link.target !== '_self') || link.hasAttribute('download')) return;
      const url = new URL(link.href, window.location.href);
      // Another site leaves through beforeunload; a hash on this page leaves nothing.
      if (url.origin !== window.location.origin) return;
      if (url.pathname + url.search === window.location.pathname + window.location.search) return;
      event.preventDefault();
      event.stopPropagation();
      setPending({ to: url.pathname + url.search + url.hash });
    };
    const popState = (event: PopStateEvent) => {
      if (released.current) return;
      if (undoing) {
        undoing = false;
        event.stopImmediatePropagation();
        return;
      }
      const to = (event.state as { idx?: number } | null)?.idx;
      const here = position || initialPosition;
      if (here === undefined || to === undefined || to === here) return;
      // The router never learns of this step, and the address goes back.
      event.stopImmediatePropagation();
      undoing = true;
      window.history.go(here - to);
      setPending({ delta: to - here });
    };

    current = { leaveTo: (to) => setPending({ to }), popState };
    window.addEventListener('beforeunload', beforeUnload);
    document.addEventListener('click', click, true);
    return () => {
      current = null;
      window.removeEventListener('beforeunload', beforeUnload);
      document.removeEventListener('click', click, true);
      document.removeEventListener('focusin', rememberField);
    };
  }, [active]);

  const stay = useCallback(() => {
    setPending(null);
    const field = lastField.current;
    if (field) requestAnimationFrame(() => {
      if (field.isConnected && !document.querySelector('dialog[open]')) field.focus();
    });
  }, []);
  const leave = useCallback(() => {
    if (!pending) return;
    released.current = true;
    setPending(null);
    if ('to' in pending) void navigate(pending.to);
    else window.history.go(pending.delta);
  }, [navigate, pending]);

  return { leaving: pending !== null, stay, leave };
}
