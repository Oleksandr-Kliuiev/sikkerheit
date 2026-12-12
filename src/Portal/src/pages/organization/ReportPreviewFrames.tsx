import { useCallback, useEffect, useRef, useState } from 'react';

const LOAD_LIMIT_MS = 30_000;

/** Only a draft from this portal's own service may be framed. */
export function isDraftLink(href: string): boolean {
  const url = new URL(href, window.location.origin);
  return url.origin === window.location.origin && /^\/api\/v1\/organizations\/[^/]+\/reports\/preview$/.test(url.pathname);
}

/** A report answer is an HTML page with a language; a refusal is a problem document, or an error page of the browser. */
export function holdsReport(frame: HTMLIFrameElement): boolean {
  try {
    const page = frame.contentDocument;
    return page?.contentType === 'text/html' && page.querySelector('html[lang]') !== null;
  } catch {
    return false;
  }
}

/**
 * The draft in its own document, with the headers of the print endpoint. The page on screen stays until the next one has
 * loaded behind it, so a change never blanks the preview; the reader's place in the page is carried over.
 */
export function ReportPreviewFrames({ href, title, waiting, onLoaded, onFailed }: {
  /** The draft to show; null keeps what is on screen (the pane is out of sight on a phone). */
  href: string | null;
  title: string;
  waiting: string;
  onLoaded: (href: string) => void;
  onFailed: (href: string) => void;
}) {
  const [current, setCurrent] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const shown = useRef<HTMLIFrameElement>(null);
  const next = href && href !== current && href !== failed ? href : null;

  // A frame takes the keyboard without matching :focus, so the window's blur and focus tell when it has.
  const [focused, setFocused] = useState(false);
  useEffect(() => {
    const check = () => window.setTimeout(() => setFocused(document.activeElement === shown.current), 0);
    window.addEventListener('blur', check);
    window.addEventListener('focus', check);
    return () => {
      window.removeEventListener('blur', check);
      window.removeEventListener('focus', check);
    };
  }, []);

  const fail = useCallback((target: string) => {
    setFailed(target);
    onFailed(target);
  }, [onFailed]);

  useEffect(() => {
    if (!next) return;
    const timer = window.setTimeout(() => fail(next), LOAD_LIMIT_MS);
    return () => window.clearTimeout(timer);
  }, [next, fail]);

  function accept(frame: HTMLIFrameElement, target: string) {
    if (!holdsReport(frame)) {
      fail(target);
      return;
    }
    try {
      const offset = shown.current?.contentWindow?.scrollY ?? 0;
      if (frame.contentWindow && frame.contentWindow.scrollY !== offset) frame.contentWindow.scrollTo(0, offset);
    } catch {
      // Without access to the frame the new page starts at its top.
    }
    setCurrent(target);
    onLoaded(target);
  }

  return (
    <div className={`builder-frames${focused ? ' builder-frames-focused' : ''}`}>
      {!current && waiting && <p className="builder-frames-wait muted" role="status">{waiting}</p>}
      {current && <iframe key={current} ref={shown} className="builder-frame" src={current} title={title} sandbox="allow-same-origin" />}
      {next && (
        <iframe key={next} className="builder-frame builder-frame-next" src={next} title={title} sandbox="allow-same-origin" aria-hidden="true" tabIndex={-1}
          onLoad={(event) => accept(event.currentTarget, next)} />
      )}
    </div>
  );
}
