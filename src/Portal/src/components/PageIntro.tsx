import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useI18n } from '../i18n/i18n';
import { Icon } from './Icon';

const storageKey = (page: string) => `sikkerheit.intro.${page}`;

function storedHidden(page: string, compact: boolean): boolean {
  try {
    const saved = window.localStorage.getItem(storageKey(page));
    return saved === null ? compact : saved === 'hidden';
  } catch {
    return compact;
  }
}

/**
 * What a page is for, in one line and a few points, for someone who opens it for the first time. Hidden per page and
 * remembered in this browser; a small link brings it back. Focus follows the button that replaces the one pressed.
 */
export function PageIntro({ page, title, lines, compact = false }: { compact?: boolean; page: string; title: string; lines: ReactNode[] }) {
  const { t } = useI18n();
  const [hidden, setHidden] = useState(() => storedHidden(page, compact));
  const show = useRef<HTMLButtonElement>(null);
  const hide = useRef<HTMLButtonElement>(null);
  const moved = useRef(false);
  useEffect(() => {
    if (!moved.current) return;
    moved.current = false;
    (hidden ? show : hide).current?.focus();
  }, [hidden]);
  const change = (next: boolean) => {
    moved.current = true;
    setHidden(next);
    try {
      if (next || compact) window.localStorage.setItem(storageKey(page), next ? 'hidden' : 'shown');
      else window.localStorage.removeItem(storageKey(page));
    } catch {
      // Without storage the choice lasts for this visit.
    }
  };
  if (hidden) {
    return (
      <p className="page-intro-mini">
        <button ref={show} type="button" className="link-button" onClick={() => change(false)}>
          <Icon name="help" />{t('intro.show')}
        </button>
      </p>
    );
  }
  return (
    <section className="page-intro" aria-label={t('intro.label')}>
      <div className="page-intro-text">
        <p className="page-intro-title">{title}</p>
        {/* Each point is one block of running text, so a word button inside it never reads as a column of its own. */}
        <ul>{lines.map((line, index) => <li key={index}><span className="page-intro-line">{line}</span></li>)}</ul>
      </div>
      <button ref={hide} type="button" className="button button-secondary" onClick={() => change(true)}>{t('intro.hide')}</button>
    </section>
  );
}
