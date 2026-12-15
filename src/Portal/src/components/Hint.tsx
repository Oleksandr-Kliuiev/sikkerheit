import { Fragment, useEffect, useId, useRef, type MouseEvent, type ReactNode, type RefObject } from 'react';
import { Link, useInRouterContext } from 'react-router';
import { useI18n } from '../i18n/i18n';
import { Icon } from './Icon';
import { Whole } from './Whole';

/** The words the portal explains. Their texts are glossary.<word>.title, .text and .example in every dictionary. */
export const glossaryWords = [
  'kontroll', 'kontrollpunkt', 'problem', 'kritisk', 'advarsel', 'fersk', 'dekning', 'ukjent', 'informasjon', 'status', 'arbeid',
  'verifisert', 'andreLukkinger', 'risikoAkseptert', 'undertrykt', 'policy', 'tenant', 'agent', 'innsamling', 'atera',
] as const;
export type GlossaryWord = (typeof glossaryWords)[number];

/** Words whose title starts with a name keep their capital letter inside a sentence. */
const named = new Set<GlossaryWord>(['atera']);

/** Phones get the explanation as a sheet above the tab bar (CSS), not next to the word. */
const phone = '(max-width: 759px)';

type PopoverElement = HTMLElement & { hidePopover?: () => void };

/** Below the word and inside the window, above it when there is no room below. */
function place(anchor: HTMLElement, bubble: HTMLElement) {
  if (window.matchMedia?.(phone).matches) {
    bubble.style.removeProperty('left');
    bubble.style.removeProperty('top');
    return;
  }
  const rect = anchor.getBoundingClientRect();
  const left = Math.min(Math.max(12, rect.left), window.innerWidth - bubble.offsetWidth - 12);
  let top = rect.bottom + 8;
  if (top + bubble.offsetHeight > window.innerHeight - 12) top = Math.max(12, rect.top - bubble.offsetHeight - 8);
  bubble.style.left = `${left}px`;
  bubble.style.top = `${top}px`;
}

/** Keeps an open explanation next to its trigger while the page scrolls, and closes it when the trigger leaves the window. */
function useFollow(anchor: RefObject<HTMLButtonElement | null>, bubble: RefObject<HTMLSpanElement | null>) {
  useEffect(() => {
    const element = bubble.current;
    const trigger = anchor.current;
    if (!element || !trigger) return;
    let frame = 0;
    const follow = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const rect = trigger.getBoundingClientRect();
        if (rect.bottom < 0 || rect.top > window.innerHeight) (element as PopoverElement).hidePopover?.();
        else place(trigger, element);
      });
    };
    const stop = () => {
      window.removeEventListener('scroll', follow, { capture: true });
      window.removeEventListener('resize', follow);
    };
    const onToggle = (event: Event) => {
      if ((event as ToggleEvent).newState === 'open') {
        place(trigger, element);
        // Hidden until placed, so it never flashes in the middle of the window.
        element.dataset.placed = '';
        window.addEventListener('scroll', follow, { capture: true, passive: true });
        window.addEventListener('resize', follow);
      } else {
        delete element.dataset.placed;
        stop();
      }
    };
    element.addEventListener('toggle', onToggle);
    return () => {
      cancelAnimationFrame(frame);
      element.removeEventListener('toggle', onToggle);
      stop();
    };
  }, [anchor, bubble]);
}

// Only in memory, so a new visit from the menu never reopens an old explanation.
let returnHint: { entry?: string; path: string; index: number; label: string | null } | null = null;

/**
 * A label with a dotted underline that opens a short explanation. It is a toggletip on the native popover: Escape and
 * a click outside close it, it shows above an open dialog, and the browser tells assistive technology that the label
 * is expanded. While the page scrolls the explanation follows its label, and it closes when the label leaves the window
 * or a link inside it is followed.
 */
export function Tip({ label, title, text, children }: { label: ReactNode; title: string; text: ReactNode; children?: ReactNode }) {
  const { t } = useI18n();
  const id = useId();
  const anchor = useRef<HTMLButtonElement>(null);
  const bubble = useRef<HTMLSpanElement>(null);
  useFollow(anchor, bubble);
  useEffect(() => {
    const button = anchor.current;
    if (!button || !returnHint || returnHint.entry !== window.history.state?.key || returnHint.path !== location.pathname + location.search) return;
    if (document.querySelectorAll('button.term').item(returnHint.index) !== button || button.textContent !== returnHint.label) return;
    const frame = requestAnimationFrame(() => {
      if (!button.isConnected) return;
      returnHint = null;
      button.scrollIntoView?.({ block: 'center' });
      button.focus({ preventScroll: true });
      bubble.current?.showPopover?.();
    });
    return () => cancelAnimationFrame(frame);
  }, []);
  // Capture the originating history entry before the router follows the glossary link.
  const closeOnLink = (event: MouseEvent) => {
    if (!(event.target as HTMLElement).closest('a')) return;
    if (anchor.current && !event.ctrlKey && !event.metaKey) {
      returnHint = { entry: window.history.state?.key, path: location.pathname + location.search,
        index: Array.from(document.querySelectorAll('button.term')).indexOf(anchor.current), label: anchor.current.textContent };
    }
    (bubble.current as PopoverElement | null)?.hidePopover?.();
  };
  return (
    <>
      <button ref={anchor} type="button" className="term" popoverTarget={id}>{label}</button>
      {/* Spans only: a label sits in paragraphs, list items and table headers. */}
      <span ref={bubble} id={id} popover="auto" className="hint" role="dialog" aria-labelledby={`${id}-title`} onClickCapture={closeOnLink}>
        <span className="hint-head">
          <strong id={`${id}-title`}>{title}</strong>
          <button type="button" className="icon-button hint-close" popoverTarget={id} popoverTargetAction="hide" aria-label={t('glossary.close')}>
            <Icon name="close" />
          </button>
        </span>
        <span className="hint-text">{text}</span>
        {children}
      </span>
    </>
  );
}

/** A word from the glossary: its explanation, an example and a link to the glossary on the help page. */
export function Term({ word, children, inline = false }: { word: GlossaryWord; children?: ReactNode; inline?: boolean }) {
  const { t } = useI18n();
  const title = t(`glossary.${word}.title`);
  const shown = children ?? (inline && !named.has(word) ? title.charAt(0).toLocaleLowerCase() + title.slice(1) : title);
  // A component shown outside the router (a test, an isolated panel) still links to the glossary.
  const routed = useInRouterContext();
  const more = `/help#ord-${word}`;
  return (
    <Tip label={shown} title={title} text={<Whole text={t(`glossary.${word}.text`)} />}>
      <span className="hint-example"><span>{t('glossary.example')}</span> <Whole text={t(`glossary.${word}.example`)} /></span>
      {routed
        ? <Link className="inline-link hint-more" to={more}>{t('glossary.more')}</Link>
        : <a className="inline-link hint-more" href={more}>{t('glossary.more')}</a>}
    </Tip>
  );
}

/** Why a check has no reliable answer, with what that means and what to do (reason.<code>, reasonHelp.<code>). */
export function Reason({ code }: { code: string }) {
  const { t } = useI18n();
  const label = t(`reason.${code}`);
  const help = t(`reasonHelp.${code}`);
  if (label === `reason.${code}`) return <code>{code}</code>;
  return help === `reasonHelp.${code}` ? <>{label}</> : <Tip label={label} title={label} text={help} />;
}

/** A translated sentence whose {placeholders} are React nodes, such as a Term or a link. */
export function Rich({ text, parts }: { text: string; parts: Record<string, ReactNode> }) {
  const pieces = text.split(/\{(\w+)\}/g);
  return <>{pieces.map((piece, index) => (index % 2 === 1 ? <Fragment key={index}>{parts[piece] ?? `{${piece}}`}</Fragment> : piece))}</>;
}
