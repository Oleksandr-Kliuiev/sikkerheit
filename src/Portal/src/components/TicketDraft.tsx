import { useEffect, useId, useRef, useState, type RefObject } from 'react';
import { useI18n } from '../i18n/i18n';
import { ATERA_HOME } from '../lib/atera-ticket';
import { Button } from './ui';
import { Rich } from './Hint';
import { Icon } from './Icon';

export function TicketDraft({ text, field, copyButton }: {
  text: string; field: RefObject<HTMLInputElement | null>; copyButton: RefObject<HTMLButtonElement | null>;
}) {
  const { t } = useI18n();
  const box = useRef<HTMLTextAreaElement>(null);
  const textId = useId();
  const [expanded, setExpanded] = useState(false);
  const [copy, setCopy] = useState<'idle' | 'copied' | 'manual'>('idle');
  useEffect(() => {
    if (copy !== 'copied') return;
    const timer = window.setTimeout(() => setCopy('idle'), 2500);
    return () => window.clearTimeout(timer);
  }, [copy]);
  async function copyText() {
    try {
      await navigator.clipboard.writeText(text);
      setCopy('copied');
    } catch {
      box.current?.focus();
      box.current?.select();
      setCopy('manual');
    }
  }

  return <>
    <ol className="atera-steps">
      <li>{t('ateraLink.step1')}</li>
      <li><Rich text={t('ateraLink.step2')} parts={{ atera: (
        <a className="inline-link" href={ATERA_HOME} target="_blank" rel="noopener noreferrer">{t('ateraLink.openAtera')}<Icon name="external" /></a>
      ) }} /></li>
      <li>{t('ateraLink.step3')}</li>
    </ol>
    <div className="field">
      <div className="atera-text-head">
        <label htmlFor={textId}>{t('ateraLink.textLabel')}</label>
        <Button ref={copyButton} onClick={() => void copyText()}>
          <Icon name={copy === 'copied' ? 'check' : 'copy'} />
          {t(copy === 'copied' ? 'ateraLink.copied' : 'ateraLink.copy')}
        </Button>
      </div>
      <textarea id={textId} ref={box} className="atera-ticket-text" readOnly value={text}
        rows={expanded ? text.split('\n').reduce((rows, line) => rows + Math.max(1, Math.ceil(line.length / 64)), 0) : 3} />
      <div className="button-row ticket-shortcuts">
        <button type="button" className="link-button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
          {t(expanded ? 'ux.less' : 'ux.viewText')}
        </button>
        <button type="button" className="link-button" onClick={() => field.current?.focus()}>{t('ux.paste')}</button>
      </div>
      <span role="status" className={copy === 'manual' ? 'help' : 'visually-hidden'}>
        {copy === 'copied' ? t('ateraLink.copiedStatus') : copy === 'manual' ? t('ateraLink.copyManual') : ''}
      </span>
    </div>
  </>;
}
