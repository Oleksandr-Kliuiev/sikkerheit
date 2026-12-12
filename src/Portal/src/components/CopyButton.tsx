import { useState } from 'react';
import { useI18n } from '../i18n/i18n';
import { Button } from './ui';

export function CopyButton({ text, label }: { text: string; label?: string }) {
  // An earlier clipboard request may resolve after the displayed value changes.
  return <CopyAction key={text} text={text} label={label} />;
}

function CopyAction({ text, label }: { text: string; label: string | undefined }) {
  const { t } = useI18n();
  const [result, setResult] = useState<boolean>();
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setResult(true);
    } catch {
      setResult(false);
    }
  }
  return <div className="copy-control">
    <Button onClick={() => void copy()}>{result ? t('ux.copied') : (label ?? t('common.copy'))}</Button>
    <span role="status" className={result === false ? 'help' : 'visually-hidden'}>
      {result === false ? t('ux.manualCopy') : result && t('ux.copied')}
    </span>
    {result === false && <textarea readOnly aria-label={t('ux.manualCopy')} value={text}
      autoFocus onFocus={event => event.target.select()} />}
  </div>;
}
