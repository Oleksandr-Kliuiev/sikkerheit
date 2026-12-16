import { useI18n } from '../i18n/i18n';
import { complete, type BatchResult } from '../lib/finding-batch';
import { subjectText } from './FindingDrawer';
import { ErrorMessage } from './ui';
import { Whole } from './Whole';

export function BatchStatus({ result }: { result?: BatchResult }) {
  const { t } = useI18n();
  if (!result || complete(result)) return null;
  return <div className="batch-status" role="alert">
    {(['saved', 'changed', 'failed', 'remaining'] as const).map(key => result[key].length > 0 &&
      <p key={key}><strong>{t(`batch.${key}`, { count: result[key].length })}</strong>{' '}
        <Whole text={result[key].map(row => subjectText(row, t)).join(', ')} /></p>)}
    <ErrorMessage error={result.error} />
  </div>;
}
