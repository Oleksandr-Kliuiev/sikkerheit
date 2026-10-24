import { Link } from 'react-router';
import { useI18n } from '../i18n/i18n';
import { formatDateTime } from '../lib/format';
import type { OverviewSummary } from '../lib/overview';

/**
 * How fresh the customer data behind a page is. Green only when nothing is missing; otherwise the warning tone
 * with the count and the way to the customers that need a look. The dot stays beside the first line of the words.
 */
export function FreshnessLine({ summary, updatedAt }: { summary: OverviewSummary | null; updatedAt: number }) {
  const { t, locale } = useI18n();
  if (!summary || !updatedAt) {
    return null;
  }
  const time = formatDateTime(new Date(updatedAt).toISOString(), locale);
  const complete = summary.missingData === 0;
  return (
    <p className={`freshness ${complete ? 'freshness-good' : 'freshness-warn'}`}>
      <span className="freshness-dot" aria-hidden="true" />
      <span className="freshness-text">
        {complete
          ? t('freshness.lineComplete', { time, count: summary.customers })
          : t('freshness.lineMissing', { time, missing: summary.missingData, count: summary.customers })}
        {!complete && <> · <Link className="inline-link" to="/organizations?state=gap">{t('freshness.show')}</Link></>}
      </span>
    </p>
  );
}
