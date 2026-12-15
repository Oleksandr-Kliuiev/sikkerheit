import { Link } from 'react-router';
import { useI18n } from '../i18n/i18n';
import { dot, formatDateTime } from '../lib/format';
import type { OverviewSummary } from '../lib/overview';

/**
 * How fresh the customer data behind a page is, over every source of every monitored customer. Green only when nothing
 * is missing; otherwise the warning tone with the count and the way to the customers that need a look. The dot stays
 * beside the first line of the words.
 */
export function FreshnessLine({ summary, updatedAt, showLink = true }: { summary: OverviewSummary | null; updatedAt: number; showLink?: boolean }) {
  const { t, locale } = useI18n();
  if (!summary || !updatedAt) {
    return null;
  }
  const time = formatDateTime(new Date(updatedAt).toISOString(), locale);
  const complete = summary.missingData === 0;
  // A customer without any source is not missing data, it is not watched yet: counted apart, with its own filter.
  const unmonitored = summary.unmonitored > 0 && (
    <Link className="inline-link" to="/organizations?state=setup">{t('freshness.unmonitored', { count: summary.unmonitored })}</Link>
  );
  return (
    <p className={`freshness ${complete ? 'freshness-good' : 'freshness-warn'}`}>
      <span className="freshness-dot" aria-hidden="true" />
      <span className="freshness-text">
        {summary.monitored === 0
          ? t('freshness.lineUpdated', { time })
          : complete
            ? t('freshness.lineComplete', { time, count: summary.monitored })
            : t('freshness.lineMissing', { time, missing: summary.missingData, count: summary.monitored })}
        {showLink && !complete && <>{dot}<Link className="inline-link" to="/organizations?state=gap">{t('freshness.show')}</Link></>}
        {unmonitored && <>{dot}{unmonitored}</>}
      </span>
    </p>
  );
}
