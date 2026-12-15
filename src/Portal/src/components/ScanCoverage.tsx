import { useI18n } from '../i18n/i18n';
import { collectionAdvice, errorDescription, type Collection, type CollectionError } from '../lib/collection-status';
import { dot, formatDateTime } from '../lib/format';
import { Badge } from './ui';

export function CollectionCounts({ scan }: { scan?: Collection }) {
  const { t } = useI18n();
  if (!scan) return null;
  return <div className="scan-counts">
    <span>{t('scan.counts', { reported: scan.reported, expected: scan.expected })}</span>
    {scan.errors.length > 0 && <Badge tone="warn">{t('scan.errors', { count: scan.errors.length })}</Badge>}
  </div>;
}

function Failure({ error }: { error: CollectionError }) {
  const { t, locale } = useI18n();
  const advice = collectionAdvice(error);
  const reasons = errorDescription(error, t);
  return <li>
    <strong>{t(`check.${error.checkId}`)}</strong>{dot}{error.checkId}
    {dot}{reasons}
    {error.attempts > 0 && <p className="help">
      {t('scan.attempts', { failures: error.failures, attempts: error.attempts })}
      {error.consecutiveFailures > 1 && <> {t('scan.series', { count: error.consecutiveFailures })}</>}
      {error.lastCollectedAt && <> {t('scan.lastData', { date: formatDateTime(error.lastCollectedAt, locale) })}</>}
    </p>}
    <p>{t(`scan.advice.${advice}`)}</p>
  </li>;
}

export function ScanCoverage({ scan }: { scan: Collection }) {
  const { t, locale } = useI18n();
  const unsupported = scan.unsupportedChecks ?? [];
  const changed = scan.policyVersion !== scan.currentPolicyVersion;
  const showMissing = scan.missingChecks.length > 0;
  const sameGap = showMissing && !changed && scan.matchesRequest && unsupported.length === scan.missingChecks.length
    && scan.missingChecks.every(id => unsupported.includes(id));
  const checks = (ids: string[]) => <ul>{ids.map(id => <li key={id}>{t(`check.${id}`)}{dot}{id}</li>)}</ul>;
  return <div className="scan-coverage">
    <div className="actions-row">
      <strong>{t('scan.latest', { date: formatDateTime(scan.completedAt, locale) })}</strong>
      <CollectionCounts scan={scan} />
    </div>
    <p className="help">{t('scan.source', { version: scan.agentVersion ?? t('care.timeouts.unknown'), policy: scan.policyVersion })}</p>
    {showMissing && <p>{t(scan.matchesRequest ? 'scan.asRequested' : 'scan.incomplete')}</p>}
    {showMissing && !sameGap && <details><summary>{t('scan.missing', { count: scan.missingChecks.length })}</summary>
      {checks(scan.missingChecks)}</details>}
    {changed && <p>{t('scan.changed', { previous: scan.policyVersion, current: scan.currentPolicyVersion })}</p>}
    {unsupported.length > 0 && <details>
      <summary>{t('scan.limited', { count: unsupported.length })}</summary>
      {scan.capabilitiesAt && <p className="help">{t('scan.capabilities', { date: formatDateTime(scan.capabilitiesAt, locale) })}</p>}
      {checks(unsupported)}
    </details>}
    {unsupported.length > 0 && <p>{t('scan.update')}</p>}
    {scan.errors.length > 0 && <>
      <p>{t('scan.included')}</p>
      <ul className="scan-errors">{scan.errors.map(error => <Failure key={error.checkId} error={error} />)}</ul>
    </>}
  </div>;
}
