import type { Device } from '../api/types';

export type Collection = NonNullable<Device['latestCollection']>;
export type CollectionError = Collection['errors'][number];

export function unsupported(device: Pick<Device, 'health' | 'latestCollection'>) {
  return (device.latestCollection ? device.latestCollection.unsupportedChecks : device.health?.missingChecks) ?? [];
}

// Advice concerns collection only. A row with data may still have a failing assessment.
export function collectionAdvice(error: CollectionError) {
  if (error.checkId === 'MAC-013' && error.reasons.includes('permission_denied')) return 'timeMachine';
  if (error.reasons.includes('permission_denied')) return 'permission';
  if (error.reasons.includes('unsupported')) return 'unsupported';
  if (error.consecutiveFailures >= 3) return error.reasons.includes('collector_timeout') ? 'timeout' : 'repeated';
  return 'retry';
}

export function errorDescription(error: CollectionError, t: (key: string) => string) {
  if (collectionAdvice(error) === 'timeMachine') return t('scan.readFailed');
  return error.reasons.map(reason => t(`reason.${reason}`)).join(', ') || t('deviceReview.unknown');
}

export function collectionSearch(device: Device, title: (id: string) => string) {
  const scan = device.latestCollection;
  const checks = new Set([
    ...unsupported(device), ...(scan?.missingChecks ?? []), ...(scan?.errors.map(c => c.checkId) ?? []),
    ...(device.timeoutHistory?.filter(c => c.latest !== 'collected').map(c => c.checkId) ?? []),
  ]);
  return [...checks].flatMap(id => [id, title(id)]);
}
