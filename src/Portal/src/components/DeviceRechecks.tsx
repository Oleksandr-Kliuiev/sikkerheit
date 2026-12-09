import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef } from 'react';
import { idempotencyKey, post } from '../api/client';
import { all, org } from '../api/hooks';
import type { Device, ScanRequest } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { formatDateTime } from '../lib/format';
import { ErrorMessage } from './ui';

function pending(request?: ScanRequest | null) {
  return request?.state === 'requested' || request?.state === 'delivered';
}

export function useDeviceRechecks(organizationId: string, ids: string[]) {
  const client = useQueryClient();
  const key = ['devices', organizationId, 'scan-status'];
  const query = useQuery({
    queryKey: key, queryFn: () => all<Device>(org(organizationId) + '/devices'), enabled: ids.length > 0,
    staleTime: 0, refetchOnMount: 'always',
    refetchInterval: q => q.state.data?.some(d => ids.includes(d.id) && pending(d.latestScanRequest)) ? 5000 : false,
  });
  const devices = (query.data ?? []).filter(d => ids.includes(d.id));
  const previous = useRef(new Map<string, ScanRequest['state']>());
  useEffect(() => {
    const completed = devices.some(d => d.latestScanRequest?.state === 'completed'
      && ['requested', 'delivered'].includes(previous.current.get(d.latestScanRequest.id) ?? ''));
    for (const d of devices) {
      if (d.latestScanRequest) previous.current.set(d.latestScanRequest.id, d.latestScanRequest.state);
    }
    if (completed) {
      for (const prefix of [['findings'], ['finding', organizationId], ['finding-events', organizationId],
        ['assessments-check', organizationId], ['device-check-review', organizationId]]) {
        void client.invalidateQueries({ queryKey: prefix });
      }
    }
  }, [client, devices, organizationId]);
  const waiting = ids.length > 0 && ids.every(id => pending(devices.find(d => d.id === id)?.latestScanRequest));
  const request = useMutation({
    mutationFn: async () => {
      const results = await Promise.allSettled(ids.filter(id => !pending(devices.find(d => d.id === id)?.latestScanRequest)).map(async id => {
        const latestScanRequest = await post<ScanRequest>(org(organizationId) + '/devices/' + encodeURIComponent(id) + '/scan-requests',
          { idempotencyKey: idempotencyKey(), reason: 'verify_remediation' });
        client.setQueryData<Device[]>(key, rows => rows?.map(d => d.id === id ? { ...d, latestScanRequest } : d));
      }));
      const failed = results.find(result => result.status === 'rejected');
      if (failed?.status === 'rejected') throw failed.reason;
    },
    onSettled: () => client.invalidateQueries({ queryKey: ['devices', organizationId] }),
  });
  return { devices, waiting, request, query };
}

export function DeviceRecheckStatus({ status }: { status: ReturnType<typeof useDeviceRechecks> }) {
  const { t, locale } = useI18n();
  return <>
    <ErrorMessage error={status.query.error} onRetry={() => void status.query.refetch()} />
    <div aria-live="polite">{status.devices.map(device => {
      const r = device.latestScanRequest;
      return r && <p key={device.id}><strong>{device.displayName}</strong> · {t(`scan.state.${r.state}`)}
        {r.createdAt && <> · {t('scan.time', { time: formatDateTime(r.createdAt, locale) })}</>}
        {pending(r) && <> · {t('scan.until', { time: formatDateTime(r.expiresAt, locale) })}</>}</p>;
    })}</div>
  </>;
}
