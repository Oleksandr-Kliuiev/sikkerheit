import { useIsMutating, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect } from 'react';
import { idempotencyKey, post } from '../api/client';
import { all, org } from '../api/hooks';
import type { Device, ScanRequest } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { dot, formatDateTime } from '../lib/format';
import { ErrorMessage } from './ui';
import { Whole } from './Whole';

function pending(request?: ScanRequest | null) {
  return request?.state === 'requested' || request?.state === 'delivered';
}

export function useDeviceRechecks(organizationId: string, ids: string[]) {
  const client = useQueryClient();
  const key = ['devices', organizationId, 'scan-status'];
  const query = useQuery({
    queryKey: key, queryFn: ({ signal }) => all<Device>(org(organizationId) + '/devices', signal), enabled: ids.length > 0,
    staleTime: 0, refetchOnMount: 'always',
    refetchInterval: q => q.state.data?.some(d => ids.includes(d.id) && pending(d.latestScanRequest)) ? 5000 : false,
  });
  const devices = (query.data ?? []).filter(d => ids.includes(d.id));
  useEffect(() => {
    let completed = false;
    for (const d of devices) {
      const latest = d.latestScanRequest;
      if (latest?.state !== 'completed') continue;
      const mark = ['scan-received', organizationId, d.id];
      if (client.getQueryData(mark) === latest.id) continue;
      client.setQueryData(mark, latest.id);
      completed = true;
    }
    if (completed) {
      for (const prefix of [['findings'], ['weekly-summary'], ['organizations'], ['finding', organizationId], ['finding-events', organizationId],
        ['assessments-check', organizationId], ['assessments', organizationId], ['device-check-review', organizationId],
        ['devices', organizationId]]) {
        void client.invalidateQueries({ queryKey: prefix });
      }
    }
  }, [client, devices, organizationId]);
  const waiting = ids.length > 0 && ids.every(id => pending(devices.find(d => d.id === id)?.latestScanRequest));
  const targets = devices.filter(d => !pending(d.latestScanRequest));
  const mutationKey = ['start-scans', organizationId];
  const starting = useIsMutating({ mutationKey });
  const request = useMutation({
    mutationKey,
    mutationFn: async () => {
      const results = await Promise.allSettled(targets.map(async ({ id }) => {
        const latestScanRequest = await post<ScanRequest>(org(organizationId) + '/devices/' + encodeURIComponent(id) + '/scan-requests',
          { idempotencyKey: idempotencyKey(), reason: 'verify_remediation' });
        client.setQueryData<Device[]>(key, rows => rows?.map(d => d.id === id ? { ...d, latestScanRequest } : d));
      }));
      const failed = results.find(result => result.status === 'rejected');
      if (failed?.status === 'rejected') throw failed.reason;
    },
    onSettled: () => client.invalidateQueries({ queryKey: ['devices', organizationId] }),
  });
  return { devices, waiting, request, query, targets, checking: Boolean(starting || !query.isFetchedAfterMount || query.isError || !targets.length) };
}

export function DeviceRecheckStatus({ status }: { status: ReturnType<typeof useDeviceRechecks> }) {
  const { t, locale } = useI18n();
  return <>
    <ErrorMessage error={status.query.error} onRetry={() => void status.query.refetch()} />
    <div className="recheck-status" aria-live="polite">{status.devices.map(device => {
      const r = device.latestScanRequest;
      return r && <p key={device.id}><strong><Whole text={device.displayName} /></strong>{dot}{t(`scan.state.${r.state}`)}
        {r.createdAt && <>{dot}<span className="whole">{t('scan.time', { time: formatDateTime(r.createdAt, locale) })}</span></>}
        {pending(r) && <>{dot}<span className="whole">{t('scan.until', { time: formatDateTime(r.expiresAt, locale) })}</span></>}</p>;
    })}</div>
  </>;
}
