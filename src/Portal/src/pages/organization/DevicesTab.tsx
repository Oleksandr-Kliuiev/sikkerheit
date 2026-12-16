import { CollectionCounts } from '../../components/ScanCoverage';
import { AgentHealth } from '../../components/AgentHealth';
import { CopyButton } from '../../components/CopyButton';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Fragment, useEffect, useId, useRef, useState } from 'react';
import { useOutletContext, useSearchParams } from 'react-router';
import { patch, post } from '../../api/client';
import { org, useDevices, useEnrollmentKeys, useOpenFindings, usePolicyRevisions } from '../../api/hooks';
import type { Device, DeviceDecision, EnrollmentKey, EnrollmentKeySummary, Organization } from '../../api/types';
import { DeviceRecheckStatus, useDeviceRechecks } from '../../components/DeviceRechecks';
import { subjectText } from '../../components/FindingDrawer';
import { FindingGroupDialog } from '../../components/FindingGroupDialog';
import { FindingGroupRow } from '../../components/FindingGroups';
import { Badge, Button, Dialog, Empty, ErrorMessage, Facts, Field, Loading, Notice, Section } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { useAuth } from '../../lib/auth';
import { unsupported } from '../../lib/collection-status';
import { decisionsFor, deviceTone } from '../../lib/devices';
import { isDeviceFresh, platformName } from '../../lib/device-freshness';
import { findingsOfDevice, groupFindings, type FindingGroup } from '../../lib/finding-groups';
import { dot, formatDateTime } from '../../lib/format';
import { useNow } from '../../lib/use-now';
import { useOrganizationId } from './OrganizationLayout';
import { RevokeDevicesByKey } from './RevokeDevicesByKey';
import { AteraInventory } from './AteraInventory';
import { AgentContact, DeviceAgentResults } from './DeviceAgentReport';
import { DeviceCheckReview } from './DeviceCheckReview';
import { PendingRegistrationsCard } from './PendingRegistrationsCard';

/** A date and its time may stand on two lines in a narrow column; neither breaks inside. */
const moment = (value: string, locale: string) => formatDateTime(value, locale).replace(',\u00a0', ', ');

/** Windows devices and enrollment keys of the customer (FR-09, FR-10; 04 «Регистрация и аутентификация агента»). */
export function DevicesTab() {
  const { isAdmin } = useAuth();
  const organization = useOutletContext<Organization>();
  return (
    <div className="stack">
      {isAdmin && <PendingRegistrationsCard organization={organization} />}
      <DevicesCard organization={organization} />
      {isAdmin && <KeysCard organization={organization} />}
    </div>
  );
}

/** «Kritiske: 1 · advarsler: 1»: in a narrow column the counts stand under each other, and no dot ends a line. */
function Counts({ text }: { text: string }) {
  return text.split(dot).map((part, index) => (
    <Fragment key={part}>
      {index > 0 && <span className="count-dot">{dot}</span>}
      <span className="whole">{part}</span>
    </Fragment>
  ));
}

/** Open findings per PC: a finding of a volume belongs to its PC as well (subject.deviceId). */
function countsByDevice(findings: { subject: { deviceId?: string | null }; severity: string }[]) {
  const counts = new Map<string, { critical: number; warning: number }>();
  for (const finding of findings) {
    const deviceId = finding.subject.deviceId;
    if (!deviceId) continue;
    const entry = counts.get(deviceId) ?? { critical: 0, warning: 0 };
    if (finding.severity === 'critical') entry.critical += 1; else entry.warning += 1;
    counts.set(deviceId, entry);
  }
  return counts;
}

function DevicesCard({ organization }: { organization: Organization }) {
  const { t, locale, language } = useI18n();
  const id = useOrganizationId();
  const { isAdmin } = useAuth();
  const open = useOpenFindings(id, language);
  const counts = countsByDevice(open.data ?? []);
  const keys = useEnrollmentKeys(id, isAdmin);
  const [search, setSearch] = useState('');
  const [focus, setFocus] = useState('');
  const [keyId, setKeyId] = useState('');
  const [status, setStatus] = useState('');
  // ?device=<id> opens the PC (a link from «Søk eller gå til»); the deviation shown on top of it is not part of the address.
  const [params, setParams] = useSearchParams();
  const selected = params.get('device');
  const [check, setCheck] = useState<string | null>(null);
  function select(deviceId: string | null) {
    setCheck(null);
    setParams((before) => {
      const next = new URLSearchParams(before);
      if (deviceId) next.set('device', deviceId);
      else next.delete('device');
      return next;
    }, { replace: deviceId === null });
  }
  const now = useNow();
  const policy = usePolicyRevisions(id).data?.items[0]?.configuration;
  const devices = useDevices(id, { status, enrollmentKeyId: keyId, includeTimeoutHistory: status === 'revoked' ? undefined : 'true' });
  // Active PCs without fresh data first: with thirty PCs the silent one must not hide in the middle.
  const items = (devices.data?.pages.flatMap((page) => page.items) ?? []).map((device, index) => ({ device, index }))
    .sort((a, b) => Number(b.device.status === 'active' && !isDeviceFresh(b.device, policy, now))
      - Number(a.device.status === 'active' && !isDeviceFresh(a.device, policy, now)) || a.index - b.index)
    .map(({ device }) => device);
  const filtered = items.filter(device =>
    device.displayName.toLocaleLowerCase().includes(search.trim().toLocaleLowerCase())
    && (!focus || (focus === 'open' ? counts.has(device.id) : device.status === 'active' && !isDeviceFresh(device, policy, now))));
  const current = items.find((device) => device.id === selected) ?? null;
  const currentId = current?.id ?? null;
  // Links from Today and search can point beyond the first 100 devices. Only follow new cursors.
  const { fetchNextPage, isFetching, isSuccess, data } = devices;
  const cursor = data?.pages.at(-1)?.nextCursor;
  const locating = Boolean(selected && !current && cursor && !data?.pageParams.includes(cursor));
  useEffect(() => {
    if (locating && isSuccess && !isFetching) void fetchNextPage({ cancelRefetch: false });
  }, [locating, isSuccess, isFetching, fetchNextPage, cursor]);
  // What is wrong on this PC: its open deviations, one row per check, its volumes included.
  const deviations = currentId ? groupFindings(findingsOfDevice(open.data ?? [], currentId), (item) => subjectText(item, t)) : [];
  const shown = check ? deviations.findIndex((group) => group.checkId === check) : -1;
  // Back to the row of the deviation shown last. The PC is not drawn while a deviation covers it, so the browser has
  // dropped the focus its row had; it is set again once the deviation has left the page.
  const returnTo = useRef<string | null>(null);
  useEffect(() => {
    if (!returnTo.current || shown >= 0) return;
    document.getElementById(deviationRowId(returnTo.current))?.focus();
    returnTo.current = null;
  }, [shown]);
  function closeCheck() {
    returnTo.current = check;
    setCheck(null);
  }
  return (
    <Section icon="laptop" title={t('devices.title')} id="devices-title">
      <div className="tool-filters">
        <label>{t('ux.deviceSearch')}<input type="search" value={search} onChange={e => setSearch(e.target.value)} /></label>
        <label>{t('ux.filters')}<select value={focus} onChange={e => setFocus(e.target.value)}>
          <option value="">{t('common.all')}</option>
          <option value="stale">{t('devices.stale')}</option>
          <option value="open">{t('devices.openFindings')}</option>
        </select></label>
        <Button onClick={() => { setFocus(''); setSearch(''); setKeyId(''); setStatus(''); }}>{t('ux.clear')}</Button>
      </div>
      <details className="device-more">
        <summary>{t('devices.filterStatus')}{isAdmin && `${dot}${t('devices.filterKey')}`}
          {status && `${dot}${t(`deviceStatus.${status}`)}`} {keys.data?.find(key => key.id === keyId)?.label}</summary>
      <p className="muted">{t('devices.lead')}</p>
      <div className="form-row align-end">
        <Field label={t('devices.filterStatus')}>
          {(fieldId) => (
            <select id={fieldId} value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="">{t('common.all')}</option>
              <option value="active">{t('deviceStatus.active')}</option>
              <option value="revoked">{t('deviceStatus.revoked')}</option>
            </select>
          )}
        </Field>
        {isAdmin && <Field label={t('devices.filterKey')}>
          {(fieldId) => <select id={fieldId} disabled={keys.isPending} value={keyId} onChange={(event) => { setKeyId(event.target.value); setStatus('active'); }}>
            <option value="">{t('common.all')}</option>
            {keys.data?.map((key) => <option key={key.id} value={key.id}>{key.label} ({key.keyPrefix})</option>)}
          </select>}
        </Field>}
        {isAdmin && keyId && <RevokeDevicesByKey key={keyId} organizationId={id} keyId={keyId} devices={items}
          incomplete={Boolean(devices.hasNextPage) || devices.isFetching || Boolean(devices.error)} />}
      </div>
      </details>
      {devices.hasNextPage && !locating && <p role="status">{t('ux.part')}</p>}
      {selected && !current && isSuccess && (locating || isFetching ? <Loading /> :
        <Notice tone="warn"><span>{t('devices.linkMissing')}</span> <Button variant="secondary" onClick={() => select(null)}>{t('common.close')}</Button></Notice>)}
      {focus === 'open' && open.isPending && <Loading />}
      {focus === 'open' && <ErrorMessage error={open.error} onRetry={() => void open.refetch()} />}
      <ErrorMessage error={keys.error} />
      {devices.isPending && <Loading />}
      <ErrorMessage error={devices.error} onRetry={() => void devices.refetch()} />
      {devices.data && !devices.hasNextPage && (focus !== 'open' || open.isSuccess) && filtered.length === 0 && <Empty>{t(items.length ? 'ux.none' : 'devices.empty')}</Empty>}
      {filtered.length > 0 && (
        <div className="table-wrap device-table">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('devices.name')}</th>
                <th scope="col">{t('agentReport.registration')}</th>
                <th scope="col">{t('devices.lastFullScan')}</th>
                <th scope="col">{t('devices.openFindings')}</th>
                <th scope="col">{t('agentReport.contact')}</th>
                <th scope="col">{t('devices.agent')}</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((device) => {
                const active = device.status === 'active';
                const fresh = isDeviceFresh(device, policy, now);
                const count = counts.get(device.id);
                return (
                  <tr key={device.id} className="clickable" onClick={event => {
                    event.currentTarget.querySelector<HTMLButtonElement>('.link-button')?.focus({ preventScroll: true });
                    select(device.id);
                  }}>
                    <th scope="row" className="wrap">
                      <button type="button" className="link-button" onClick={(event) => { event.stopPropagation(); event.currentTarget.focus({ preventScroll: true }); select(device.id); }}>
                        <Whole text={device.displayName} />
                      </button> <span className="muted">{platformName(device.platform)}</span>
                    </th>
                    {/* One element per value: on a phone the row is a card, and label and value take a row each. */}
                    <td data-label={t('agentReport.registration')}>
                      <div>
                        <Badge tone={active && !fresh && deviceTone(device) === 'good' ? 'neutral' : deviceTone(device)}>{t(`deviceStatus.${device.status}`)}</Badge>
                        {device.dormant && active && <>{' '}<Badge tone="warn">{t('devices.dormant')}</Badge></>}
                        {device.clockStatus === 'inconsistent' && <>{' '}<Badge tone="warn">{t('clock.inconsistent')}</Badge></>}
                        {device.identityState !== 'ok' && <>{' '}<Badge tone="bad">{t(`identity.${device.identityState}`)}</Badge></>}
                      </div>
                    </td>
                    <td data-label={t('devices.lastFullScan')}>
                      {/* Fresh: a full scan inside the agent window of the policy; a silent PC is never shown as fine. */}
                      <div>
                        {active && <><Badge tone={fresh ? 'neutral' : 'warn'}>{t(fresh ? 'devices.fresh' : 'devices.stale')}</Badge>{' '}</>}
                        <span className="muted">{device.lastFullScanAt ? moment(device.lastFullScanAt, locale) : t('devices.noScan')}</span>
                      </div>
                    </td>
                    <td className="device-counts" data-label={t('devices.openFindings')}>
                      <div>
                        {!active ? '—' : open.isPending ? '…' : open.isError ? t('result.unknown') : count
                          ? <Counts text={t('orgs.counts', { critical: count.critical, warning: count.warning })} />
                          : t('devices.noOpenFindings')}
                      </div>
                    </td>
                    <td data-label={t('agentReport.contact')}>
                      <div>{device.lastSeenAt ? moment(device.lastSeenAt, locale) : t('agentReport.never')}</div>
                    </td>
                    <td data-label={t('devices.agent')}>
                      <div>
                        {device.agentVersion ?? '—'}
                        <CollectionCounts scan={device.latestCollection} />
                        {!!device.latestCollection?.unsupportedChecks?.length &&
                          <span className="muted">{t('scan.limited', { count: device.latestCollection.unsupportedChecks.length })}</span>}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {devices.hasNextPage && !locating && (
        <Button busy={devices.isFetchingNextPage} onClick={() => void devices.fetchNextPage()}>
          {t('common.loadMore')}
        </Button>
      )}
      {current && (
        <DeviceDialog key={current.id} device={current} policy={policy} organization={organization} onClose={() => select(null)}
          deviations={deviations} deviationsPending={open.isPending} deviationsError={open.error} onOpenCheck={setCheck} covered={shown >= 0} />
      )}
      {/* On top of the PC: the same dialog as in «Avvik», with the facts of this PC only. The PC stays mounted but is not
          drawn meanwhile, so one dialog is on screen at a time and closing the deviation returns to the row it was opened from. */}
      {current && shown >= 0 && (
        <FindingGroupDialog groups={deviations} index={shown} organizationName={organization.name}
          onIndex={(next) => setCheck(deviations[next]?.checkId ?? null)} onClose={closeCheck} />
      )}
    </Section>
  );
}

const deviationRowId = (checkId: string) => `device-deviation-${checkId}`;

/** The second line of a deviation inside the PC: the volume when it is about one, then what to do. */
function deviationText(group: FindingGroup, t: (key: string) => string): string {
  const parts = group.findings.filter((finding) => finding.subject.type !== 'device').map((finding) => subjectText(finding, t));
  const recommendation = group.findings[0]?.recommendation ?? '';
  return parts.length > 0 ? `${parts.join(', ')}${dot}${recommendation}` : recommendation;
}

function DeviceDialog({ device, policy, organization, onClose, deviations, deviationsPending, deviationsError, onOpenCheck, covered }: {
  device: Device;
  policy: unknown;
  organization: Organization;
  onClose: () => void;
  deviations: FindingGroup[];
  deviationsPending: boolean;
  deviationsError: unknown;
  onOpenCheck: (checkId: string) => void;
  covered: boolean;
}) {
  const { t, locale } = useI18n();
  const { isAdmin, canWork } = useAuth();
  const id = useOrganizationId();
  const client = useQueryClient();
  const refresh = () => client.invalidateQueries({ queryKey: ['devices', id] });
  const [name, setName] = useState(device.displayName);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const scans = useDeviceRechecks(id, [device.id]);
  const rename = useMutation({
    mutationFn: () => patch<Device>(`${org(id)}/devices/${device.id}`, { displayName: name.trim() }),
    onSuccess: refresh,
  });
  const revoke = useMutation({
    mutationFn: () => post<void>(`${org(id)}/devices/${device.id}/revoke`, {}),
    onSuccess: async () => {
      setConfirmRevoke(false);
      await refresh();
    },
  });
  const scan = scans.request;
  const resolve = useMutation({
    mutationFn: (decision: DeviceDecision) => post<Device>(`${org(id)}/devices/${device.id}/identity-resolutions`, { decision }),
    onSuccess: refresh,
  });
  const active = device.status === 'active';
  const decisions = decisionsFor(device.identityConflict);
  const deviationsId = useId();
  return (
    <Dialog open onClose={onClose} wide title={`${device.displayName}\u00a0· ${organization.name}\u00a0· ${platformName(device.platform)}`}
      className={`device-dialog${covered ? ' dialog-covered' : ''}`}
      footer={<Button onClick={onClose}>{t('common.close')}</Button>}>
      <AgentContact device={device} policy={policy} />
      <section className="stack device-deviations" aria-labelledby={deviationsId}>
        <h3 id={deviationsId}>{t('devices.deviationsTitle')}</h3>
        {deviationsPending && <Loading />}
        <ErrorMessage error={deviationsError} />
        {!deviationsPending && !deviationsError && deviations.length === 0 && <p className="muted">{t('devices.deviationsNone')}</p>}
        {deviations.length > 0 && (
          <ul className="finding-rows" aria-labelledby={deviationsId}>
            {deviations.map((group) => (
              <li key={group.key}>
                <FindingGroupRow group={group} id={deviationRowId(group.checkId)} scope={deviationText(group, t)} onOpen={() => onOpenCheck(group.checkId)} />
              </li>
            ))}
          </ul>
        )}
      </section>
      {device.identityConflict && (
        <Notice tone="bad">
          <strong>{t('devices.conflictTitle')}</strong> {t(`conflictKind.${device.identityConflict.kind}`)}{' '}
          {t('devices.conflictSince', { time: formatDateTime(device.identityConflict.at, locale) })}
          {device.identityConflict.reportedDisplayName && (
            <>{dot}{t('devices.reportedName', { name: device.identityConflict.reportedDisplayName })}</>
          )}
          <p>{t('devices.conflictHelp')}</p>
          {isAdmin && (
            <div className="actions-row">
              {decisions.map((decision) => (
                <Button key={decision} busy={resolve.isPending} onClick={() => resolve.mutate(decision)}>
                  {t(`devices.decision.${decision}`)}
                </Button>
              ))}
            </div>
          )}
          <ErrorMessage error={resolve.error} />
        </Notice>
      )}
      {canWork && active && organization.status === 'active' && (
        <div className="device-recheck">
          <p className="muted">{t(unsupported(device).length ? 'scan.requestLimited' : 'devices.scanLead')}</p>
          <div className="actions-row">
            <Button busy={scan.isPending} disabled={scans.checking} onClick={() => scan.mutate()}>
              {t(scans.waiting ? 'verify.waiting' : 'verify.request')}
            </Button>
          </div>
          <ErrorMessage error={scan.error} />
          <DeviceRecheckStatus status={scans} />
        </div>
      )}
      {active && <AgentHealth device={device} />}
      {active && <DeviceAgentResults organizationId={id} device={device} />}
      <details className="agent-technical">
        <summary>{t('agentReport.details')}</summary>
        <Facts
          items={[
            [t('agentReport.registration'), t(`deviceStatus.${device.status}`)],
            [t('devices.protection'), t(`keyProtection.${device.keyProtection}`)],
            [t('devices.clock'), t(`clock.${device.clockStatus}`)],
            [t('devices.agent'), device.agentVersion ?? '—'],
            [t('devices.enrolledAt'), formatDateTime(device.enrolledAt, locale)],
          ]}
        />
      </details>
      <DeviceCheckReview organizationId={id} deviceId={device.id} />
      {device.atera && <details><summary>{t('deviceReview.rawAtera')}</summary><AteraInventory data={device.atera} /></details>}
      {isAdmin && organization.status === 'active' && (
        <div className="form-row align-end">
          <Field label={t('devices.newName')}>
            {(fieldId) => <input id={fieldId} value={name} maxLength={120} onChange={(event) => setName(event.target.value)} />}
          </Field>
          <Button busy={rename.isPending} disabled={!name.trim() || name.trim() === device.displayName} onClick={() => rename.mutate()}>
            {t('devices.rename')}
          </Button>
        </div>
      )}
      <ErrorMessage error={rename.error} />
      {isAdmin && active && (
        <div className="stack">
          {!confirmRevoke && (
            <Button variant="danger" onClick={() => setConfirmRevoke(true)}>
              {t('devices.revoke')}
            </Button>
          )}
          {confirmRevoke && (
            <Notice tone="warn">
              <p>{t('devices.revokeLead')}</p>
              <div className="actions-row">
                <Button variant="danger" busy={revoke.isPending} onClick={() => revoke.mutate()}>
                  {t('devices.revokeConfirm')}
                </Button>
                <Button onClick={() => setConfirmRevoke(false)}>{t('common.cancel')}</Button>
              </div>
            </Notice>
          )}
          <ErrorMessage error={revoke.error} />
        </div>
      )}
    </Dialog>
  );
}

function KeysCard({ organization }: { organization: Organization }) {
  const { t, locale } = useI18n();
  const id = useOrganizationId();
  const client = useQueryClient();
  const keys = useEnrollmentKeys(id, true);
  const [label, setLabel] = useState('');
  const [created, setCreated] = useState<EnrollmentKey | null>(null);
  const [confirm, setConfirm] = useState<EnrollmentKeySummary | null>(null);
  const refresh = () => client.invalidateQueries({ queryKey: ['enrollment-keys', id] });
  const create = useMutation({
    mutationFn: () => post<EnrollmentKey>(`${org(id)}/enrollment-keys`, { label: label.trim() }),
    onSuccess: async (key) => {
      setCreated(key);
      setLabel('');
      await refresh();
    },
  });
  const revoke = useMutation({
    mutationFn: (key: EnrollmentKeySummary) => post<void>(`${org(id)}/enrollment-keys/${key.id}/revoke`, {}),
    onSuccess: async () => {
      setConfirm(null);
      await refresh();
      await client.invalidateQueries({ queryKey: ['devices', id] });
    },
  });
  const items = keys.data ?? [];
  const activeCount = items.filter((key) => !key.revokedAt).length;
  return (
    <Section icon="lock" title={t('keys.title')} id="keys-title">
      <p className="muted">{t('keys.lead')}</p>
      {organization.status === 'active' && (
        <div className="form-row align-end">
          <Field label={t('keys.label')}>
            {(fieldId) => <input id={fieldId} value={label} maxLength={120} onChange={(event) => setLabel(event.target.value)} />}
          </Field>
          <Button variant="primary" busy={create.isPending} disabled={!label.trim() || activeCount >= 2} onClick={() => create.mutate()}>
            {t('keys.create')}
          </Button>
        </div>
      )}
      {activeCount >= 2 && <p className="help">{t('keys.limit')}</p>}
      <ErrorMessage error={create.error} />
      {keys.isPending && <Loading />}
      <ErrorMessage error={keys.error} onRetry={() => void keys.refetch()} />
      {keys.data && items.length === 0 && <Empty>{t('keys.empty')}</Empty>}
      {items.length > 0 && (
        <div className="table-wrap key-table">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{t('keys.label')}</th>
                <th scope="col">{t('keys.prefix')}</th>
                <th scope="col">{t('keys.createdAt')}</th>
                <th scope="col">{t('keys.lastUsed')}</th>
                <th scope="col" className="num">{t('keys.devices')}</th>
                <th scope="col">{t('agentReport.registration')}</th>
                <th scope="col">
                  <span className="visually-hidden">{t('common.actions')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((key) => (
                <tr key={key.id}>
                  <th scope="row" className="wrap">
                    {key.label}
                  </th>
                  <td data-label={t('keys.prefix')}><span className="id">{key.keyPrefix}…</span></td>
                  <td data-label={t('keys.createdAt')}>{formatDateTime(key.createdAt, locale)}</td>
                  <td data-label={t('keys.lastUsed')}>{formatDateTime(key.lastUsedAt, locale)}</td>
                  <td data-label={t('keys.devices')} className="num">{key.enrolledDevices}</td>
                  <td data-label={t('agentReport.registration')}>
                    <Badge tone={key.revokedAt ? 'neutral' : 'good'}>{t(key.revokedAt ? 'keys.revoked' : 'keys.active')}</Badge>
                  </td>
                  <td className="actions">
                    {key.revokedAt ? <span className="muted" aria-hidden="true">–</span> : (
                      <Button variant="danger" onClick={() => setConfirm(key)}>
                        {t('keys.revoke')}
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Dialog open={created !== null} title={t('keys.secretTitle')} onClose={() => setCreated(null)}
        footer={<Button variant="primary" onClick={() => setCreated(null)}>{t('common.close')}</Button>}>
        {created && (
          <div className="stack">
            <Notice tone="warn">{t('keys.secretLead')}</Notice>
            <div className="secret-copy">
              <code className="secret" data-testid="enrollment-secret">{created.enrollmentKey}</code>
              <CopyButton text={created.enrollmentKey} />
            </div>
          </div>
        )}
      </Dialog>
      <Dialog open={confirm !== null} title={t('keys.revokeTitle')} onClose={() => setConfirm(null)}
        footer={
          <>
            <Button onClick={() => setConfirm(null)}>{t('common.cancel')}</Button>
            <Button variant="danger" busy={revoke.isPending} onClick={() => confirm && revoke.mutate(confirm)}>
              {t('keys.revokeConfirm')}
            </Button>
          </>
        }>
        <p>{t('keys.revokeLead', { label: confirm?.label ?? '' })}</p>
        <ErrorMessage error={revoke.error} />
      </Dialog>
    </Section>
  );
}
