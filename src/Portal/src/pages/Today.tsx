import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { useOrganizations, useSubjectIndex } from '../api/hooks';
import type { Finding } from '../api/types';
import { collectionSearch, errorDescription } from '../lib/collection-status';
import { CollectionCounts } from '../components/ScanCoverage';
import { SignalDetail } from '../components/AgentHealth';
import { CustomerMark } from '../components/CustomerMark';
import { scopeText } from '../components/FindingGroupDialog';
import { FindingGroupWalk } from '../components/FindingGroupWalk';
import { Icon } from '../components/Icon';
import { TimeoutHistory } from '../components/TimeoutHistory';
import { Badge, Button, Empty, ErrorMessage, Loading, Notice } from '../components/ui';
import { Whole } from '../components/Whole';
import { useI18n } from '../i18n/i18n';
import { timeoutFilters, timeoutRows, type TimeoutFilter } from '../lib/check-timeouts';
import { careItems, careViews, versionState, type CareView, type FleetDevice } from '../lib/device-care';
import { platformName } from '../lib/device-freshness';
import { findingHelp } from '../lib/finding-help';
import { arrow, dot, formatDateTime } from '../lib/format';
import { useNow } from '../lib/use-now';
import '../styles/today.css';

const deviceLink = (row: FleetDevice) => `/organizations/${row.organizationId}/devices?device=${encodeURIComponent(row.device.id)}`;
const pageSize = 20;

export function TodayPage() {
  const { t, language, locale } = useI18n();
  const now = useNow();
  const client = useQueryClient();
  const customers = useOrganizations();
  const names = new Map((customers.data ?? []).filter(o => o.organization.status === 'active').map(o => [o.organization.id, o.organization.name]));
  const source = useSubjectIndex([...names.keys()], language, customers.isSuccess, 'care');
  const fleet = source.devices.flatMap(row => row.devices.filter(d => d.status === 'active').map(device => ({ organizationId: row.organizationId, device })));
  const [params, setParams] = useSearchParams();
  const view: CareView = careViews.find(v => v === params.get('view')) ?? 'all';
  const [limit, setLimit] = useState(pageSize);
  const [start, setStart] = useState<Finding | null>(null);
  const [search, setSearch] = useState('');
  const [version, setVersion] = useState('');
  const [onlyPending, setOnlyPending] = useState(false);
  const [timeoutFilter, setTimeoutFilter] = useState<TimeoutFilter>('all');
  const [customer, setCustomer] = useState('');
  const choose = (v: CareView) => { setParams(v === 'all' ? {} : { view: v }); setLimit(pageSize); };
  const match = (id: string, values: string[]) => (!customer || customer === id) &&
    [names.get(id) ?? '', ...values].some(v => v.toLocaleLowerCase(locale).includes(search.trim().toLocaleLowerCase(locale)));
  const rows = careItems((source.findings ?? []).filter(f => names.has(f.organizationId)), fleet, now).filter(item =>
    match(item.organizationId, 'device' in item ? [item.device.displayName,
      ...collectionSearch(item.device, id => t(`check.${id}`))] :
      [item.group.title, item.group.checkId, ...item.group.findings.map(f => f.subject.displayName ?? '')]));
  const filtered = (tab: CareView) => rows.filter(row => tab === 'all' ||
    tab !== 'versions' && tab !== 'timeouts' && row.categories.includes(tab));
  const selected = filtered(view);
  const scoped = fleet.filter(row => match(row.organizationId, [row.device.displayName, row.device.platform, row.device.agentVersion ?? '']));
  const versionName = ({ device }: FleetDevice) => device.health?.version ?? device.agentVersion ?? t('deviceReview.unknown');
  const versions = [...new Set(scoped.map(versionName))].sort((a, b) => b.localeCompare(a, locale, { numeric: true }));
  const machines = scoped.filter(row => (!version || versionName(row) === version) &&
    (!onlyPending || versionState(row.device, now) !== 'verified'))
    .sort((a, b) => Number(versionState(a.device, now) === 'verified') - Number(versionState(b.device, now) === 'verified')
      || a.device.displayName.localeCompare(b.device.displayName, locale));
  const timedOut = timeoutRows(fleet, 'all', match, id => t(`check.${id}`));
  const timeouts = timeoutFilter === 'all' ? timedOut : timeoutRows(fleet, timeoutFilter, match, id => t(`check.${id}`));
  const count = view === 'versions' ? machines.length : view === 'timeouts' ? timeouts.length : selected.length;
  const countFor = (tab: CareView) => tab === 'versions' ? scoped.length : tab === 'timeouts' ? timedOut.length : filtered(tab).length;
  const incomplete = source.incomplete || customers.isError;
  function refresh() {
    for (const key of ['organizations', 'findings', 'devices']) void client.invalidateQueries({ queryKey: [key] });
  }
  return <div className="today stack">
    <nav className="crumbs" aria-label={t('orgs.crumbs')}>
      <Link to="/overview">{t('nav.overview')}</Link>
      <Icon name="chevron" />
      <span aria-current="page">{t('care.title')}</span>
    </nav>
    <div className="page-header">
      <div className="page-heading">
        <h1 tabIndex={-1}>{t('care.title')}</h1>
        <p className="page-sub">{t('care.scope')}</p>
      </div>
      <Button variant="secondary" onClick={refresh} disabled={source.loading}>{t('external.refresh')}</Button>
    </div>
    <ErrorMessage error={customers.error} onRetry={refresh} />
    {(customers.isPending || source.loading) && <Loading />}
    {incomplete && <Notice tone="warn">
      <span>{t('care.partial')}{source.unavailable.length > 0 && <>{' '}{t('common.affects', { customers: source.unavailable.map(id => names.get(id)).join(', ') })}</>}</span>
      <Button variant="secondary" onClick={refresh}>{t('external.refresh')}</Button></Notice>}
    <div className="care-tools">
      <label>{t('care.search')}<input type="search" value={search} onChange={event => {
        setSearch(event.target.value); setVersion(''); setLimit(pageSize);
      }} /></label>
      <label>{t('care.customer')}<select value={customer} onChange={event => {
        setCustomer(event.target.value); setVersion(''); setLimit(pageSize);
      }}>
        <option value="">{t('care.everyone')}</option>
        {[...names].sort((a, b) => a[1].localeCompare(b[1], locale)).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select></label>
    </div>
    <label className="care-mobile">{t('care.filters')}
      <select value={view} onChange={event => choose(event.target.value as CareView)}>
        {careViews.map(tab => <option key={tab} value={tab}>{t(`care.view.${tab}`)} · {countFor(tab)}</option>)}
      </select>
    </label>
    <div className="agent-filter" role="group" aria-label={t('care.filters')}>
      {careViews.map(tab => <button type="button" key={tab} aria-pressed={tab === view} onClick={() => choose(tab)}>
        {t(`care.view.${tab}`)} <strong>{countFor(tab)}</strong>
      </button>)}
    </div>
    {view === 'timeouts' ? <>
      <div className="care-tools care-timeout-tools">
        <label>{t('care.timeouts.filter')}<select value={timeoutFilter} onChange={e => {
          setTimeoutFilter(e.target.value as TimeoutFilter); setLimit(pageSize);
        }}>
          {timeoutFilters.map(key => <option key={key} value={key}>{t(`care.timeouts.filter.${key}`)}</option>)}
        </select></label>
        <p className="help" role="status">{t('care.timeouts.scope', { count })}</p>
      </div>
      <ul className="care-list card">{timeouts.slice(0, limit).map(row => <li key={row.organizationId + row.device.id}>
        <CustomerMark name={names.get(row.organizationId) ?? ''} />
        <div>
          <small>{names.get(row.organizationId)}{dot}{platformName(row.device.platform)}{dot}{t('care.timeouts.current', { version: versionName(row) })}</small>
          <h3><Whole text={row.device.displayName} /></h3>
          <TimeoutHistory checks={row.checks} />
        </div>
        <Link className="button button-secondary" to={deviceLink(row)}>{t('care.openDevice')}</Link>
      </li>)}</ul>
    </> : view === 'versions' ? <>
      <div className="care-tools">
        <label>{t('devices.agent')}<select value={version} onChange={e => { setVersion(e.target.value); setLimit(pageSize); }}>
          <option value="">{t('care.anyVersion')}</option>
          {versions.map(v => <option key={v} value={v}>{v} · {scoped.filter(d => versionName(d) === v).length}</option>)}
        </select></label>
        <label className="check"><input type="checkbox" checked={onlyPending} onChange={e => {
          setOnlyPending(e.target.checked); setLimit(pageSize);
        }} />{t('care.pendingOnly')}</label>
      </div>
      <p className="help">{t('care.proof')}</p>
      <ul className="care-list card">{machines.slice(0, limit).map(row => {
        const { device, organizationId } = row;
        const state = versionState(device, now);
        return <li key={organizationId + device.id}>
          <div><small>{names.get(organizationId)}{dot}{platformName(device.platform)}</small><h3><Link to={deviceLink(row)}><Whole text={device.displayName} /></Link></h3>
            {device.health?.previousVersion && <span>{device.health.previousVersion}{arrow}</span>}<strong>{versionName(row)}</strong>
            <CollectionCounts scan={device.latestCollection} />
            {device.health?.verifiedAt && <p>{t('care.complete')}{dot}{formatDateTime(device.health.verifiedAt, locale)}</p>}
          </div><Badge tone={state === 'verified' ? 'neutral' : 'warn'}>{t(`care.version.${state}`)}</Badge>
        </li>;
      })}</ul>
    </> : <>
      <details className="care-about help">
        <summary>{t('care.about')}</summary>
        <p className="care-mobile">{t('care.scope')}</p>
        <p>{t('care.rules')}</p>
      </details>
      <ul className="care-list card">{selected.slice(0, limit).map(item => {
        const name = names.get(item.organizationId) ?? '';
        const group = 'group' in item ? item.group : null;
        const risk = group && findingHelp(group.checkId, group.findings[0]!.recommendation, t).risk;
        return <li key={item.key}>
          <CustomerMark name={name} />
          <div>
            <small>{name}</small>
            <h3><Whole text={'group' in item ? item.group.title : item.device.displayName} /></h3>
            <div className="actions-row">{item.categories.map(key =>
              <Badge key={key} tone={key === 'critical' ? 'bad' : 'warn'}>{t(`care.view.${key}`)}</Badge>)}</div>
            {group && 'group' in item ? <>
              <p><Whole text={scopeText(group, t)} />{dot}{t('care.since', { date: formatDateTime(group.openedAt, locale) })}</p>
              {item.returned > 0 && <p>{t('care.returned', { count: item.returned })}</p>}
              {item.affected > 1 && <p>{t('care.shared', { count: item.affected })}</p>}
              {group.findings.some(f => f.freshness === 'stale' || f.assessmentResult === 'unknown') && <p>{t('care.confirm')}</p>}
              {risk && risk !== group.findings[0]!.recommendation && <p>{risk}</p>}
              <p>{group.findings[0]!.recommendation}</p>
            </> : 'device' in item && <>
              <p>{t('agentReport.contact')}{dot}{item.device.lastSeenAt ? formatDateTime(item.device.lastSeenAt, locale) : t('agentReport.never')}</p>
              <CollectionCounts scan={item.device.latestCollection} />
              {item.issues.map(issue => <p key={issue}>{t(`care.issue.${issue}`)}</p>)}
              {item.device.latestCollection?.errors.map(error =>
                <p key={error.checkId}>{t(`check.${error.checkId}`)}{dot}{errorDescription(error, t)}</p>)}
              {!item.device.latestCollection && item.device.timeoutHistory?.filter(c => c.latest !== 'collected').map(c =>
                <p key={c.checkId}>{t(`check.${c.checkId}`)}{dot}{t('care.timeouts.short', { timeouts: c.timeouts, attempts: c.attempts })}</p>)}
              {item.signals.map(signal => <SignalDetail key={signal.kind} signal={signal} />)}
            </>}
          </div>
          {'group' in item ? <Button variant="secondary" onClick={() => setStart(item.group.findings[0]!)}>{t('care.work')}</Button>
            : <Link className="button button-secondary" to={deviceLink(item)}>{t('care.openDevice')}</Link>}
        </li>;
      })}</ul>
    </>}
    {!count && !incomplete && !customers.isPending && !source.loading && <Empty>{t('care.empty')}</Empty>}
    {count > limit && <Button variant="secondary" onClick={() => setLimit(limit + pageSize)}>{t('care.more', { count: count - limit })}</Button>}
    {start && <FindingGroupWalk expand={false} findings={selected.flatMap(row => 'group' in row ? row.group.findings : [])}
      start={start} organizationNames={names} onClose={() => { setStart(null); refresh(); }} />}
  </div>;
}
