import { useState } from 'react';
import { idempotencyKey } from '../../../api/client';
import { Button, Field, Section } from '../../../components/ui';
import { useI18n } from '../../../i18n/i18n';
import { useAuth } from '../../../lib/auth';
import { formatDateTime } from '../../../lib/format';
import { useExternalPage } from './api';
import { targetName, type Asset, type Target } from './model';
import { ListState, PageFooter, State, type Review } from './shared';

export function Assets({ id, review, active }: { id: string; review: Review; active: boolean }) {
  const { t, locale } = useI18n(); const { isAdmin } = useAuth();
  const page = useExternalPage<Asset>(id, 'assets'); const assets = page.data?.pages.flatMap(p => p.items) ?? [];
  const [kind, setKind] = useState<Target['kind']>('domain'); const [host, setHost] = useState('');
  const [service, setService] = useState<NonNullable<Target['service']>>('https'); const [port, setPort] = useState(443);
  return <div className="external-columns">
    {isAdmin && <Section title={t('external.addAsset')}><form className="external-form" onSubmit={event => {
      event.preventDefault(); if (!active) return;
      const target: Target = { kind, host: host.trim(), service: kind === 'domain' ? null : service, port: kind === 'domain' ? null : port };
      review({ title: t('external.addAsset'), summary: <p data-raw="canonical-external-target">{targetName(target)}</p>,
        success: t('external.assetSaved'), path: 'assets', body: { idempotencyKey: idempotencyKey(), target } });
    }}>
      <Field label={t('external.kind')}>{field => <select id={field} value={kind} onChange={e => setKind(e.target.value as Target['kind'])}>
        <option value="domain">{t('external.domain')}</option><option value="service">{t('external.service')}</option>
      </select>}</Field>
      <Field label={t('external.host')} help={t('external.hostHelp')}>{field => <input id={field} required maxLength={253} value={host}
        autoComplete="off" onChange={e => setHost(e.target.value)} />}</Field>
      {kind === 'service' && <><Field label={t('external.protocol')}>{field => <select id={field} value={service}
        onChange={e => setService(e.target.value as typeof service)}>
        {['http', 'https', 'tls', 'smtp_starttls', 'imap_starttls', 'ssh'].map(value => <option key={value} value={value}>{t(`external.service.${value}`)}</option>)}
      </select>}</Field><Field label={t('external.port')}>{field => <input id={field} type="number" required min={1} max={65535} value={port}
        onChange={e => setPort(Number(e.target.value))} />}</Field></>}
      <Button type="submit" variant="primary" disabled={!active}>{t('external.review')}</Button>
    </form></Section>}
    <Section title={t('external.assets')}>
      <ListState pending={page.isPending} error={page.error} empty={!assets.length} />
      <ul className="external-list">{assets.map(asset => <li key={asset.id}>
        <div className="external-item-head">
          <h3 data-raw="canonical-external-target">{targetName(asset.target)}</h3>
          <State state={asset.status} />
        </div><p className="help">{t('external.addedAt', { time: formatDateTime(asset.createdAt, locale) })}</p>
        {isAdmin && active && asset.status === 'active' && <Button onClick={() => review({ title: t('external.retire'), danger: true,
          summary: <><p data-raw="canonical-external-target">{targetName(asset.target)}</p><p>{t('external.retireHelp')}</p></>,
          success: t('external.retired'), path: `assets/${asset.id}/retire`, ifMatch: `"${asset.revision}"` })}>{t('external.retire')}</Button>}
      </li>)}</ul><PageFooter page={page} />
    </Section>
  </div>;
}
