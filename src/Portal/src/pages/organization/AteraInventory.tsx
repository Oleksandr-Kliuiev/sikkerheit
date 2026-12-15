import { useId } from 'react';
import type { Device } from '../../api/types';
import { Badge, Facts, Notice } from '../../components/ui';
import { Whole } from '../../components/Whole';
import { useI18n } from '../../i18n/i18n';
import { dot, formatDateTime } from '../../lib/format';

/** External provenance stays separate from the agent's authenticated security assessment. */
export function AteraInventory({ data }: { data: Device['atera'] }) {
  const { t, locale } = useI18n();
  const titleId = useId();
  if (!data) return null;
  const patches = data.patches;
  const available = patches?.availableAt ? patches.available : null;
  const tone = data.status === 'imported' ? 'info' : data.status === 'failed' ? 'bad' : 'warn';
  return <section className="stack atera-inventory" aria-labelledby={titleId}>
    <div className="actions-row">
      <h3 id={titleId}>{t('atera.title')}</h3>
      <Badge tone={tone}>{t(`atera.status.${data.status}`)}</Badge>
    </div>
    {data.status !== 'imported' && <Notice tone="warn">{t('atera.unconfirmed')}</Notice>}
    <Facts items={[
      [t('atera.name'), data.name ?? '—'],
      [t('atera.os'), data.operatingSystem ?? '—'],
      [t('atera.contact'), data.online === null ? t('atera.unknown') : t(data.online ? 'atera.online' : 'atera.offline')],
      [t('atera.lastSeen'), formatDateTime(data.lastSeenAt, locale)],
      [t('atera.imported'), formatDateTime(data.importedAt, locale)],
      [t('atera.patchSource'), formatDateTime(patches?.availableAt, locale)],
      [t('atera.available'), available?.length ?? '—'],
      [t('atera.installed'), patches?.installedAt ? patches.installedCount ?? '—' : '—'],
    ]} />
    {available && available.length > 0 && <ul>
      {available.slice(0, 10).map((patch, index) => <li key={index}>
        <Whole text={patch.name ?? t('atera.unknown')} />{patch.class && <span className="muted">{dot}{patch.class}</span>}
      </li>)}
    </ul>}
    {available && available.length > 10 && <p className="muted">{t('atera.shown', { count: 10, total: available.length })}</p>}
    <p className="muted">{t('atera.limits')}</p>
  </section>;
}
