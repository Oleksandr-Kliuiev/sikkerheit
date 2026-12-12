import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { useI18n } from '../i18n/i18n';
import { useCountUp } from '../lib/motion';
import type { OverviewSummary } from '../lib/overview';
import { usePreferences } from '../lib/preferences';
import { paintTerrain } from '../lib/terrain';
import { useMatches } from '../lib/use-narrow';
import { Icon } from './Icon';

export function FreshnessTerrain({ summary }: { summary: OverviewSummary }) {
  const { t } = useI18n();
  const { motion, setMotion } = usePreferences();
  const systemReduced = useMatches('(prefers-reduced-motion: reduce)');
  const reduced = systemReduced || motion === 'reduced';
  const [expanded, setExpanded] = useState(false);
  const compact = useMatches('(max-width: 660px), (max-height: 620px)');
  const canvas = useRef<HTMLCanvasElement>(null);
  const { fresh, monitored, missingData, issues } = summary;
  const count = useCountUp(fresh);
  // A tenant and several silent devices still make one customer. The full list is available through the filter.
  const gaps = new Map<string, string>();
  for (const issue of issues) {
    if (issue.kind !== 'no_sources') gaps.set(issue.organizationId, issue.name);
  }
  const pins = Array.from(gaps).slice(0, 2);
  const unnamed = missingData - pins.length;
  useEffect(() => {
    if (canvas.current && typeof ResizeObserver !== 'undefined' && typeof IntersectionObserver !== 'undefined') {
      return paintTerrain(canvas.current, fresh, unnamed, reduced);
    }
  }, [fresh, unnamed, reduced]);

  const label = t('overview.statFresh');
  const total = monitored ? `${fresh}${t('overview.ofCount', { count: monitored })}` : '—';
  const linked = missingData > 0;
  const motionLabel = t(reduced ? 'motion.resume' : 'motion.pause');
  return (
    <section className={compact && !expanded ? 'terrain terrain-compact' : 'terrain'} aria-label={label}>
      {compact && <button className="terrain-expand" type="button" aria-expanded={expanded}
        onClick={() => setExpanded(!expanded)} aria-label={t(expanded ? 'ux.less' : 'ux.map')}><Icon name="chevron" /></button>}
      <canvas ref={canvas} aria-hidden="true" />
      <div className="terrain-summary">
        <Link className="terrain-total" to="/organizations"
          aria-label={`${label}: ${total}. ${t('overview.freshFootAll')}`}>
          <span><Icon name="pulse" />{label}</span>
          <strong>{monitored ? <>{reduced ? fresh : count}<small>/ {monitored}</small></> : '—'}</strong>
        </Link>
        <Link className="terrain-cta" to={linked ? '/organizations?state=gap' : '/organizations'}>
          {linked ? compact && !expanded ? t('ux.gaps', { n: missingData }) : t(missingData === 1 ? 'terrain.gapOne' : 'terrain.gaps', { count: missingData })
            : t('overview.allCustomers', { count: summary.customers })}
          <Icon name="arrow" />
        </Link>
      </div>
      <div className="terrain-pins">
        {pins.map(([id, name]) => (
          <Link key={id} className="terrain-pin" to={`/organizations/${encodeURIComponent(id)}`} viewTransition
            aria-label={`${t('overview.state.gap')} – ${name}`} title={name}>
            <span>{name}</span><Icon name="external" />
          </Link>
        ))}
        {unnamed > 0 && <Link to="/organizations?state=gap" className="terrain-pin">{t('ux.extra', { n: unnamed })}</Link>}
      </div>
      {!systemReduced && (
        <button type="button" className="terrain-motion" aria-label={motionLabel} title={motionLabel}
          onClick={() => setMotion(reduced ? 'system' : 'reduced')}>
          <Icon name={reduced ? 'play' : 'pause'} />
        </button>
      )}
    </section>
  );
}
