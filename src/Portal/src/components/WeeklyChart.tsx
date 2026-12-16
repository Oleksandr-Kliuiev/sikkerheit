import { useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent, type RefObject } from 'react';
import type { FindingWeek } from '../api/types';
import { useI18n } from '../i18n/i18n';
import { chartModel, nearestPoint } from '../lib/weekly';
import { Button } from './ui';
import { dot } from '../lib/format';

const HEIGHT = 200;
const TOP = 10;
const BOTTOM = 28;
const LEFT = 36;

/** The width of an element as it resizes: the SVG is drawn at its real size, so its text is never stretched. */
function useWidth(ref: RefObject<HTMLElement | null>, fallback: number, mounted: boolean): number {
  const [width, setWidth] = useState(fallback);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const update = () => {
      const measured = Math.round(element.getBoundingClientRect().width);
      if (measured > 0) setWidth(measured);
    };
    update();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(update);
    observer.observe(element);
    return () => observer.disconnect();
  }, [ref, mounted]);
  return width;
}

/**
 * «Åpnet og verifisert løst»: issues opened by the source and fixes verified by a new collection, per week, across all
 * customers. Two lines on one axis, a legend and end labels; the crosshair snaps to a week on hover and with the arrow
 * keys, and the same numbers are in the table view.
 */
export function WeeklyChart({ weeks: available }: { weeks: FindingWeek[] }) {
  const [period, setPeriod] = useState(8);
  const weeks = useMemo(() => available.slice(-period), [available, period]);
  const id = useId();
  const { t, locale } = useI18n();
  const box = useRef<HTMLDivElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const [table, setTable] = useState(false);
  const width = useWidth(box, 640, !table);
  const [active, setActive] = useState<number | null>(null);
  const [spoken, setSpoken] = useState('');
  const compact = width < 720;
  const right = compact ? 16 : 92;
  const plotWidth = Math.max(120, width - LEFT - right);
  const plotHeight = HEIGHT - TOP - BOTTOM;
  const model = useMemo(() => chartModel(weeks, plotWidth, plotHeight), [weeks, plotWidth, plotHeight]);
  const last = model.points.at(-1);
  const number = new Intl.NumberFormat(locale);
  const point = active === null ? undefined : model.points[active];
  const weekName = (week: number) => t('chart.week', { week });
  const readout = (index: number) => {
    const at = model.points[index]!;
    return t('chart.readout', { week: at.week, opened: number.format(at.opened), verified: number.format(at.verified) });
  };

  // The tooltip follows the crosshair through CSSOM (style-src 'self': no style attributes).
  useLayoutEffect(() => {
    if (point) tip.current?.style.setProperty('--tip-x', `${LEFT + point.x}px`);
  }, [point]);

  function move(event: PointerEvent<HTMLDivElement>) {
    const bounds = event.currentTarget.getBoundingClientRect();
    setActive(nearestPoint(model.points, event.clientX - bounds.left - LEFT));
  }

  function keys(event: KeyboardEvent<HTMLDivElement>) {
    if (!model.points.length) return;
    const lastIndex = model.points.length - 1;
    const current = active ?? lastIndex;
    const next = event.key === 'ArrowLeft' ? Math.max(0, current - 1) : event.key === 'ArrowRight' ? Math.min(lastIndex, current + 1)
      : event.key === 'Home' ? 0 : event.key === 'End' ? lastIndex : null;
    if (event.key === 'Escape') {
      setActive(null);
      return;
    }
    if (next === null) return;
    event.preventDefault();
    setActive(next);
    setSpoken(readout(next));
  }

  const endLabels = !compact && last && Math.abs(last.yOpened - last.yVerified) >= 16;
  const align = !point ? 'mid' : point.x < 70 ? 'start' : point.x > plotWidth - 70 ? 'end' : 'mid';
  const summary = last
    ? t('chart.aria', { weeks: weeks.length, opened: number.format(last.opened), verified: number.format(last.verified), week: last.week })
    : t('chart.title');

  const focus = point ?? last;
  return (
    <section className="card chart-card" aria-labelledby="chart-heading">
      <header className="card-header chart-head">
        <h2 id="chart-heading">{t('chart.title')}</h2>
        {available.length >= 8 && (
          <select className="chart-period" value={period} aria-label={t('chart.period')} onChange={(event) => {
            setPeriod(Number(event.target.value));
            setActive(null);
            setSpoken('');
          }}>
            {[4, 8].map((n) => <option key={n} value={n}>{t('chart.weeks', { count: n })}</option>)}
          </select>
        )}
      </header>
      <div className="chart-tools">
        <ul className="chart-legend">
          <li><span className="chart-key chart-key-opened" />{t('chart.opened')}<b>{focus && number.format(focus.opened)}</b></li>
          <li><span className="chart-key chart-key-verified" />{t('chart.verified')}<b>{focus && number.format(focus.verified)}</b></li>
        </ul>
        <Button aria-pressed={table} onClick={() => { setActive(null); setTable((value) => !value); }}>
          {t(table ? 'chart.showChart' : 'chart.showTable')}
        </Button>
      </div>
      {table ? (
        <div className="table-wrap chart-table">
          <table className="table compact">
            <caption className="visually-hidden">{t('chart.title')}</caption>
            <thead>
              <tr>
                <th scope="col">{t('reports.week')}</th>
                <th scope="col" className="num">{t('chart.opened')}</th>
                <th scope="col" className="num">{t('chart.verified')}</th>
                <th scope="col" className="num">{t('chart.closedOther')}</th>
              </tr>
            </thead>
            <tbody>
              {weeks.map((week, index) => (
                <tr key={week.week}>
                  <th scope="row">{weekName(model.points[index]!.week)}{!week.complete && <>{dot}{t('chart.ongoing')}</>}</th>
                  <td className="num">{number.format(week.opened)}</td>
                  <td className="num">{number.format(week.verified)}</td>
                  <td className="num">{number.format(week.closedOther)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div ref={box} className="chart" role="group" aria-label={summary} aria-describedby="chart-keys" tabIndex={0}
          onPointerMove={move} onPointerLeave={() => setActive(null)} onKeyDown={keys}
          onFocus={() => { if (active === null && model.points.length > 0) setActive(model.points.length - 1); }}
          onBlur={() => setActive(null)}>
          <svg key={period} className="chart-svg" width={width} height={HEIGHT} viewBox={`0 0 ${width} ${HEIGHT}`} aria-hidden="true">
            <defs>
              <AreaGradient id={id + '-opened'} series="opened" />
              <AreaGradient id={id + '-verified'} series="verified" />
            </defs>
            <g transform={`translate(${LEFT},${TOP})`}>
              {model.ticks.map((tick) => {
                const y = plotHeight - (tick / (model.ticks.at(-1) || 1)) * plotHeight;
                return (
                  <g key={tick}>
                    <line className="chart-grid" x1={0} x2={plotWidth} y1={y} y2={y} />
                    <text className="chart-axis" x={-8} y={y} textAnchor="end" dominantBaseline="middle">{number.format(tick)}</text>
                  </g>
                );
              })}
              {model.points.map((at) => (
                <text key={at.key} className={`chart-axis${at.complete ? '' : ' chart-axis-now'}`} x={at.x} y={plotHeight + 20}
                  textAnchor="middle">{compact ? at.week : weekName(at.week)}</text>
              ))}
              {model.points.length > 1 && (['opened', 'verified'] as const).map((series) => (
                <path key={series} className="chart-area" fill={`url(#${id}-${series})`}
                  d={`${model[series]} L${plotWidth},${plotHeight} H0Z`} />
              ))}
              {point && <line className="chart-cross" x1={point.x} x2={point.x} y1={0} y2={plotHeight} />}
              <path className="chart-line chart-line-opened" d={model.opened} pathLength={1} />
              <path className="chart-line chart-line-verified" d={model.verified} pathLength={1} />
              {last && (
                <>
                  <circle className="chart-dot chart-dot-opened" cx={last.x} cy={last.yOpened} r={4.5} />
                  <circle className="chart-dot chart-dot-verified" cx={last.x} cy={last.yVerified} r={4.5} />
                </>
              )}
              {endLabels && last && (
                <>
                  <text className="chart-end" x={plotWidth + 12} y={last.yOpened} dominantBaseline="middle">
                    {t('chart.endOpened', { count: number.format(last.opened) })}
                  </text>
                  <text className="chart-end" x={plotWidth + 12} y={last.yVerified} dominantBaseline="middle">
                    {t('chart.endVerified', { count: number.format(last.verified) })}
                  </text>
                </>
              )}
              {point && (
                <>
                  <circle className="chart-dot chart-dot-opened" cx={point.x} cy={point.yOpened} r={4.5} />
                  <circle className="chart-dot chart-dot-verified" cx={point.x} cy={point.yVerified} r={4.5} />
                </>
              )}
            </g>
          </svg>
          {point && (
            <div ref={tip} className={`chart-tip chart-tip-${align}`} aria-hidden="true">
              <strong>{weekName(point.week)}{!point.complete && <>{dot}{t('chart.ongoing')}</>}</strong>
              <span><span className="chart-key chart-key-opened" /><b>{number.format(point.opened)}</b> {t('chart.opened')}</span>
              <span><span className="chart-key chart-key-verified" /><b>{number.format(point.verified)}</b> {t('chart.verified')}</span>
            </div>
          )}
          <p id="chart-keys" className="visually-hidden">{t('chart.keys')}</p>
          <p className="visually-hidden" aria-live="polite">{spoken}</p>
        </div>
      )}
      <p className="chart-note muted small">
        {t('chart.subtitle', { weeks: weeks.length })}
        {last && !last.complete && <>{dot}{t('chart.untilNow', { week: last.week })}</>}
      </p>
    </section>
  );
}

function AreaGradient({ id, series }: { id: string; series: 'opened' | 'verified' }) {
  const color = `var(--series-${series})`;
  return (
    <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stopColor={color} stopOpacity=".2" />
      <stop offset="1" stopColor={color} stopOpacity="0" />
    </linearGradient>
  );
}

/** A miniature of the same verified series, with its own scale. No severity history is available. */
export function VerifiedTrend({ weeks }: { weeks: FindingWeek[] }) {
  const id = useId();
  const model = chartModel(weeks.map((week) => ({ ...week, opened: 0 })), 118, 46);
  const last = model.points.at(-1);
  return (
    <svg aria-hidden="true" className="stat-trend" viewBox="-4 -4 128 58">
      <defs><AreaGradient id={id} series="verified" /></defs>
      <path className="chart-area" d={`${model.verified} L118,52 H0Z`} fill={`url(#${id})`} />
      <path className="chart-line chart-line-verified" d={model.verified} pathLength={1} />
      {last && <circle className="chart-dot chart-dot-verified" cx={last.x} cy={last.yVerified} r={4.5} />}
    </svg>
  );
}
