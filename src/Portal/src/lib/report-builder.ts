import type { Report, ReportBlockInfo, ReportCompositionBlock, ReportKindBlocks, ReportTemplate } from '../api/types';
import { formatDate } from './format';
import { completedMonths, monthLabel } from './months';
import { mondayOf, parseWeekKey, weekKey } from './weekly';
import { completedWeeks, zonedInstant } from './weeks';

export type ReportKind = ReportKindBlocks['kind'];
export type BlockId = ReportCompositionBlock['id'];

/** The technician's choices for a report: every block of its kind in report order, whether it is on, and its options. */
export interface BlockChoices {
  /** Blocks that are off keep their place, so turning one on again puts it back where it was. */
  order: BlockId[];
  on: Partial<Record<BlockId, boolean>>;
  options: Partial<Record<BlockId, Record<string, string>>>;
}

export interface BuilderPeriod {
  key: string;
  periodStart: string;
  periodEnd: string;
}

export const summaryBlock = (kind: ReportKind): BlockId => (kind === 'weekly' ? 'wsummary' : 'glance');

function byId(catalog: ReportKindBlocks): Map<BlockId, ReportBlockInfo> {
  return new Map(catalog.blocks.map((block) => [block.id, block]));
}

/**
 * The choices a template or an earlier report stands for: its blocks in its order, then the other blocks of the kind switched
 * off, and the blocks that are always last at the end («Hva rapporten ikke sier», then the technical appendix).
 */
export function choicesFrom(catalog: ReportKindBlocks, blocks: readonly ReportCompositionBlock[]): BlockChoices {
  const info = byId(catalog);
  const chosen = blocks.filter((block) => info.has(block.id));
  const included = new Set(chosen.map((block) => block.id));
  const head = chosen.filter((block) => !info.get(block.id)!.tail).map((block) => block.id);
  const rest = catalog.blocks.filter((block) => !block.tail && !included.has(block.id)).map((block) => block.id);
  const tail = catalog.blocks.filter((block) => block.tail).map((block) => block.id)
    .sort((a, b) => Number(a === 'appendix') - Number(b === 'appendix'));
  // The reading guide belongs at the start of a report, also when the template leaves it out.
  const guide: BlockId[] = rest.includes('guide') ? ['guide'] : [];
  const given = new Map(chosen.map((block) => [block.id, block.options as Record<string, string> | undefined]));
  return {
    order: [...guide, ...head, ...rest.filter((id) => id !== 'guide'), ...tail],
    on: Object.fromEntries(catalog.blocks.map((block) => [block.id, included.has(block.id) || block.lock === 'always'])),
    options: Object.fromEntries(catalog.blocks.filter((block) => block.options.length > 0).map((block) => [block.id,
      Object.fromEntries(block.options.map((option) => {
        const value = given.get(block.id)?.[option.id];
        return [option.id, option.values.some((item) => item.value === value) ? value! : option.values[0]!.value];
      }))])),
  };
}

/** The blocks to send, in order: what is on and what can never be left out, with the options that differ from the default. */
export function compositionOf(catalog: ReportKindBlocks, choices: BlockChoices): ReportCompositionBlock[] {
  const info = byId(catalog);
  return choices.order.flatMap((id) => {
    const block = info.get(id);
    if (!block || (!choices.on[id] && block.lock !== 'always')) return [];
    const options = Object.fromEntries(block.options.flatMap((option) => {
      const value = choices.options[id]?.[option.id];
      return value && value !== option.values[0]!.value ? [[option.id, value]] : [];
    }));
    return [Object.keys(options).length ? { id, options } as ReportCompositionBlock : { id }];
  });
}

/** While questions wait for the customer, the service prints them right after the summary, so the list shows them there too. */
export function shownOrder(kind: ReportKind, order: readonly BlockId[], locked: ReadonlySet<BlockId>): BlockId[] {
  if (!locked.has('asks') || !order.includes('asks')) return [...order];
  const rest: BlockId[] = order.filter((id) => id !== 'asks');
  rest.splice(rest.indexOf(summaryBlock(kind)) + 1, 0, 'asks');
  return rest;
}

/** A block can only move past a block that may move as well: nothing crosses a locked block or the blocks that are always last. */
export function canMove(order: readonly BlockId[], id: BlockId, step: -1 | 1, movable: (id: BlockId) => boolean): boolean {
  const neighbour = order[order.indexOf(id) + step];
  return movable(id) && neighbour !== undefined && movable(neighbour);
}

export function moved(order: readonly BlockId[], id: BlockId, step: -1 | 1): BlockId[] {
  const next = [...order];
  const from = next.indexOf(id);
  const to = from + step;
  [next[from], next[to]] = [next[to]!, next[from]!];
  return next;
}

/** The built-in template with the default blocks of the kind; the one a new report starts from. */
export function defaultTemplate(catalog: ReportKindBlocks, templates: readonly ReportTemplate[]): ReportTemplate | undefined {
  const defaults = catalog.defaultBlocks.map((block) => block.id).join();
  const builtIn = templates.filter((template) => template.builtIn && template.kind === catalog.kind);
  return builtIn.find((template) => template.composition.blocks.map((block) => block.id).join() === defaults) ?? builtIn[0];
}

/** Finished periods a report can be made for, newest first. */
export function periodsFor(kind: ReportKind, timeZone: string, now: Date): BuilderPeriod[] {
  return kind === 'monthly' ? completedMonths(timeZone, now, 12)
    : completedWeeks(timeZone, now, 8).map((week) => ({ key: weekKey(week.year, week.week), periodStart: week.periodStart, periodEnd: week.periodEnd }));
}

/** A finished period named by its key («2026-10», «2026-W44»), also one older than the lists offer; null when it is not one. */
export function periodFromKey(kind: ReportKind, key: string, timeZone: string, now: Date): BuilderPeriod | null {
  let start: Date;
  let end: Date;
  if (kind === 'monthly') {
    const match = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(key);
    if (!match) return null;
    const year = Number(match[1]);
    const month = Number(match[2]);
    start = zonedInstant(timeZone, year, month, 1);
    end = zonedInstant(timeZone, month === 12 ? year + 1 : year, month === 12 ? 1 : month + 1, 1);
  } else {
    const week = parseWeekKey(key);
    if (!week) return null;
    const monday = mondayOf(week.year, week.week);
    const next = new Date(monday.getTime() + 7 * 86_400_000);
    start = zonedInstant(timeZone, monday.getUTCFullYear(), monday.getUTCMonth() + 1, monday.getUTCDate());
    end = zonedInstant(timeZone, next.getUTCFullYear(), next.getUTCMonth() + 1, next.getUTCDate());
  }
  return end.getTime() <= now.getTime() ? { key, periodStart: start.toISOString(), periodEnd: end.toISOString() } : null;
}

const versionGroup = (report: Report) => `${report.kind}|${Date.parse(report.periodStart)}|${report.language}`;

/** The list order of the reports: periods as the service sorts them, and in each period the newest version first. */
export function inVersionOrder(reports: readonly Report[]): Report[] {
  const groups = new Map<string, Report[]>();
  for (const report of reports) {
    const key = versionGroup(report);
    groups.set(key, [...(groups.get(key) ?? []), report]);
  }
  return [...groups.values()].flatMap((versions) => versions.sort((a, b) => b.version - a.version));
}

/** The newest version of each period, kind and language: the only one a new version can start from. */
export function newestVersions(reports: readonly Report[]): Set<string> {
  const seen = new Set<string>();
  return new Set(inVersionOrder(reports).filter((report) => {
    const key = versionGroup(report);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).map((report) => report.id));
}

/** The versions of one period in one language, newest first. */
export function versionsOf(reports: readonly Report[], kind: ReportKind, periodStart: string, language: Report['language']): Report[] {
  return inVersionOrder(reports).filter((report) => report.kind === kind && report.language === language
    && Date.parse(report.periodStart) === Date.parse(periodStart));
}

/** The period of a report in words: the month by name, a week by its first and last day. */
export function reportPeriodText(report: Report, locale: string): string {
  return report.kind === 'monthly' ? monthLabel(report.periodStart, report.timezone, locale)
    : `${formatDate(report.periodStart, locale)} – ${formatDate(new Date(Date.parse(report.periodEnd) - 1).toISOString(), locale)}`;
}

/** Characters the service refuses in a report comment: control and direction characters and angle brackets (line breaks are fine). */
export function unsafeComment(text: string): boolean {
  return [...text].some((char) => {
    const code = char.codePointAt(0) ?? 0;
    return (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || (code >= 0x7f && code <= 0x9f) || (code >= 0x200b && code <= 0x200f)
      || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069) || char === '<' || char === '>';
  });
}

/** Characters the service refuses in the name of a template; a name is one line. */
export function unsafeName(text: string): boolean {
  return /[\r\n\t]/.test(text) || unsafeComment(text);
}

/** The dictionary key of what is wrong with the name of a new or renamed template, or null. */
export function templateNameProblem(name: string, others: readonly ReportTemplate[]): string | null {
  const trimmed = name.trim();
  if (!trimmed) return 'templateName.required';
  if (unsafeName(trimmed)) return 'templateName.invalid';
  if (others.some((template) => template.name.toLocaleLowerCase() === trimmed.toLocaleLowerCase())) return 'templateName.taken';
  return null;
}

/** «a, b og c» in the language of the portal. */
export function joinList(locale: string, items: readonly string[]): string {
  const tag = /^nn(?:-|$)/i.test(locale) && Intl.ListFormat.supportedLocalesOf([locale]).length === 0 ? 'nb-NO' : locale;
  return new Intl.ListFormat(tag, { style: 'long', type: 'conjunction' }).format(items);
}
