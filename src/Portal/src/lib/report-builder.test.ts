import { describe, expect, it } from 'vitest';
import type { Report, ReportKindBlocks, ReportTemplate } from '../api/types';
import {
  canMove, choicesFrom, compositionOf, defaultTemplate, inVersionOrder, joinList, moved, newestVersions, periodFromKey, shownOrder, templateNameProblem, unsafeComment,
  versionsOf, type BlockId,
} from './report-builder';

const text = { nb: 'x', nn: 'x', en: 'x' };
const block = (id: BlockId, lock: 'always' | 'has_items' | null = null, tail = false, options: ReportKindBlocks['blocks'][number]['options'] = []) => ({
  id, name: text, description: text, lock, lockNote: lock ? text : null, tail, options,
});
const option = (id: 'weeks' | 'groups' | 'which' | 'size', ...values: string[]) => ({ id, label: text, values: values.map((value) => ({ value, label: text })) });
const monthly: ReportKindBlocks = {
  kind: 'monthly',
  blocks: [block('guide'), block('glance', 'always'), block('asks', 'has_items'), block('comment'), block('trend', null, false, [option('weeks', '12', '8')]),
    block('done', null, false, [option('groups', 'all', 'tech')]), block('open', null, false, [option('which', 'all', 'critical')]), block('held'), block('coverage'), block('daily'),
    block('evidence'), block('limits', 'always', true), block('appendix', null, true, [option('size', 'full', 'short')])],
  defaultBlocks: (['guide', 'glance', 'asks', 'comment', 'done', 'open', 'held', 'evidence', 'limits', 'appendix'] as BlockId[]).map((id) => ({ id })),
};
const ids = (...list: BlockId[]) => list.map((id) => ({ id }));

describe('choices of a report', () => {
  it('keeps the blocks of a template in its order, then the other blocks, and the blocks that are always last at the end', () => {
    const choices = choicesFrom(monthly, ids('glance', 'held', 'daily', 'coverage', 'evidence', 'limits'));
    expect(choices.order).toEqual(['guide', 'glance', 'held', 'daily', 'coverage', 'evidence', 'asks', 'comment', 'trend', 'done', 'open', 'limits', 'appendix']);
    expect(choices.on.held).toBe(true);
    expect(choices.on.asks).toBe(false);
    expect(choices.on.appendix).toBe(false);
  });

  it('takes the options a template chose and the default for the rest, and ignores unknown values', () => {
    const choices = choicesFrom(monthly, [{ id: 'glance' }, { id: 'done', options: { groups: 'tech' } }, { id: 'trend', options: { weeks: '4' as '12' } }, { id: 'limits' }]);
    expect(choices.options.done).toEqual({ groups: 'tech' });
    expect(choices.options.trend).toEqual({ weeks: '12' });
    expect(choices.options.open).toEqual({ which: 'all' });
  });

  it('sends what is on and what can never be left out, with the options that differ from the default', () => {
    const choices = choicesFrom(monthly, [{ id: 'glance' }, { id: 'done', options: { groups: 'tech' } }, { id: 'trend' }, { id: 'limits' }]);
    choices.on.glance = false;
    expect(compositionOf(monthly, choices)).toEqual([{ id: 'glance' }, { id: 'done', options: { groups: 'tech' } }, { id: 'trend' }, { id: 'limits' }]);
  });

  it('shows waiting questions right after the summary, as the service prints them', () => {
    const order = choicesFrom(monthly, ids('glance', 'held', 'limits')).order;
    expect(shownOrder('monthly', order, new Set(['glance', 'limits']))).toEqual(order);
    expect(shownOrder('monthly', order, new Set(['glance', 'asks', 'limits'])).slice(0, 4)).toEqual(['guide', 'glance', 'asks', 'held']);
  });

  it('never moves a block past a locked block or the blocks that are always last', () => {
    const order: BlockId[] = ['guide', 'glance', 'asks', 'comment', 'done', 'limits', 'appendix'];
    const movable = (id: BlockId) => !['glance', 'limits', 'appendix'].includes(id);
    expect(canMove(order, 'guide', 1, movable)).toBe(false);
    expect(canMove(order, 'asks', -1, movable)).toBe(false);
    expect(canMove(order, 'asks', 1, movable)).toBe(true);
    expect(canMove(order, 'done', 1, movable)).toBe(false);
    expect(canMove(order, 'limits', -1, movable)).toBe(false);
    expect(moved(order, 'comment', 1)).toEqual(['guide', 'glance', 'asks', 'done', 'comment', 'limits', 'appendix']);
  });

  it('starts from the built-in template with the default blocks', () => {
    const template = (id: string, blocks: BlockId[], builtIn = true) => ({ id, kind: 'monthly', builtIn, composition: { blocks: ids(...blocks) } }) as ReportTemplate;
    const defaultIds = monthly.defaultBlocks.map((item) => item.id);
    expect(defaultTemplate(monthly, [template('short', ['glance', 'limits']), template('default', defaultIds)])?.id).toBe('default');
    expect(defaultTemplate(monthly, [template('mine', defaultIds, false), template('short', ['glance', 'limits'])])?.id).toBe('short');
  });
});

describe('periods and versions', () => {
  const report = (id: string, version: number, over: Partial<Report> = {}) => ({ id, version, kind: 'monthly', language: 'nb', periodStart: '2026-08-31T22:00:00Z', state: 'ready', ...over }) as Report;

  it('reads a finished month or week from its key and refuses one that is not finished', () => {
    const now = new Date('2026-11-08T12:00:00Z');
    expect(periodFromKey('monthly', '2026-10', 'Europe/Oslo', now)).toEqual({ key: '2026-10', periodStart: '2026-09-30T22:00:00.000Z', periodEnd: '2026-10-31T23:00:00.000Z' });
    expect(periodFromKey('monthly', '2026-11', 'Europe/Oslo', now)).toBeNull();
    expect(periodFromKey('weekly', '2026-W44', 'Europe/Oslo', now)).toEqual({ key: '2026-W44', periodStart: '2026-10-25T23:00:00.000Z', periodEnd: '2026-11-01T23:00:00.000Z' });
    expect(periodFromKey('weekly', '2026-W45', 'Europe/Oslo', now)).toBeNull();
    expect(periodFromKey('monthly', 'soon', 'Europe/Oslo', now)).toBeNull();
  });

  it('lists the newest version of a period first and keeps the periods in the order of the service', () => {
    const list = [report('a1', 1), report('b1', 1, { periodStart: '2026-07-31T22:00:00Z' }), report('a3', 3), report('a2', 2)];
    expect(inVersionOrder(list).map((item) => item.id)).toEqual(['a3', 'a2', 'a1', 'b1']);
    expect([...newestVersions(list)].sort()).toEqual(['a3', 'b1']);
  });

  it('finds the versions of one period by the moment it starts, whatever the offset it is written with', () => {
    const list = [report('a', 1), report('n', 2, { language: 'nn' }), report('w', 1, { kind: 'weekly' })];
    expect(versionsOf(list, 'monthly', '2026-09-01T00:00:00+02:00', 'nb').map((item) => item.id)).toEqual(['a']);
  });
});

describe('texts a person types', () => {
  it('accepts line breaks in a comment and refuses what the service refuses', () => {
    expect(unsafeComment('Første linje\nAndre linje')).toBe(false);
    expect(unsafeComment('<b>')).toBe(true);
    expect(unsafeComment('tekst\u202e')).toBe(true);
  });

  it('checks the name of a template against the ones already there, without regard to case', () => {
    const others = [{ name: 'Kort ledelsesrapport' }] as ReportTemplate[];
    expect(templateNameProblem('  ', others)).toBe('templateName.required');
    expect(templateNameProblem('kort LEDELSESRAPPORT', others)).toBe('templateName.taken');
    expect(templateNameProblem('a<b', others)).toBe('templateName.invalid');
    expect(templateNameProblem('Ny mal', others)).toBeNull();
  });

  it('joins a list as the language does', () => {
    expect(joinList('nb-NO', ['a', 'b', 'c'])).toBe('a, b og c');
    expect(joinList('en-GB', ['a', 'b'])).toBe('a and b');
  });
});
