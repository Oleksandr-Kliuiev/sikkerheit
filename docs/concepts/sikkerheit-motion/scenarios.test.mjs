import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const source = ['model.js', 'paint.js', 'dialog.js', 'motion.js'].map(file => readFileSync(new URL(file, import.meta.url), 'utf8')).join('\n');
const { initial, act, update, results, countValues, selectRows, report, sequence } = runInNewContext(
  source + '\n({initial,act,update,results,countValues,selectRows,report,sequence})',
);

test('A ticket tracks work, only a simulated source result can close an item', () => {
  const s = initial();
  for (const key of ['queue:1', 'item:0', 'ticket', 'createTicket']) act(s, key, 10);
  update(s, 300);
  assert.ok(s.items[0].ticket);
  assert.equal(selectRows(s, 1).length, 6);
  assert.ok(!selectRows(s, 3).includes(s.items[0]));
  act(s, 'item:0', 400);
  act(s, 'verify', 500);
  update(s, 3500);
  assert.equal(s.items[0].done, false);
  update(s, 3700);
  assert.equal(s.modal.outcome, 'resolved');
  assert.deepEqual([...countValues(s).values], [5, 12, 10]);
  assert.equal(selectRows(s, 4)[0].id, 0);
});

test('The next finding can remain open after another collection', () => {
  const s = initial();
  for (const key of ['queue:1', 'item:0', 'next', 'verify']) act(s, key, 100);
  update(s, 3300);
  assert.equal(s.modal.id, 1);
  assert.equal(s.modal.outcome, 'open');
  assert.equal(selectRows(s, 1).length, 6);
});

test('Fresh data, open issues and a historical report are independent', () => {
  const s = initial();
  const original = report(3, true);
  assert.equal(countValues(s).fresh, 38);
  act(s, 'org:3', 100);
  act(s, 'refresh:3', 200);
  update(s, 3400);
  assert.equal(countValues(s).fresh, 39);
  assert.equal(selectRows(s, 0, 3).length, 2);
  assert.deepEqual(report(3, true), original);
});

test('A matching device opens the whole group', () => {
  const s = initial();
  act(s, 'search', 100);
  s.query = 'bre-pc07';
  act(s, results(s)[0].key, 200);
  assert.equal(s.items[s.modal.id].subject, 'BRE-PC03, BRE-PC07');
});

test('Autoplay restores the original filters and data', () => {
  const s = initial();
  act(s, 'queue:2', 100);
  act(s, 'demo', 200);
  for (let t = 200; t <= sequence.at(-1)[0] + 200; t += 50) update(s, t);
  assert.equal(s.playing, false);
  assert.equal(s.filter, 2);
  assert.equal(s.items[0].done, false);
});
