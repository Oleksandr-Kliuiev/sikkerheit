// Exercise the editing paths with the compiled portal and synthetic data only.
import assert from 'node:assert/strict';
import { session, base } from './finding_ux_fixture.mjs';
import { customerTools } from './synthetic_screens.mjs';

if (process.env.PORTAL_ORIGIN || !process.env.PORTAL_DIST) throw new Error('Local build required');

async function scenario(name, run, options = {}) {
  let feeds;
  const s = await session(390, 844, {
    webkit: process.env.UI_ENGINE === 'webkit', language: 'nb', theme: 'dark', role: options.role ?? 'Admin', reportAutomation: { processingEnabled: true, scheduledReportsEnabled: true },
    prepare: options.prepare,
    handle: async event => {
      feeds ??= customerTools(event.api);
      const data = feeds.get(event.path.split('/').at(-1));
      if (await options.handle?.({ ...event, data })) return true;
      if (event.method !== 'GET' || !data) return false;
      await event.json(data);
      return true;
    },
  });
  const page = s.page;
  const customer = '/organizations/' + s.org;
  const visit = async path => {
    await page.goto(base + (path.startsWith('/') ? path : customer + '/' + path));
    await page.locator('main h1').first().waitFor();
  };
  try {
    await run({ ...s, page, visit });
    assert.deepEqual(s.errors, []);
    assert.deepEqual(s.externals, []);
    console.log('PASS', name);
  } catch (error) {
    await s.capture('failed-' + name);
    throw error;
  } finally {
    options.release?.();
    await s.close();
  }
}
const button = (root, name) => root.getByRole('button', { name, exact: true });
const question = p => p.locator('dialog[open]').filter({ has: button(p, 'Bli her') }).last();
const firstText = p => p.locator('main input:not([type]), main input[type=text]').first();
function delay() {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  return { gate, release };
}

await scenario('restore-choice', async ({page:p, visit}) => {
  await visit('backups');
  const list = p.locator('input[aria-label^="Velg"]:visible');
  const record = button(p, 'Registrer gjenopprettingstest');
  const dialog = p.locator('dialog[open]');
  await list.first().check(); await record.click();
  const register = button(dialog, 'Registrer');
  assert.ok(await register.isDisabled());
  const initial = await dialog.locator('input[type=date]').inputValue();
  await dialog.locator('input[type=radio]').last().check();
  await dialog.locator('input[type=date]').fill('2026-09-23');
  await dialog.locator('textarea').fill('First job');
  assert.ok(await register.isEnabled());
  await button(dialog, 'Avbryt').click();
  await list.first().uncheck(); await list.nth(1).check(); await record.click();
  assert.equal(await dialog.locator('input:checked').count(), 0);
  assert.equal(await dialog.locator('textarea').inputValue(), '');
  assert.equal(await dialog.locator('input[type=date]').inputValue(), initial);
  assert.ok(await register.isDisabled());
});

const revision = delay();
let updates = 0, token;
await scenario('revision-race', async ({page:p, visit, api}) => {
  await visit('revisions/' + api.id(303));
  const field = firstText(p);
  const save = p.locator('.revision-bar .button-primary');
  await field.fill('Version A');
  const sent = p.waitForRequest(r => r.method() === 'PUT');
  await save.click(); await sent;
  await field.fill('Version B');
  assert.ok(await p.locator('.revision-bar-actions .button').last().isDisabled());
  const received = p.waitForResponse(r => r.request().method() === 'PUT');
  revision.release(); await received;
  await p.locator('.revision-bar-actions .button-primary:enabled').waitFor();
  assert.equal(await field.inputValue(), 'Version B');
  assert.match(await p.locator('.revision-bar').innerText(), /ikke er lagret/);
  await save.click();
  await p.locator('.revision-bar').getByText('Alt er lagret').waitFor();
  assert.equal(updates, 2);
  assert.equal(token, '"4"');
}, {release: revision.release, handle: async ({route, method, data}) => {
  if (method !== 'PUT') return false;
  updates++;
  token = route.request().headers()['if-match'];
  if (updates === 1) await revision.gate;
  await route.fulfill({json:{...data, ...route.request().postDataJSON(), revision:3 + updates}, headers:{etag:'"' + (3 + updates) + '"'}});
  return true;
}});

await scenario('monthly-comment', async ({page:p, visit}) => {
  await visit('reports/new');
  const field = p.locator('.builder-comment textarea');
  const period = p.locator('main select').first();
  const first = await period.inputValue();
  await field.fill('First note');
  const before = await field.elementHandle();
  await period.selectOption({ index: 1 });
  await p.waitForFunction(previous => !previous.isConnected, before);
  assert.notEqual(await field.inputValue(), 'First note');
  await field.fill('Second note');
  const second = await field.elementHandle();
  await period.selectOption(first);
  await p.waitForFunction(previous => !previous.isConnected, second);
  assert.equal(await field.inputValue(), 'First note');
  for (const [width, height] of [[390,400],[320,320]]) {
    await p.setViewportSize({width,height});
    await field.focus();
    assert.ok(await field.evaluate(el => {
      el.scrollIntoView({block:'center',behavior:'instant'});
      const rect = el.getBoundingClientRect();
      return [rect.top+5, rect.bottom-5].every(y => document.elementFromPoint(rect.x+20,y) === el);
    }));
  }
  await p.setViewportSize({width:390,height:844});
  await p.locator('.builder-bar button').click();
  const confirmation = p.locator('dialog[open]');
  assert.match(await confirmation.innerText(), /First note/);
  assert.doesNotMatch(await confirmation.innerText(), /Second note/);
});

await scenario('leave-drafts', async ({page:p, visit, api}) => {
  for (const path of ['revisions/' + api.id(303), 'reports/new', 'settings', '/installation']) {
    if (path === '/installation') {
      await visit('/overview');
      await p.locator('.account-button:visible').first().click();
      await p.locator('.account-menu a[href="/installation"]').click();
    } else if (path === 'settings') {
      await visit('devices');
      await p.locator('.tabs-row summary').click();
      await p.locator('.tab-more-menu a[href$="/settings"]').click();
    } else if (path === 'reports/new') {
      await visit('reports');
      await p.locator('.report-new a[href*="kind=monthly"]').click();
    } else {
      await visit('revisions');
      await p.locator('.revision-link').first().click();
    }
    await p.waitForURL(u => u.pathname.endsWith(path));
    const field = path === 'reports/new' ? p.locator('.builder-comment textarea')
      : path === 'settings' ? p.locator('[data-area="settings"] fieldset input').first()
      : path === '/installation' ? p.locator('form[aria-labelledby="install-add"] input').first()
      : p.locator('.revision-editor input:not([type])').first();
    await field.fill('Pending draft');
    await p.goBack();
    await button(question(p), 'Bli her').click();
    assert.equal(await field.inputValue(), 'Pending draft');
    await p.locator('nav.tabbar a[href="/organizations"]').click();
    await button(question(p), 'Bli her').click();
    await p.waitForFunction(el => el === document.activeElement, await field.elementHandle());
    assert.equal(await field.inputValue(), 'Pending draft');
    assert.ok(await p.evaluate(() => !window.dispatchEvent(new Event('beforeunload', { cancelable: true }))));
    await p.locator('.portal-search').click();
    await p.locator('.palette input').fill('Oversikt');
    await p.locator('.palette-item').first().click();
    await button(question(p), 'Forkast endringer').click();
    await p.waitForURL('**/overview');
    // Let the dashboard finish before the next test navigates to a new document.
    await p.getByRole('heading', {name:'Oversikt', level:1}).waitFor();
    await p.waitForLoadState('networkidle');
  }
});

await scenario('risk-guard', async ({page:p, visit, dialog}) => {
  await visit('/overview'); await p.locator('.tabbar a[href="/findings"]').click();
  const row = p.locator('.finding-row').first();
  await row.click();
  const d = dialog();
  await button(d, 'Registrer risikoaksept').click();
  const field = d.locator('textarea').first();
  await field.fill('Do not discard'); await field.blur();
  for (const leave of [() => button(d,'Neste').click(), () => p.keyboard.press('Escape'), () => p.goBack()]) {
    await leave();
    await button(question(p),'Bli her').click();
    assert.equal(await field.inputValue(),'Do not discard');
  }
  await button(d,'Neste').click(); await button(question(p),'Forkast endringer').click();
  await d.getByText('2 av 15').waitFor();
  assert.equal(await d.locator('textarea').count(), 0);
  await p.keyboard.press('Escape'); await d.waitFor({state:'hidden'});
  await p.waitForFunction(() => document.activeElement?.classList.contains('finding-row'));
});

const devices = delay();
await scenario('stable-search', async ({page:p, visit}) => {
  await p.setViewportSize({width:1440, height:900});
  await visit('/overview'); await p.keyboard.press('Control+k');
  await p.locator('.palette input').fill('win-');
  await p.locator('.palette-item').first().waitFor();
  await p.keyboard.press('ArrowDown');
  const current = p.locator('.palette-item-active');
  const selected = await current.innerText();
  const code = selected.match(/WIN-\d+/)[0];
  devices.release();
  await p.locator('.palette-item').filter({hasText:'WIN-TEST-01'}).first().waitFor();
  assert.equal(await current.innerText(), selected);
  await p.keyboard.press('Enter'); await p.waitForURL('**/findings?**');
  assert.equal(new URL(p.url()).searchParams.get('check'), code);
}, { release: devices.release, prepare: ({devices}) => { devices[0].displayName='WIN-TEST-01'; },
  handle: async ({path,org}) => {
    if (path.endsWith('/devices') && path.includes(org)) await devices.gate;
    return false;
  } });

const settings = delay();
await scenario('settings-ack', async ({page:p, visit, requests}) => {
  await visit('settings');
  const name = firstText(p);
  await name.fill('Customer A');
  const sent = p.waitForRequest(r => r.method() === 'PATCH');
  await button(p,'Lagre').click(); await sent;
  await name.fill('Customer B');
  const received = p.waitForResponse(r => r.request().method() === 'PATCH');
  settings.release(); await received;
  await p.getByText('Ikke lagret', {exact:true}).waitFor();
  assert.equal(await name.inputValue(), 'Customer B');
  assert.equal(await p.getByText('Endringene er lagret.').count(), 0);
  await name.fill('Customer A');
  await p.getByText('Endringene er lagret.').waitFor();
  assert.ok(await button(p,'Lagre').isDisabled());
  await p.locator('main textarea').first().fill('Test');
  await button(p,'Deaktiver').click();
  await button(p.locator('dialog[open]'),'Avbryt').click();
  assert.ok(!requests.some(r => r.method === 'POST' && r.path.endsWith('/lifecycle')));
}, { release: settings.release, handle: async ({json, route, method, org}) => {
  if (method !== 'PATCH') return false;
  await settings.gate;
  await json({id:org, status:'active',...route.request().postDataJSON()});
  return true;
} });

await scenario('customer-return', async ({page:p, visit}) => {
  await visit('/organizations');
  const input = p.locator('main input[type=search]');
  await input.fill('Kvern');
  const card = p.locator('.customer-card').first();
  await card.click();
  await p.locator('.customer-hero').waitFor();
  await p.goBack();
  await p.waitForFunction(() => document.activeElement?.matches('.customer-card'));
  assert.equal(await input.inputValue(), 'Kvern');
  assert.match(await card.innerText(), /Kvern/i);
});

await scenario('report-rows', async ({page:p, visit}) => {
  await visit('/reports');
  for (const i of [1, 2]) {
    await p.locator('li .rep-row').nth(i).click();
    const current = p.locator(`li.rep-open:nth-child(${i + 1}) .rep-row`);
    await current.waitFor();
    await p.waitForFunction(() => {
      const row = document.querySelector('.rep-open .rep-row').getBoundingClientRect();
      return row.y >= 56 && row.bottom < document.querySelector('.tabbar').getBoundingClientRect().top;
    });
  }
  const statuses = p.getByRole('combobox', { name: 'Filtrer etter status' });
  const attention = statuses.getByRole('option', { name: /^Krever oppfølging · 6$/ });
  assert.equal(await attention.getAttribute('value'), 'attention');
  await statuses.selectOption('attention');
  await p.waitForFunction(() => document.querySelectorAll('.rep-row').length === 6);
});

await scenario('invite-uncertain', async ({page:p, visit, requests}) => {
  await visit('/installation');
  const row = p.locator('tr').filter({ hasText: 'test-personnummer-1@' });
  const issue = button(row, 'Lag lenke');
  await issue.click();
  const error = row.locator('.install-link-error');
  await error.waitFor();
  assert.ok(await error.evaluate(e => document.activeElement === e && e.getBoundingClientRect().bottom <
    document.querySelector('.tabbar').getBoundingClientRect().top));
  assert.ok(requests.filter(r => r.path.endsWith('/installation') && r.method === 'GET').length >= 2);
  await issue.click();
  await button(p.locator('dialog[open]'), 'Avbryt').click();
  assert.equal(requests.filter(r => r.method === 'POST').length, 1);
}, {handle: async ({api, path, method, data, json}) => {
  if (method === 'POST' && path.endsWith('/link')) {
    await json({code:'temporarily_unavailable'},503);
    return true;
  }
  if (path.endsWith('/installation') && data?.campaigns) {
    const rows = data.campaigns[0].invitations;
    if (rows.length === 4) rows.unshift(...Array.from({length:36}, (_,i) => ({
      ...rows[2], id:api.id(6500+i), displayName:`Lab ${i}`, email:`user${i}@example.invalid`,
    })));
  }
  return false;
}});

await scenario('policy-sections', async ({page:p, visit}) => {
  await visit('policy');
  const field = p.locator('.policy-form textarea').first();
  await field.fill('one');
  const toggle = p.locator('.policy-form fieldset').nth(1).locator('input[type=checkbox]').first();
  const before = await toggle.isChecked();
  await toggle.click();
  const edits = p.locator('.policy-changes .button-row');
  await edits.nth(1).waitFor();
  await p.locator('.policy-index summary').click();
  await p.locator('.policy-index button').first().waitFor();
  assert.equal(await p.locator('.policy-index button').filter({hasText:/Endret 1/}).count(), 2);
  await p.getByRole('checkbox', {name:'Vis bare endringer'}).check();
  await edits.filter({hasText: 'WIN-'}).locator('button.button-secondary').click();
  assert.equal(await edits.count(),1);
  assert.equal(await toggle.isChecked(), before);
  await edits.first().locator('.link-button').click();
  await p.waitForFunction(() => document.activeElement === document.querySelector('.policy-form textarea'));
  assert.equal(await field.inputValue(),'one');
});

await scenario('explain-check', async ({page:p, visit}) => {
  await visit('/overview');
  await p.locator('.portal-search').click();
  await p.locator('.palette input').fill('WIN-008');
  await p.locator('.palette-help').click();
  await p.waitForURL('**/help?check=WIN-008');
  await p.waitForFunction(() => document.activeElement?.id?.startsWith('control-') ||
    document.activeElement?.id?.startsWith('extra-'));
});

for (const role of ['Reader', 'Technician', 'Admin']) {
  await scenario('account-' + role, async ({page:p, visit}) => {
    await visit('/overview');
    await p.locator('.account-button:visible').first().click();
    const menu = p.locator('.account-menu:visible');
    await menu.waitFor();
    assert.equal(await menu.locator('nav a[href="/staff"], nav a[href="/windows-releases"]').count(), 2);
    assert.equal(await menu.locator('.account-admin a[href="/installation"] small').count(), role === 'Reader' ? 1 : 0);
    await p.keyboard.press('Escape');
    await visit('/installation');
    await p.locator('main table tbody tr').first().waitFor();
    assert.equal(await button(p,'Lag lenke').count() > 0, role !== 'Reader');
  }, {role});
}

const attempts = [];
let savedRevision;
await scenario('revision-finalize-retry', async ({page:p, visit, api, requests}) => {
  await visit('revisions/' + api.id(303));
  await firstText(p).fill('Final version');
  await button(p,'Fullfør revisjonen').click();
  await button(p,'Fullfør').click();
  await p.getByText('Utkast lagret. Prøv å fullføre på nytt.').waitFor();
  await button(p,'Fullfør').click();
  await p.locator('dialog[open]').waitFor({state:'hidden'});
  assert.equal(requests.filter(r => r.method === 'PUT').length, 1);
  assert.deepEqual(attempts,['"8"', '"8"']);
}, {handle: async ({route, path, method, data, json}) => {
  if (method === 'PUT') {
    savedRevision = {...data, ...route.request().postDataJSON(), revision:8};
    await route.fulfill({json:savedRevision, headers:{etag:'"8"'}});
    return true;
  }
  if (!path.endsWith('/finalize')) return false;
  attempts.push(route.request().headers()['if-match']);
  if (attempts.length === 1) await json({code:'temporarily_unavailable'},503);
  else await json({...savedRevision, state:'final', finalizedAt:new Date().toISOString(), revision:9});
  return true;
}});

await scenario('glossary-return', async ({page:p, visit, org}) => {
  await visit('/organizations/' + org);
  const term = p.locator('button.term:visible').first();
  await term.click();
  const link = p.locator('.hint:visible .hint-more');
  const glossary = await link.getAttribute('href');
  await link.click();
  await p.waitForURL(base + glossary);
  await p.locator(new URL(glossary,base).hash).waitFor();
  await p.goBack();
  await link.waitFor();
  assert.equal(await link.getAttribute('href'), glossary);
  assert.ok(await term.evaluate(el => el === document.activeElement));
});

await scenario('month-filter', async ({page:p, visit, requests}) => {
  await visit('/windows-releases');
  const month = p.locator('main input[type=month]');
  const calls = () => requests.filter(r => r.path.endsWith('/windows-releases'));
  await month.fill('2026-11');
  await p.getByRole('status').filter({hasText:'2026-11'}).waitFor();
  await p.waitForLoadState('networkidle');
  assert.equal(new URLSearchParams(calls().at(-1).query).get('securityMonth'),'2026-11');
  const applied = calls().length;
  await month.fill('');
  await p.locator('input[aria-invalid=true]').waitFor();
  assert.match(await p.locator('main p[role=status]').innerText(),/2026-11/);
  assert.equal(calls().length, applied);
  await button(p,'Nullstill').click();
  assert.doesNotMatch(await p.locator('main p[role=status]').innerText(),/2026-11/);
});
