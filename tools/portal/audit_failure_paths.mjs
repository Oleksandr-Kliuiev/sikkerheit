// Local built assets, synthetic customers. A failure of any assertion fails the CI job.
import assert from 'node:assert/strict';
import { session, base } from './finding_ux_fixture.mjs';

if (process.env.PORTAL_ORIGIN) throw new Error('Local build required');

const open = async (s, check = 'M365-002') => {
  await s.page.locator('#finding-group-' + check).click();
  await s.dialog().waitFor();
};

async function scenario(name, role, options, run) {
  const s = await session(390, 844, { role, ...options });
  try {
    await s.page.goto(base + '/organizations/' + s.org + '/findings');
    await s.page.locator('#finding-group-M365-002').waitFor();
    await run(s);
    assert.deepEqual(s.errors, []);
    assert.deepEqual(s.externals, []);
    console.log('PASS', name);
  } catch (error) {
    console.error('FAIL', name);
    throw error;
  } finally {
    await s.close();
  }
}

await scenario('read-only', 'Reader', {}, async s => {
  await open(s);
  await s.dialog().locator('tbody tr').first().waitFor();
  assert.equal(await s.dialog().locator('.group-dialog-footer .button-row button').count(), 0);
  assert.equal(await s.dialog().locator('.group-follow-open button').count(), 0);
  assert.ok(s.requests.every(r => r.method === 'GET'));
});

await scenario('superseded decision', 'Admin', {
  prepare({api}) {
    Object.assign(api.findings[0], {workflowState:'risk_accepted', workflowReason:'Plan A',
      reviewAt:new Date(Date.now() + 86400000).toISOString()});
  },
  async handle({api, path, method, route}) {
    const row = api.findings[0];
    if (!path.endsWith('/findings/' + row.id) || method !== 'GET') return false;
    await route.fulfill({headers:{ETag:'"99"'}, json:{...row, revision:99, workflowReason:'Plan B'}});
    return true;
  },
}, async s => {
  await open(s);
  await s.dialog().getByText(/Plan A/).waitFor();
  await s.dialog().getByRole('button', { name:'Trekk tilbake beslutningen' }).click();
  await s.dialog().locator('.batch-status').getByText(/Endret i mellomtiden/).waitFor();
  assert.ok(!s.requests.some(r => r.method === 'POST' && r.path.endsWith('/risk-decisions')));
});

let release;
const response = new Promise(resolve => { release = resolve; });
await scenario('delayed facts', 'Technician', {
  async handle({path, json, assessments}) {
    if (!path.endsWith('/assessments')) return false;
    await response;
    await json({items:[...assessments.values()].filter(a => a.checkId === 'SYS-007'), nextCursor:null});
    return true;
  },
}, async s => {
  await open(s, 'SYS-007');
  const button = s.dialog().locator('.group-dialog-footer .button-primary');
  assert.ok(await button.isDisabled());
  assert.equal(await s.dialog().locator('.group-follow-open button').count(), 0);
  release();
  await button.click();
  const text = await s.page.locator('textarea.atera-ticket-text').inputValue();
  assert.doesNotMatch(text, /Laster|Loading/);
  assert.match(text, /Postboksen har ekstern videresending/);
});

// Exercise the same draft control with absent data in each language. The exported text must be
// readable on its own, even if a single source failed or only some subjects had a result.
for (const [language, note] of [['nb','Årsaken er ikke bekreftet'],['nn','Årsaka er ikkje stadfesta'],['en','The cause is unconfirmed']]) {
  await scenario('ticket coverage ' + language, 'Technician', {
    language,
    prepare({api}) {
      const f = api.findings[3];
      Object.assign(api.findings[14], {...f, checkId:'WIN-002', title:'Lab volume', id:api.id(9981),
        subject:{...f.subject, type:'volume', key:f.subject.key + '|C'}});
      api.findings[5].ateraTicket = null;
    },
    async handle({path, url, json, api, assessments}) {
      if (!path.endsWith('/assessments')) return false;
      const check = url.searchParams.get('checkId');
      if (check === 'SYS-007') await json({code:'temporarily_unavailable'},503);
      else {
        const one = check === 'WIN-016' ? 3 : check === 'M365-002' ? 0 : null;
        await json({items:one == null ? [] : [assessments.get(api.findings[one].id)],nextCursor:null});
      }
      return true;
    },
  }, async s => {
    for (const check of ['SYS-007','WIN-002','WIN-016','M365-002']) {
      await open(s, check);
      await s.dialog().locator('.group-dialog-footer .button-primary').click({timeout:15000});
      const area = s.page.locator('textarea.atera-ticket-text');
      const text = await area.inputValue();
      assert.ok(text.includes(note), check + ' needs an explicit notice');
      assert.doesNotMatch(text, /Laster …|Lastar …|Loading …|common\.loading/);
      if (check === 'WIN-016') {
        assert.match(text, /Google Chrome/);
        assert.doesNotMatch(text, /Microsoft Edge/);
      }
      await s.page.keyboard.press('Escape');
      await area.waitFor({state:'hidden'});
      await s.page.keyboard.press('Escape');
      await s.dialog().waitFor({state:'hidden'});
    }
  });
}

await scenario('low-height risk form', 'Admin', {theme:'dark'}, async s => {
  await s.page.setViewportSize({width:320,height:568});
  await open(s);
  const root = s.dialog();
  await root.locator('tbody tr').first().waitFor();
  const body = root.locator('.dialog-body');
  const bounds = await body.boundingBox();
  const fact = await root.locator('tbody tr').first().boundingBox();
  assert.ok(fact.y + 60 < bounds.y + bounds.height);
  await root.getByRole('button',{name:'Registrer risikoaksept'}).click();
  await s.page.setViewportSize({width:320,height:320});
  const field = root.locator('textarea');
  await field.fill('Lab');
  await field.scrollIntoViewIfNeeded();
  const view = await body.boundingBox();
  const box = await field.boundingBox();
  assert.ok(view.height >= 150 && box.y >= view.y - 1 && box.y + box.height <= view.y + view.height + 1);
  await s.page.setViewportSize({width:844,height:390});
  assert.ok(await root.evaluate(d => d.scrollWidth <= d.clientWidth + 1));
});

await scenario('double text size in a narrow dialog', 'Admin', {}, async s => {
  await s.page.setViewportSize({width:320,height:568});
  await open(s);
  const root = s.dialog();
  await root.locator('tbody tr').first().waitFor();
  await root.getByRole('button',{name:'Registrer risikoaksept'}).click();
  const field = root.locator('textarea');
  await field.waitFor();
  await field.blur(); // Dismiss the keyboard so both rows of actions return.
  await root.locator('.dialog-footer').waitFor();
  // Scale text independently of the CSS viewport. Read sizes first so nested em values do not compound.
  await root.evaluate(async dialog => {
    await document.fonts.ready;
    const elements = [dialog, ...dialog.querySelectorAll('*')];
    const sizes = elements.map(node => parseFloat(getComputedStyle(node).fontSize));
    elements.forEach((node,i) => node.style.setProperty('font-size', 2 * sizes[i] + 'px', 'important'));
  });
  const body = root.locator('.dialog-body');
  for (const height of [568,320]) {
    await s.page.setViewportSize({width:320,height});
    assert.ok(await body.evaluate(el => el.scrollWidth <= el.clientWidth + 1), 'instructions must wrap');
    assert.ok(await body.evaluate(el => el.clientHeight >= 90), 'actions must leave room for facts');
  }
  const action = root.locator('.dialog-footer .button-row button').last();
  await action.scrollIntoViewIfNeeded();
  assert.ok(await action.evaluate(el => {
    const rect = el.getBoundingClientRect();
    const footer = el.closest('.dialog-footer').getBoundingClientRect();
    return rect.bottom <= footer.bottom + 1 && rect.top >= footer.top - 1;
  }), 'the last action must be reachable');
});

let customer;
await scenario('incomplete search', 'Technician', {
  prepare({api, devices}) {
    customer = devices[0];
    const row = api.orgs[0];
    api.orgs.splice(0, api.orgs.length, ...Array.from({length:10}, (_, i) => ({
      ...row, organization:{...row.organization, id:api.id(i + 1), name:'Lab ' + (101 + i), status:'active'},
    })));
  },
  async handle({api, path, json}) {
    if (path === '/api/v1/findings') {
      await json({code:'temporarily_unavailable'}, 503);
      return true;
    }
    if (!path.endsWith('/devices')) return false;
    const i = api.orgs.findIndex(row => path.includes(row.organization.id));
    await json({items:[{...customer, id:api.id(6000 + i), displayName:'RECEPTION'}], nextCursor:null});
    return true;
  },
}, async s => {
  const page = s.page;
  await page.keyboard.press('Control+k');
  const input = page.locator('.palette input');
  await input.fill('RECEPTION');
  await page.locator('.palette-warning').waitFor({timeout:15000});
  await page.locator('.palette [role=status]').filter({hasText:'Treff: 10'}).waitFor();
  const results = page.locator('.palette-item');
  assert.equal(await results.count(), 10);
  assert.ok((await results.allTextContents()).every(label => label.includes('ukjent antall avvik')));
  await input.fill('RECEPTION Lab 110');
  // A count stays with its label behind a no-break space (i18n.tsx), so the pattern takes any space.
  await page.locator('.palette [role=status]').filter({hasText:/Treff:\s1$/}).waitFor();
  await input.press('Enter');
  await page.waitForURL(url => url.pathname.includes(s.api.id(10)) && url.searchParams.get('device') === s.api.id(6009));
});

let active;
let starts = 0;
await scenario('queued run after return', 'Technician', {
  async handle({org, api, method, path, json}) {
    if (!path.includes(org) || !path.endsWith('/collection-runs')) return false;
    if (method === 'POST') {
      starts++;
      active = { id:api.id(7901), state:'queued', trigger:'manual', queuedAt:new Date().toISOString(),
        startedAt:null, completedAt:null, progress:null, capabilities:[], failureCode:null };
      await json(active, 202);
    } else await json({items:active ? [active] : [], nextCursor:null});
    return true;
  },
}, async s => {
  const d = s.dialog();
  await open(s);
  await d.getByRole('button',{name:'Be om ny innsamling'}).click();
  const busy = d.getByRole('button',{name:/Samler inn/});
  await busy.waitFor();
  await s.page.keyboard.press('Escape');
  await d.waitFor({state:'hidden'});
  await open(s);
  await busy.waitFor();
  assert.ok(await busy.isDisabled());
  await s.page.reload();
  await busy.waitFor();
  assert.ok(await busy.isDisabled());
  assert.equal(starts, 1);
});
