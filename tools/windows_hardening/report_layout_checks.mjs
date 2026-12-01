/** Browser assertions for the immutable report renderer. Changes only QA DOM attributes/content. */
export function structureInPage() {
  const problems = [], regions = [...document.querySelectorAll('.table-scroll')];
  const qualified = [...document.querySelectorAll('table')].filter(table => table.querySelectorAll('thead th').length >= 3);
  const check = (condition, message) => { if (!condition) problems.push(message); };
  check(regions.length === qualified.length, 'one_scroll_region_per_qualified_table');
  check(document.querySelectorAll('.table-frame').length === regions.length, 'one_frame_per_region');
  check(document.querySelectorAll('.table-scroll-hint').length === regions.length, 'one_hint_per_region');
  check(!document.querySelector('.table-wrap'), 'legacy_monthly_overflow_wrapper_remains');
  const tables = qualified.map((table, index) => {
    const region = table.parentElement, frame = region?.parentElement;
    check(region?.matches('.table-scroll'), `table_${index}_direct_scroll_parent`);
    check(frame?.matches('.table-frame'), `table_${index}_direct_frame_parent`);
    check(region?.querySelectorAll('table').length === 1, `table_${index}_one_table`);
    check(frame?.querySelectorAll(':scope > .table-scroll-hint').length === 1, `table_${index}_single_direct_hint`);
    check(!frame?.parentElement?.closest('.table-scroll, .table-frame, .table-wrap'), `table_${index}_nested_wrapper`);
    check(region?.getAttribute('tabindex') === '0' && region?.getAttribute('role') === 'region', `table_${index}_keyboard_region`);
    const hint = frame?.querySelector(':scope > .table-scroll-hint');
    check(Boolean(hint?.textContent.trim()) && region?.getAttribute('aria-label') === hint?.textContent.trim(), `table_${index}_accessible_hint`);
    if (innerWidth <= 600) check(hint && getComputedStyle(hint).display !== 'none', `table_${index}_phone_hint_hidden`);
    return { index, columns: table.querySelectorAll('thead th').length, width: table.getBoundingClientRect().width };
  });
  return { problems, tables, regions: regions.length, bodyOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
}

export async function openReportDetails(page, monthly) {
  await page.locator('details').evaluateAll(details => details.forEach(detail => { detail.open = true; }));
  if (monthly) {
    if (await page.locator('details.numbers[open]').count() !== 1) throw new Error('monthly_numbers_not_open');
    if (await page.locator('.technical-appendix .technical-details').count() !== 1) throw new Error('monthly_technical_details_missing');
  }
}

export function credentialTarget(page, assessed) {
  if (!assessed) return page.locator('.informational-checks').filter({ hasText: 'WIN-025' }).last();
  // Recommendations have only three columns and cannot qualify this regression.
  return page.locator('table').filter({ has: page.locator('thead tr > :nth-child(5)') })
    .filter({ hasText: 'WIN-025' }).first();
}

export async function phoneScrolling(page) {
  const results = [], regions = page.locator('.table-scroll');
  for (let index = 0; index < await regions.count(); index++) {
    const region = regions.nth(index);
    await region.evaluate(box => { box.scrollLeft = 0; });
    const first = await region.evaluate(box => {
      const cell = box.querySelector('thead th'), a = cell.getBoundingClientRect(), b = box.getBoundingClientRect();
      return { overflow: box.scrollWidth - box.clientWidth, firstReachable: a.left >= b.left - 1 && a.left < b.right };
    });
    if (first.overflow <= 1 || !first.firstReachable) throw new Error(`phone_table_${index}_first_column_unreachable`);
    await page.bringToFront(); await region.focus();
    // Let the newly focused overflow region reach the compositor before its first native key event.
    await region.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
    if (!await region.evaluate(box => document.hasFocus() && document.activeElement === box))
      throw new Error(`phone_table_${index}_keyboard_focus_not_ready`);
    await page.keyboard.press('ArrowRight');
    await page.waitForFunction(i => document.querySelectorAll('.table-scroll')[i].scrollLeft > 0, index, { timeout: 2000 });
    await region.evaluate(async box => {
      let last = -1, stable = 0;
      for (let frame = 0; frame < 120; frame++) {
        await new Promise(done => requestAnimationFrame(done));
        stable = box.scrollLeft === last ? stable + 1 : 0; last = box.scrollLeft;
        if (stable >= 4) return;
      }
      throw new Error('keyboard_scroll_did_not_settle');
    });
    const keyboard = await region.evaluate(box => ({ moved: box.scrollLeft > 0, focused: document.activeElement === box }));
    if (!keyboard.moved || !keyboard.focused) throw new Error(`phone_table_${index}_keyboard_failed`);
    const last = await region.evaluate(box => {
      box.scrollLeft = box.scrollWidth;
      const cell = box.querySelector('thead tr').lastElementChild, a = cell.getBoundingClientRect(), b = box.getBoundingClientRect();
      return { lastReachable: a.right <= b.right + 1 && a.right > b.left, scrollLeft: box.scrollLeft };
    });
    if (!last.lastReachable) throw new Error(`phone_table_${index}_last_column_unreachable`);
    await region.evaluate(box => { box.scrollLeft = 0; });
    results.push({ index, ...first, ...keyboard, ...last });
  }
  return results;
}

export const STRESS_NAME = 'QA_SYNTHETIC_UNBROKEN_' + 'X'.repeat(180);

export function stressNamesInPage({ assessed, stress }) {
  const cells = assessed
    ? [...document.querySelectorAll('table')].filter(table => table.querySelectorAll('thead th').length >= 4)
      .flatMap(table => [...table.querySelectorAll('tbody tr')].filter(row => row.textContent.includes('WIN-025')).map(row => row.children[1]))
    : [...document.querySelectorAll('.informational-checks')].filter(section => section.textContent.includes('WIN-025'))
      .flatMap(section => [...section.querySelectorAll('.information-list li > p:first-child strong')]);
  for (const cell of cells) { cell.textContent = stress; cell.dataset.qaStress = 'true'; }
  return cells.length;
}

export function printInPage(stress) {
  const problems = [], width = document.documentElement.clientWidth;
  const check = (condition, message) => { if (!condition) problems.push(message); };
  check(document.documentElement.scrollWidth <= width + 1, 'print_document_overflow');
  const tables = [...document.querySelectorAll('.table-scroll')].map((region, index) => {
    // Monthly numerical supplement is intentionally omitted from print by the existing renderer.
    if (region.closest('details.numbers')) return { index, intentionallyHiddenNumbers: true };
    const table = region.querySelector('table'), s = getComputedStyle(region), r = table.getBoundingClientRect();
    check(s.overflowX === 'visible' && s.overflowY === 'visible', `print_table_${index}_clipping_overflow`);
    check(r.left >= -1 && r.right <= width + 1, `print_table_${index}_outside_page`);
    check(region.scrollWidth <= region.clientWidth + 1, `print_table_${index}_local_overflow`);
    check(getComputedStyle(table).minWidth === '0px', `print_table_${index}_min_width_not_reset`);
    const last = table.querySelector('thead tr').lastElementChild.getBoundingClientRect();
    check(last.right <= width + 1 && last.left >= -1, `print_table_${index}_last_column_clipped`);
    const lines = cell => { const range = document.createRange(); range.selectNodeContents(cell); return range.getClientRects().length; };
    const headers = [...table.querySelectorAll('thead th')].map(cell => ({ text: cell.textContent, lines: lines(cell) }));
    const severityLines = [...table.querySelectorAll('.sev')].map(lines);
    if (width >= 794) {
      check(headers.every(header => header.lines === 1), `print_table_${index}_a4_header_fragmentation`);
      check(severityLines.every(count => count === 1), `print_table_${index}_a4_severity_fragmentation`);
    }
    return { index, columns: headers.length, headers, severityLines, left: r.left, right: r.right, pageWidth: width, overflowX: s.overflowX };
  });
  const cells = [...document.querySelectorAll('[data-qa-stress]')].map((cell, index) => {
    const range = document.createRange(); range.selectNodeContents(cell);
    const boxes = [...range.getClientRects()];
    check(cell.textContent === stress && boxes.length > 0, `print_stress_${index}_missing_text`);
    check(boxes.every(box => box.left >= -1 && box.right <= width + 1), `print_stress_${index}_outside_page`);
    for (let parent = cell; parent && parent !== document.body; parent = parent.parentElement) {
      const style = getComputedStyle(parent);
      check(!['hidden', 'clip'].includes(style.overflowX) && !['hidden', 'clip'].includes(style.overflowY), `print_stress_${index}_hidden_ancestor`);
    }
    return { index, characters: cell.textContent.length, lines: boxes.length };
  });
  check(cells.length > 0, 'print_stress_no_subject');
  check([...document.querySelectorAll('.table-scroll-hint')].every(hint => getComputedStyle(hint).display === 'none'), 'print_hint_visible');
  return { problems, tables, cells, documentWidth: width, documentScrollWidth: document.documentElement.scrollWidth };
}
