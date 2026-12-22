import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { openUI, artifacts } from './harness.mjs';

test('500 items: name search, sorting, keyboard and compact density', async () => {
  const ui = await openUI({ count: 500 });
  try {
    const { page } = ui;
    assert.equal(await page.locator('tbody tr').count(), 500);
    await page.keyboard.press('/'); assert.equal(await page.getByRole('searchbox').evaluate(el => el === document.activeElement), true);
    const start = Date.now(); await page.getByRole('searchbox').fill('Private note 423');
    assert.equal(await page.locator('tbody tr').count(), 1); assert.ok(Date.now() - start < 1500);
    await page.getByRole('searchbox').fill('');
    await page.getByRole('button', { name: 'Sort by name', exact: true }).click();
    await page.getByRole('searchbox').focus(); await page.keyboard.press('ArrowDown'); await page.keyboard.press('ArrowDown');
    assert.equal(await page.locator('tbody tr.selected').count(), 1);
    await page.keyboard.press('Enter'); await page.getByRole('complementary', { name: 'Item details' }).waitFor();
    await page.keyboard.press('Escape');
    await page.keyboard.press('Control+k'); await page.getByRole('combobox').fill('compact'); await page.keyboard.press('Enter');
    await page.waitForFunction(() => document.documentElement.dataset.density === 'compact');
    await page.getByRole('button', { name: 'Sort by name', exact: true }).click();
    assert.match(await page.locator('tbody tr').first().innerText(), /Private note 500/);
    await page.screenshot({ path: path.join(artifacts, 'vault-500-dark.png') });
  } finally { await ui.close(); }
});

test('a preference save in flight does not block opening a row', async () => {
  // The save stays pending, as on a slow disk, so Enter always lands inside it.
  const ui = await openUI({ holdPreferences: true });
  try {
    const { page } = ui;
    await page.getByRole('button', { name: 'Sort by name', exact: true }).click();
    await page.waitForFunction(() => window.__ghMock.calls.some(call => call.operation === 'set_preferences'));
    await page.locator('tbody tr').first().focus(); await page.keyboard.press('Enter');
    assert.equal(await page.getByText('Wait for the current operation to finish.', { exact: true }).count(), 0);
    await page.getByRole('complementary', { name: 'Item details' }).getByRole('heading', { name: 'A note for Friday', exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'New lock', exact: true }).isEnabled(), true);
    assert.equal(await page.locator('.footer-status').textContent(), 'Local vault');
    await page.evaluate(() => { window.__ghMock.holdPreferences = false; });
    await page.waitForFunction(() => !Object.keys(window.__ghMock.jobs).length);
  } finally { await ui.close(); }
});

test('filter chips apply in one click and expose their pressed state', async () => {
  const ui = await openUI({ count: 30 });
  try {
    const { page } = ui; const group = page.getByRole('group', { name: 'Filter items' });
    assert.equal(await group.getByRole('button', { name: 'All', exact: true }).getAttribute('aria-pressed'), 'true');
    await group.getByRole('button', { name: 'Ready', exact: true }).click();
    assert.equal(await group.getByRole('button', { name: 'Ready', exact: true }).getAttribute('aria-pressed'), 'true');
    assert.equal(await group.getByRole('button', { name: 'All', exact: true }).getAttribute('aria-pressed'), 'false');
    assert.equal(await page.locator('tbody tr').count(), 10); // every third synthetic item is Ready
    await page.waitForFunction(() => window.__ghMock.calls.some(call => call.operation === 'set_preferences'));
  } finally { await ui.close(); }
});

test('empty vault and secret creation use explicit confirmation, no secret logs', async () => {
  const ui = await openUI({ empty: true });
  try {
    const { page } = ui; await page.getByRole('heading', { name: 'Seal a secret until a time you choose' }).waitFor();
    await page.keyboard.press('Control+n'); const dialog = page.getByRole('dialog', { name: 'New lock', exact: true });
    await dialog.getByLabel('Name', { exact: true }).fill('A private note');
    await dialog.getByLabel('Secret, hidden by default').fill('SYNTHETIC-NEW-SECRET\nsecond line');
    assert.equal(await dialog.locator('.secret-input').evaluate(el => el.classList.contains('masked')), true);
    await dialog.getByRole('button', { name: '10 minutes', exact: true }).click();
    await dialog.getByRole('button', { name: 'Review lock', exact: true }).click();
    await dialog.getByText('Available after · estimate').waitFor();
    assert.equal(await page.evaluate(() => window.__ghMock.calls.some(call => call.operation === 'create_secret_lock')), false);
    await page.screenshot({ path: path.join(artifacts, 'lock-confirmation-dark.png') });
    await dialog.getByRole('button', { name: 'Lock secret', exact: true }).click();
    await dialog.waitFor({ state: 'detached' }); await page.getByText('A private note', { exact: true }).first().waitFor();
    assert.equal(await page.evaluate(() => window.__ghMock.secretInputPresent), true);
    assert.equal(await page.locator('textarea[data-private]').count(), 0);
    assert.equal(ui.logs.some(value => value.includes('SYNTHETIC-NEW-SECRET')), false);
    assert.equal(ui.requests.filter(url => /^https?:/.test(url)).length, 0);
  } finally { await ui.close(); }
});

test('time reached is not Ready; verified release and offline errors are distinct', async () => {
  const ui = await openUI({ offline: true });
  try {
    const { page } = ui; await page.getByText('Quarterly report', { exact: true }).click();
    const drawer = page.getByRole('complementary', { name: 'Item details' });
    await drawer.getByText('Release time reached. Waiting for verified release material.').waitFor();
    assert.equal(await drawer.getByRole('button', { name: 'Recover file', exact: true }).count(), 0);
    await drawer.getByRole('button', { name: 'Check again', exact: true }).click();
    await drawer.getByRole('alert').waitFor(); await drawer.getByRole('heading', { name: 'Quicknet is unavailable' }).waitFor();
    await page.evaluate(() => { window.__ghMock.networkAvailable = true; window.__ghMock.releaseAvailable = true; });
    await drawer.getByRole('button', { name: 'Check again', exact: true }).click();
    await drawer.getByRole('button', { name: 'Recover file', exact: true }).waitFor();
  } finally { await ui.close(); }
});

test('reveal begins masked, Show is deliberate, Hide and dismissal clear plaintext', async () => {
  const ui = await openUI();
  try {
    const { page } = ui; await page.getByText('Recovery codes', { exact: true }).dblclick();
    const dialog = page.getByRole('dialog', { name: 'Recovery codes', exact: true });
    const show = dialog.getByRole('button', { name: 'Show', exact: true }); await show.waitFor();
    await page.waitForFunction(() => window.__ghMock.revealed);
    assert.equal(await page.evaluate(() => window.__ghMock.readCount), 0);
    await show.click(); const secret = dialog.getByRole('textbox', { name: 'Revealed secret' });
    await secret.waitFor(); assert.equal(await secret.inputValue(), 'SYNTHETIC-REVEALED-TEXT');
    // Hide clears the plaintext and hides the field, so query it by its private marker, not by role.
    await dialog.getByRole('button', { name: 'Hide', exact: true }).click(); const field = dialog.locator('textarea[data-private]');
    assert.equal(await field.inputValue(), ''); assert.equal(await field.isHidden(), true);
    await dialog.getByRole('button', { name: 'Done', exact: true }).click();
    assert.ok(await page.evaluate(() => window.__ghMock.forgotten) > 0);
    assert.equal(ui.logs.some(value => value.includes('SYNTHETIC-REVEALED-TEXT')), false);
  } finally { await ui.close(); }
});

test('deletion requires a named confirmation; cancellation leaves data', async () => {
  const ui = await openUI();
  try {
    const { page } = ui; await page.getByText('A note for Friday', { exact: true }).click();
    await page.getByRole('button', { name: 'Delete item…', exact: true }).click();
    const dialog = page.getByRole('dialog', { name: 'Delete “A note for Friday”?' }); await dialog.waitFor();
    assert.equal(await page.evaluate(() => window.__ghMock.deleted), false);
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    assert.equal(await page.evaluate(() => window.__ghMock.deleted), false);
    await page.getByRole('button', { name: 'Delete item…', exact: true }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Delete', exact: true }).click();
    await page.waitForFunction(() => window.__ghMock.deleted);
  } finally { await ui.close(); }
});

test('900×600 light mode, focus trap and exact time / file creation', async () => {
  const ui = await openUI({ theme: 'light', viewport: { width: 900, height: 600 } });
  try {
    const { page } = ui;
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    await page.screenshot({ path: path.join(artifacts, 'vault-light-900.png') });
    await page.keyboard.press('Control+n'); const dialog = page.getByRole('dialog');
    await dialog.getByRole('button', { name: 'File', exact: true }).click();
    await dialog.getByRole('button', { name: 'Choose file', exact: true }).click();
    await dialog.getByText('draft.pdf', { exact: true }).waitFor();
    await dialog.getByRole('button', { name: 'Exact time…', exact: true }).click();
    assert.equal(await dialog.getByLabel('Exact date and time', { exact: true }).isVisible(), true);
    await page.screenshot({ path: path.join(artifacts, 'new-file-light-900.png') });
    await dialog.getByRole('button', { name: 'Review lock', exact: true }).click();
    const seal = dialog.getByRole('button', { name: 'Lock file', exact: true }); await seal.waitFor();
    await seal.focus(); await page.keyboard.press('Tab');
    assert.equal(await dialog.getByRole('button', { name: 'Close dialog', exact: true }).evaluate(el => el === document.activeElement), true);
    await seal.click(); await dialog.waitFor({ state: 'detached' });
    // The list refreshes only after the dialog closes; wait for the new row.
    await page.getByText('draft.pdf', { exact: true }).first().waitFor();
    assert.equal(await page.locator('tbody tr').count(), 7);
  } finally { await ui.close(); }
});

test('malformed/wrong-device vault error is not an empty state', async () => {
  const ui = await openUI({ fault: 'INTEGRITY_ERROR' });
  try {
    await ui.page.getByRole('alert').waitFor();
    assert.equal(await ui.page.getByText('Seal a secret until a time you choose', { exact: true }).count(), 0);
    assert.equal(await ui.page.locator('tbody tr').count(), 0);
  } finally { await ui.close(); }
});

test('recovery never hides destination-exists error', async () => {
  const ui = await openUI({ destinationExists: true });
  try {
    await ui.page.getByText('Project handover', { exact: true }).dblclick();
    await ui.page.getByRole('dialog').getByRole('heading', { name: 'That destination already exists' }).waitFor();
    assert.equal(await ui.page.locator('tbody tr').count(), 6);
  } finally { await ui.close(); }
});

test('secret view expiry and focus loss revoke the handle and restore keyboard focus', async () => {
  const ui = await openUI({ revealTTL: 1 });
  try {
    const { page } = ui;
    await page.getByText('Recovery codes', { exact: true }).dblclick();
    let dialog = page.getByRole('dialog', { name: 'Recovery codes', exact: true });
    await dialog.waitFor();
    await dialog.waitFor({ state: 'detached' });
    await page.waitForFunction(() => window.__ghMock.forgotten > 0);
    assert.equal(await page.locator('textarea[data-private]').count(), 0);
    const before = await page.evaluate(() => window.__ghMock.forgotten);
    await page.getByText('Recovery codes', { exact: true }).first().dblclick();
    dialog = page.getByRole('dialog', { name: 'Recovery codes', exact: true });
    await dialog.getByRole('button', { name: 'Show', exact: true }).click();
    await page.evaluate(() => window.dispatchEvent(new Event('blur')));
    await dialog.waitFor({ state: 'detached' });
    await page.waitForFunction(value => window.__ghMock.forgotten > value, before);
    assert.equal(await page.locator('textarea[data-private]').count(), 0);
    assert.equal(ui.logs.some(value => value.includes('SYNTHETIC-REVEALED-TEXT')), false);
    assert.equal(await page.evaluate(() => document.querySelector('#app').inert), false);
  } finally { await ui.close(); }
});

test('network check remains visible after Settings is dismissed with Escape', async () => {
  const ui = await openUI();
  try {
    const { page } = ui;
    await page.keyboard.press('Control+,');
    const dialog = page.getByRole('dialog', { name: 'Settings', exact: true });
    await dialog.getByRole('button', { name: 'Check Quicknet', exact: true }).click();
    await dialog.getByText('Quicknet reachable · verified', { exact: true }).waitFor();
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: 'Quicknet reachable', exact: true }).waitFor();
  } finally { await ui.close(); }
});

test('failed file authentication remains damaged until an explicit retry succeeds', async () => {
  const ui = await openUI({ recoveryCorrupt: true });
  try {
    const { page } = ui;
    await page.getByText('Project handover', { exact: true }).dblclick();
    const dialog = page.getByRole('dialog', { name: 'File recovery', exact: true });
    await dialog.getByRole('heading', { name: 'The item could not be verified', exact: true }).waitFor();
    await dialog.getByRole('button', { name: 'Close', exact: true }).click();
    const inspector = page.getByRole('complementary', { name: 'Item details' });
    await inspector.getByText('Damaged or missing', { exact: true }).waitFor();
    assert.equal(await inspector.getByRole('button', { name: 'Recover file', exact: true }).count(), 0);
    await page.evaluate(() => { window.__ghMock.recoveryCorrupt = false; });
    await inspector.getByRole('button', { name: 'Retry recovery', exact: true }).click();
    await page.getByRole('dialog').waitFor({ state: 'detached' });
    await inspector.getByText('Revealed', { exact: true }).waitFor();
  } finally { await ui.close(); }
});

test('a Ready item keeps its Reveal button when the time labels refresh', async () => {
  const ui = await openUI({ clock: true });
  try {
    const { page } = ui; await page.getByText('Recovery codes', { exact: true }).click();
    const drawer = page.getByRole('complementary', { name: 'Item details' });
    await drawer.getByRole('button', { name: 'Reveal secret', exact: true }).waitFor();
    await page.clock.fastForward(16000);
    assert.equal(await drawer.getByRole('button', { name: 'Reveal secret', exact: true }).count(), 1);
    assert.equal(await drawer.getByText('Release time reached. Waiting for verified release material.').count(), 0);
    // A locked item still moves on by itself once its time passes.
    await page.getByText('Weekend plans', { exact: true }).click();
    await drawer.getByRole('button', { name: 'Check availability', exact: true }).waitFor();
    await page.clock.fastForward(200000);
    await drawer.getByRole('button', { name: 'Check again', exact: true }).waitFor();
  } finally { await ui.close(); }
});

test('a taken name is refused at Review and the typed secret stays', async () => {
  const ui = await openUI();
  try {
    const { page } = ui; await page.keyboard.press('Control+n'); const dialog = page.getByRole('dialog', { name: 'New lock', exact: true });
    await dialog.getByLabel('Secret, hidden by default').fill('SYNTHETIC-KEPT');
    await dialog.getByLabel('Name', { exact: true }).fill(' Recovery codes '); await page.keyboard.press('Enter');
    await dialog.getByRole('heading', { name: 'That name is already used' }).waitFor();
    assert.equal(await dialog.getByLabel('Secret, hidden by default').inputValue(), 'SYNTHETIC-KEPT');
    await dialog.getByLabel('Name', { exact: true }).fill('Fresh name'); await page.keyboard.press('Enter');
    await dialog.getByRole('button', { name: 'Lock secret', exact: true }).waitFor();
  } finally { await ui.close(); }
});

test('an accidental click outside or Escape does not discard typed input', async () => {
  const ui = await openUI();
  try {
    const { page } = ui; const dialog = page.getByRole('dialog', { name: 'New lock', exact: true });
    for (const leave of [() => page.mouse.click(5, 5), () => page.keyboard.press('Escape')]) {
      await page.keyboard.press('Control+n'); await dialog.getByLabel('Secret, hidden by default').fill('SYNTHETIC-KEPT');
      await leave(); await page.getByText('Do that again to discard what you entered.').waitFor();
      assert.equal(await dialog.getByLabel('Secret, hidden by default').inputValue(), 'SYNTHETIC-KEPT');
      await leave(); await dialog.waitFor({ state: 'detached' });
    }
    await page.keyboard.press('Control+n'); await dialog.waitFor(); await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'detached' }); // nothing entered, nothing to protect
  } finally { await ui.close(); }
});

test('a long filename becomes a valid lock name and the new lock is shown despite a filter', async () => {
  const ui = await openUI({ pickedName: `${'n'.repeat(140)}.pdf` });
  try {
    const { page } = ui; await page.getByRole('group', { name: 'Filter items' }).getByRole('button', { name: 'Ready', exact: true }).click();
    await page.keyboard.press('Control+n'); const dialog = page.getByRole('dialog', { name: 'New lock', exact: true });
    await dialog.getByRole('button', { name: 'File', exact: true }).click(); await dialog.getByRole('button', { name: 'Choose file', exact: true }).click();
    await dialog.getByRole('button', { name: 'Change', exact: true }).waitFor();
    const name = await dialog.getByLabel('Name', { exact: true }).inputValue();
    assert.equal(name.length, 128); assert.ok(name.endsWith('….pdf'));
    await dialog.getByRole('button', { name: 'Review lock', exact: true }).click();
    await dialog.getByRole('button', { name: 'Lock file', exact: true }).click(); await dialog.waitFor({ state: 'detached' });
    await page.getByRole('grid').getByText(name, { exact: true }).waitFor();
  } finally { await ui.close(); }
});

test('a failed check is not shown on an item selected meanwhile', async () => {
  const ui = await openUI({ offline: true });
  try {
    const { page } = ui; await page.evaluate(() => { window.__ghMock.hold = 'check_release'; });
    await page.getByText('Quarterly report', { exact: true }).click();
    const drawer = page.getByRole('complementary', { name: 'Item details' });
    await drawer.getByRole('button', { name: 'Check again', exact: true }).click();
    await page.getByText('A note for Friday', { exact: true }).click();
    await page.evaluate(() => { window.__ghMock.hold = null; });
    await page.getByText('Quarterly report: Quicknet is unavailable.', { exact: true }).waitFor();
    assert.equal(await drawer.getByRole('alert').count(), 0);
  } finally { await ui.close(); }
});
