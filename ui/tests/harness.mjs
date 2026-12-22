import { execFileSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
export const artifacts = path.join(root, '_audit_tmp', 'gui-browser');
mkdirSync(artifacts, { recursive: true });
process.env.TEMP = artifacts; process.env.TMP = artifacts; process.env.TMPDIR = artifacts;
const playwrightModule = process.env.GH_PLAYWRIGHT_MODULE;
const { chromium } = await import(playwrightModule ? pathToFileURL(playwrightModule).href : 'playwright');
const python = process.env.GH_PYTHON || (process.platform === 'win32' ? path.join(root, '.venv/Scripts/python.exe') : 'python');
export const html = execFileSync(python, ['-c', 'from gods_hands.gui import render_html; print(render_html())'], { cwd: root, encoding: 'utf8', maxBuffer: 2 ** 22, env: { ...process.env, PYTHONIOENCODING: 'utf-8' } });

export async function openUI(options = {}) {
  const browser = await chromium.launch({ headless: true, channel: process.env.GH_BROWSER_CHANNEL || undefined, downloadsPath: artifacts });
  // scale renders at a display's pixel density (e.g. 2 for 200 % Windows scaling); tests use 1.
  const context = await browser.newContext({ viewport: options.viewport ?? { width: 1100, height: 740 }, deviceScaleFactor: options.scale ?? 1, colorScheme: options.theme ?? 'dark', reducedMotion: 'reduce' });
  const page = await context.newPage();
  const logs = []; const requests = [];
  page.on('console', message => logs.push(message.text())); page.on('pageerror', error => logs.push(error.message));
  page.on('request', request => requests.push(request.url()));
  if (options.clock) await page.clock.install(); // lets a test jump past the 15-second refresh
  await page.addInitScript(mockService, options);
  await page.goto('about:blank'); await page.setContent(html);
  await page.getByRole('heading', { name: 'Vault', exact: true }).waitFor();
  await page.waitForFunction(() => window.__ghMock?.calls.some(call => call.operation === 'list_items'));
  await page.waitForTimeout(450);
  return { browser, context, page, logs, requests, close: () => browser.close() };
}

function mockService(options) {
  const now = Date.now() / 1000;
  const makeItem = (index, name, state, type = 'secret', offset = 3600) => ({
    id: index.toString(16).padStart(64, '0'), name, type, legacy_type: type === 'file' ? 'large_file' : 'text',
    state, unlock_at: now + offset, target_round: 32100000 + index, filename: type === 'file' ? `${name}.pdf` : null,
    size: type === 'file' ? 2457600 : null, mode: 'tlock', schema: '7.0-TLock', bundle_version: 'godshands-tlock-v2',
    anchor_round: 32099900, cached_release: state === 'READY', verification: state === 'READY' ? 'cached_verified' : 'not_checked',
  });
  const examples = [
    makeItem(1, 'A note for Friday', 'LOCKED', 'secret', 259200),
    makeItem(2, 'Recovery codes', 'READY', 'secret', -3600),
    makeItem(3, 'Quarterly report', 'TIME_REACHED', 'file', -120),
    makeItem(4, 'Personal archive', 'LOCKED', 'file', 604800),
    makeItem(5, 'Weekend plans', 'AVAILABLE_SOON', 'secret', 180),
    makeItem(6, 'Project handover', 'REVEALED', 'file', -86400),
  ];
  const state = {
    items: options.empty ? [] : options.count ? Array.from({ length: options.count }, (_, i) => makeItem(i + 1, `Private note ${String(i + 1).padStart(3, '0')}`, i % 3 === 0 ? 'READY' : 'LOCKED', i % 4 === 0 ? 'file' : 'secret', i % 3 === 0 ? -100 : 3600 + i * 60)) : examples,
    preferences: { theme: options.theme ?? 'dark', density: 'comfortable', sort: 'time', descending: false, filter: 'all', hide_after: 30 },
    calls: [], jobs: {}, revealed: false, readCount: 0, forgotten: 0,
    networkAvailable: !options.offline, releaseAvailable: options.releaseAvailable ?? false,
    network: { state: 'not_checked', checked_at: null, round: null },
    recoveryCorrupt: options.recoveryCorrupt ?? false, holdPreferences: options.holdPreferences ?? false,
    hold: null, secretInputPresent: false, deleted: false, fault: options.fault ?? null,
  };
  window.__ghMock = state;
  const fail = (code, title, message) => ({ ok: false, error: { code, title, message, safety: 'Encrypted data remains in place.', action: 'Refresh and retry.', diagnostic: code } });
  const perform = (operation, payload) => {
    if (operation === 'settings') return { version: '2.1.0', release_stage: 'Alpha · independent audit pending', preferences: state.preferences, vault_path: '/local/GodsHands/vault.json', schema: '7.0-TLock', network: { state: 'not_checked', checked_at: null, round: null }, relays: ['https://api.drand.sh', 'https://api2.drand.sh'], chain_hash: '52db9ba70e0cc7cb', clipboard: 'Copies are not automatically cleared. Clipboard history and sync may retain them.', memory: 'Python and webviews cannot guarantee memory erasure.' };
    if (operation === 'list_items') { if (state.fault) return fail(state.fault, 'The vault could not be verified', 'Use the original device or a known-good backup.'); return { items: state.items, now, network: state.network }; }
    if (operation === 'set_preferences') { state.preferences = payload.preferences; return state.preferences; }
    if (operation === 'get_item') return state.items.find(item => item.id === payload.item_id);
    if (operation === 'preview_time') return { token: 'time-preview', requested_at: now + 3600, estimated_after: now + 3633, estimated_round: 32101000, expires_in: 60, is_estimate: true };
    if (operation === 'pick_file') return { token: 'file-picked', filename: options.pickedName ?? 'draft.pdf', size: 1048576 };
    if (operation === 'create_secret_lock' || operation === 'create_file_lock') {
      if (!state.networkAvailable) return fail('NETWORK_ERROR', 'Quicknet is unavailable', 'Could not obtain enough verified relay responses.');
      state.secretInputPresent = typeof payload.secret === 'string' && payload.secret.length > 0;
      const item = makeItem(state.items.length + 20, payload.name, 'LOCKED', operation === 'create_file_lock' ? 'file' : 'secret'); state.items.push(item);
      return { name: item.name, unlock_timestamp: item.unlock_at, target_round: item.target_round };
    }
    if (operation === 'check_release') {
      const item = state.items.find(item => item.id === payload.item_id);
      if (!state.networkAvailable) { item.state = 'WAITING_FOR_RELEASE'; state.network = { state: 'unavailable', checked_at: now, round: null }; return fail('NETWORK_ERROR', 'Quicknet is unavailable', 'Waiting for verified release material.'); }
      item.state = state.releaseAvailable ? 'READY' : 'WAITING_FOR_RELEASE'; item.verification = state.releaseAvailable ? 'relay_verified' : 'not_published'; return item;
    }
    if (operation === 'reveal_secret') { state.revealed = true; state.items.find(item => item.id === payload.item_id).state = 'REVEALED'; return { token: 'synthetic-reveal-handle', item_id: payload.item_id, expires_in: options.revealTTL ?? 30 }; }
    if (operation === 'read_secret') { state.readCount++; return { secret: 'SYNTHETIC-REVEALED-TEXT' }; }
    if (operation === 'recover_file') {
      if (options.destinationExists) return fail('DESTINATION_EXISTS', 'That destination already exists', 'Recovery will never overwrite an existing file.');
      const item = state.items.find(item => item.id === payload.item_id);
      if (state.recoveryCorrupt) { item.state = 'CORRUPTED'; return fail('CORRUPTED', 'The item could not be verified', 'Keep the encrypted file and restore a known-good backup.'); }
      item.state = 'REVEALED'; return { cancelled: false, filename: 'recovered.pdf' };
    }
    if (operation === 'prepare_delete') return { token: 'delete-confirmation', item_id: payload.item_id, name: state.items.find(item => item.id === payload.item_id).name };
    if (operation === 'delete_item') { if (payload.confirmed !== true) return fail('CONFIRMATION_REQUIRED', 'Confirm deletion', 'No deletion was performed.'); state.deleted = true; state.items = state.items.filter(item => item.id !== state.calls.findLast(call => call.operation === 'prepare_delete').itemId); return { deleted: true }; }
    if (operation === 'network_status') { state.network = { state: state.networkAvailable ? 'reachable' : 'unavailable', checked_at: now, round: state.networkAvailable ? 32100000 : null, verification: state.networkAvailable ? 'Locally verified and corroborated by at least two relays.' : 'No corroborated response.' }; return state.network; }
    return fail('UNKNOWN', 'Unknown operation', 'Request rejected.');
  };
  window.pywebview = { api: {
    async submit(operation, payload) {
      state.calls.push({ operation, fields: Object.keys(payload), itemId: payload.item_id });
      const id = `job-${state.calls.length}`; const result = perform(operation, payload); state.jobs[id] = { operation, result: result?.ok === false ? result : { ok: true, data: result } }; return { ok: true, job_id: id };
    },
    // holdPreferences models a slow preference write: its job stays pending until a test clears the flag.
    async poll(id) { const job = state.jobs[id]; if (job.operation === state.hold) return { ok: true, pending: true }; if (job.operation === 'set_preferences' && state.holdPreferences) return { ok: true, pending: true }; delete state.jobs[id]; return job.result; },
    async forget_secret() { state.forgotten++; return { ok: true, data: { forgotten: true } }; },
  } };
}
