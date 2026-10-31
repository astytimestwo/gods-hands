// Pure bridge logic in a VM; no browser, native window, filesystem or relay is opened.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import vm from 'node:vm';
import test from 'node:test';

const body = ['models', 'bridge'].map(name => readFileSync(new URL(`../src/${name}.ts`, import.meta.url), 'utf8').match(/^namespace GH \{([\s\S]*)\}\s*$/)[1]).join('\n');
const compiled = stripTypeScriptTypes(`namespace GH {${body}\n}`, { mode: 'transform' });
function boundary(api) {
  const events = [];
  const context = vm.createContext({
    window: { pywebview: api ? { api } : undefined, dispatchEvent: event => events.push(event.detail) },
    CustomEvent: class { constructor(type, options) { this.type = type; this.detail = options.detail; } },
    setTimeout: callback => queueMicrotask(callback),
  });
  vm.runInContext(compiled, context);
  return { GH: context.GH, events };
}

test('native serialization consumes the frontend secret reference', async () => {
  let serialized = false;
  const { GH, events } = boundary({
    async submit(operation, payload) { serialized = operation === 'create_secret_lock' && payload.secret === 'synthetic'; return { ok: true, job_id: 'one' }; },
    async poll() { return { ok: true, data: { created: true } }; },
  });
  const request = { name: 'synthetic', secret: 'synthetic', time_token: 'handle' };
  assert.deepEqual(await GH.call('create_secret_lock', request), { created: true });
  assert.equal(serialized, true);
  assert.equal(request.secret, '');
  assert.equal(GH.operationCount, 0);
  assert.deepEqual(events, [1, 0]);
});

test('framework exceptions are redacted and input is cleared on failure', async () => {
  const { GH } = boundary({ async submit() { throw new Error('synthetic-sensitive-error'); } });
  const request = { secret: 'synthetic' };
  await assert.rejects(GH.call('create_secret_lock', request), error => {
    assert.equal(error.problem.code, 'BRIDGE_ERROR');
    assert.equal(JSON.stringify(error).includes('synthetic-sensitive-error'), false);
    return true;
  });
  assert.equal(request.secret, '');
  assert.equal(GH.operationCount, 0);
});

test('requests serialize while privacy cleanup bypasses the work queue', async () => {
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const operations = []; let forgotten = 0;
  const { GH } = boundary({
    async submit(operation) { operations.push(operation); if (operation === 'slow') await held; return { ok: true, job_id: operation }; },
    async poll(job) { return { ok: true, data: job }; },
    async forget_secret() { forgotten++; return { ok: true }; },
  });
  const first = GH.call('slow'); const second = GH.call('next');
  await Promise.resolve();
  assert.deepEqual(operations, ['slow']);
  GH.forgetSecret('synthetic-handle');
  assert.equal(forgotten, 1);
  release();
  assert.deepEqual(await Promise.all([first, second]), ['slow', 'next']);
  assert.deepEqual(operations, ['slow', 'next']);
});

test('preference writes keep their place in the queue without counting as operations', async () => {
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const operations = [];
  const { GH, events } = boundary({
    async submit(operation) { operations.push(operation); if (operation === 'set_preferences') await held; return { ok: true, job_id: operation }; },
    async poll(job) { return { ok: true, data: job }; },
  });
  const saved = GH.call('set_preferences', { preferences: {} }); const listed = GH.call('list_items');
  await Promise.resolve();
  assert.deepEqual(operations, ['set_preferences']);
  assert.equal(GH.operationCount, 0);
  release();
  assert.deepEqual(await Promise.all([saved, listed]), ['set_preferences', 'list_items']);
  assert.deepEqual(operations, ['set_preferences', 'list_items']);
  assert.deepEqual(events, [1, 0]);
});

test('missing bridge and safe backend errors are not silently treated as success', async () => {
  await assert.rejects(boundary().GH.call('list_items'), error => error.problem.code === 'BRIDGE_UNAVAILABLE');
  const safe = { code: 'NETWORK_ERROR', title: 'Quicknet unavailable' };
  const { GH } = boundary({ async submit() { return { ok: false, error: safe }; } });
  await assert.rejects(GH.call('list_items'), error => error.problem === safe);
  assert.equal(GH.failure(new Error('synthetic-sensitive-error')).code, 'UI_ERROR');
});
