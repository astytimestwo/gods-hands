// In-process, dependency-free tests. These do not substitute for rendered UI tests.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import vm from 'node:vm';
import test from 'node:test';

const source = readFileSync(new URL('../src/models.ts', import.meta.url), 'utf8');
const context = vm.createContext({ Intl, Date });
vm.runInContext(stripTypeScriptTypes(source, { mode: 'transform' }), context);
const { GH } = context;
const item = (index, state = 'LOCKED', type = 'secret') => ({
  id: String(index).padStart(64, '0'), name: `Note ${String(index).padStart(3, '0')}`,
  type, state, unlock_at: 1000 + index * 60,
});

test('elapsed local time can never manufacture verified release availability', () => {
  for (const state of ['LOCKED', 'AVAILABLE_SOON']) {
    const value = { ...item(1, state), unlock_at: 1000 };
    assert.equal(GH.displayedState(value, 0), 'LOCKED');
    assert.equal(GH.displayedState(value, 700), 'AVAILABLE_SOON');
    assert.equal(GH.displayedState(value, 1000), 'TIME_REACHED');
    assert.equal(GH.displayedState(value, 9000), 'TIME_REACHED');
    assert.equal(GH.canReveal(value), false);
    assert.equal(value.state, state); // presentation does not mutate backend truth
  }
  for (const state of Object.keys(GH.STATE_LABELS).filter(value => !['LOCKED', 'AVAILABLE_SOON'].includes(value))) {
    assert.equal(GH.displayedState(item(1, state), 999999), state);
    assert.equal(GH.canReveal(item(1, state)), ['READY', 'REVEALED'].includes(state));
  }
});

test('500 entries support name search and all filters without changing source data', () => {
  const items = Array.from({ length: 500 }, (_, index) => item(index + 1, index % 3 === 0 ? 'READY' : 'LOCKED', index % 4 === 0 ? 'file' : 'secret'));
  const original = JSON.stringify(items);
  const show = (filter, search = '') => GH.visibleItems(items, search, { ...GH.defaults, filter });
  assert.equal(show('all').length, 500);
  assert.equal(show('ready').length, 167);
  assert.equal(show('locked').length, 333);
  assert.equal(show('files').length, 125);
  assert.equal(show('secrets').length, 375);
  assert.equal(show('all', ' NOTE 250 ')[0].name, 'Note 250');
  assert.equal(show('all', '<script>')[0], undefined);
  assert.equal(JSON.stringify(items), original);
});

test('sort and reverse sorting are deterministic and do not mutate items', () => {
  const items = [item(3, 'WAITING_FOR_RELEASE'), item(1, 'READY', 'file'), item(2, 'LOCKED')];
  for (const sort of ['name', 'time', 'type', 'state']) {
    const ascending = GH.visibleItems(items, '', { ...GH.defaults, sort }).map(value => value.id);
    const descending = GH.visibleItems(items, '', { ...GH.defaults, sort, descending: true }).map(value => value.id);
    assert.deepEqual([...descending], [...ascending].reverse());
  }
  assert.equal(items[0].name, 'Note 003');
});

test('human-readable countdown and size boundaries are honest', () => {
  assert.equal(GH.remainingTime(0, 1), 'Release time reached');
  assert.equal(GH.remainingTime(59, 0), 'Less than a minute');
  assert.equal(GH.remainingTime(60, 0), '1 min remaining');
  assert.equal(GH.remainingTime(7199, 0), '2h 0m remaining');
  assert.equal(GH.remainingTime(86400, 0), '1 day remaining');
  assert.equal(GH.sizeText(null), 'Size not recorded');
  assert.equal(GH.sizeText(0), '0 B');
  assert.equal(GH.sizeText(1024), '1 KB');
  assert.equal(GH.sizeText(2 ** 20), '1.0 MB');
  assert.ok(GH.dateTime(1000, true).length > 10);
});

test('duration previews reject invalid or out-of-range dates before formatting', () => {
  for (const [text, amount] of [['10m', 600000], ['2h', 7200000], ['3d', 259200000], [' 2W ', 1209600000]]) {
    assert.equal(GH.durationMilliseconds(text), amount);
  }
  for (const value of ['0m', '-2h', 'tomorrow', '1', '0.000001m', '9'.repeat(400) + 'w']) {
    assert.equal(GH.durationMilliseconds(value), null);
  }
});

test('light and dark text tokens meet AA; input boundaries and focus meet 3:1', () => {
  const css = readFileSync(new URL('../src/app.css', import.meta.url), 'utf8');
  const block = selector => Object.fromEntries([...css.match(selector)[1].matchAll(/--([\w-]+):\s*(#[\da-f]{6}|#[\da-f]{3})\b/gi)].map(match => [match[1], match[2].length === 4 ? '#' + [...match[2].slice(1)].map(value => value + value).join('') : match[2]]));
  const dark = block(/:root\s*\{([^}]+)/);
  const light = { ...dark, ...block(/:root\[data-theme="light"\]\s*\{([^}]+)/) };
  const luminance = hex => hex.slice(1).match(/../g).map(value => parseInt(value, 16) / 255).map(value => value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4).reduce((sum, value, index) => sum + value * [.2126, .7152, .0722][index], 0);
  const contrast = (a, b) => { const values = [luminance(a), luminance(b)].sort((x, y) => y - x); return (values[0] + .05) / (values[1] + .05); };
  for (const [theme, tokens] of Object.entries({ dark, light })) {
    for (const foreground of ['ink', 'body', 'muted', 'accent', 'ready', 'danger']) {
      for (const background of ['canvas', 'surface', 'raised', 'hover', 'selected']) {
        assert.ok(contrast(tokens[foreground], tokens[background]) >= 4.5, `${theme} ${foreground}/${background} text contrast`);
      }
    }
    assert.ok(contrast(tokens.primary, tokens['on-primary']) >= 4.5);
    for (const foreground of ['focus', 'control-line']) {
      for (const background of ['canvas', 'surface']) {
        assert.ok(contrast(tokens[foreground], tokens[background]) >= 3, `${theme} ${foreground}/${background} control contrast`);
      }
    }
  }
  assert.match(css, /prefers-reduced-motion:reduce/);
  assert.match(css, /:focus-visible/);
});

test('production frontend source excludes persistence, network and unsafe DOM sinks', () => {
  for (const file of ['models', 'bridge', 'primitives', 'time-picker', 'new-lock', 'reveal', 'settings', 'app']) {
    const code = readFileSync(new URL(`../src/${file}.ts`, import.meta.url), 'utf8');
    assert.doesNotMatch(code, /\b(localStorage|sessionStorage|indexedDB|fetch|XMLHttpRequest|WebSocket|innerHTML|outerHTML|insertAdjacentHTML)\b/);
    assert.doesNotMatch(code, /console\.(log|error|warn|debug)|document\.cookie|new Function\(/);
  }
});

test('a date in another year always shows its year', () => {
  const now = Date.UTC(2026, 5, 15) / 1000;
  assert.match(GH.dateTime(Date.UTC(2029, 5, 15) / 1000, false, now), /2029/);
  assert.doesNotMatch(GH.dateTime(now + 86400, false, now), /2026/);
});

test('long filenames are shortened to a valid name with their extension', () => {
  assert.equal(GH.fitName('report.pdf'), 'report.pdf');
  for (const name of [`${'a'.repeat(300)}.tar`, '😀'.repeat(200), `.${'x'.repeat(200)}`]) assert.equal(Array.from(GH.fitName(name)).length, 128);
  assert.ok(GH.fitName(`${'a'.repeat(300)}.tar`).endsWith('….tar'));
});

test('text that reorders or hides characters is made visible', () => {
  assert.equal(GH.visibleText('safe\u202Efdp.exe'), 'safe\uFFFDfdp.exe');
  assert.equal(GH.visibleText('\u200B'), '\uFFFD');
  for (const name of ['नमस्ते', 'שלום', '👩‍🔬 notes']) assert.equal(GH.visibleText(name), name);
});
