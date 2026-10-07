// Node 24's bundled TypeScript transform keeps this small UI dependency-free at runtime.
import { stripTypeScriptTypes } from 'node:module';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.dirname(fileURLToPath(import.meta.url));
const output = path.resolve(root, '../gods_hands/desktop_assets');
const sources = ['models.ts', 'bridge.ts', 'primitives.ts', 'time-picker.ts', 'new-lock.ts', 'reveal.ts', 'settings.ts', 'app.ts'];
const body = sources.map(name => {
  const source = readFileSync(path.join(root, 'src', name), 'utf8');
  const match = source.match(/^namespace GH \{([\s\S]*)\}\s*$/);
  if (!match) throw new Error(`Expected one GH namespace in ${name}`);
  return match[1];
}).join('\n');
const source = `namespace GH {${body}\n}`;
const script = stripTypeScriptTypes(source, { mode: 'transform', sourceUrl: 'gods-hands-ui.ts' });
if (/<\/script/i.test(script)) throw new Error('Unsafe closing script tag in bundle');
const generated = new Map([
  ['app.js', '/* Generated from ui/src; run npm run build in ui. */\n' + script],
  ['app.css', readFileSync(path.join(root, 'src', 'app.css'), 'utf8')],
]);
if (process.argv.includes('--check')) {
  for (const [name, content] of generated) {
    if (readFileSync(path.join(output, name), 'utf8') !== content) throw new Error(`${name} is stale; rebuild the desktop assets`);
  }
  console.log('Packaged desktop assets match their TypeScript/CSS sources.');
} else {
  mkdirSync(output, { recursive: true });
  for (const [name, content] of generated) writeFileSync(path.join(output, name), content);
  console.log('Built local desktop assets. No remote runtime dependencies.');
}
