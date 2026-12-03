import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const SRC = fileURLToPath(new URL('../../src/', import.meta.url));
const DYNAMIC = [
  ...['Authenticator', 'Email', 'YubiKey', 'Device'].flatMap((p) => [`twoFactor${p}Short`, `twoFactor${p}Hint`]),
  ...[0, 1, 2, 3].map((n) => `uriMatch${n}`),
  ...['Login', 'Card', 'Identity', 'Note', 'SshKey'].map((type) => `type${type}`),
  'actionHide',
  'fillNavigated',
  'fillNoFields',
];

async function files(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await files(path)));
    else if (/\.(js|html|json)$/.test(entry.name) && !path.includes('_locales')) out.push(path);
  }
  return out;
}

async function usedKeys() {
  const keys = new Map();
  for (const path of await files(SRC)) {
    const text = await readFile(path, 'utf8');
    const patterns = [
      /\bt\('([A-Za-z0-9]+)'/g,
      /getMessage\('([A-Za-z0-9]+)'/g,
      /data-i18n(?:-placeholder|-title)?="([A-Za-z0-9]+)"/g,
      /__MSG_([A-Za-z0-9_]+)__/g,
    ];
    for (const pattern of patterns) for (const [, key] of text.matchAll(pattern)) keys.set(key, relative(SRC, path));
  }
  for (const key of DYNAMIC) keys.set(key, 'dynamic');
  return keys;
}

const locales = await readdir(join(SRC, '_locales'));
const catalogs = Object.fromEntries(
  await Promise.all(locales.map(async (l) => [l, JSON.parse(await readFile(join(SRC, '_locales', l, 'messages.json'), 'utf8'))])),
);

test('every message the code uses exists in every locale', async () => {
  for (const [key, where] of await usedKeys()) {
    for (const locale of locales) assert.ok(catalogs[locale][key]?.message, `${key} (used in ${where}) is missing from _locales/${locale}`);
  }
});

test('every locale has the same keys as the default one', () => {
  const reference = Object.keys(catalogs.en).sort();
  for (const locale of locales) assert.deepEqual(Object.keys(catalogs[locale]).sort(), reference, `_locales/${locale} differs from en`);
});

test('no locale holds a message the code never uses', async () => {
  const used = await usedKeys();
  const unused = Object.keys(catalogs.en).filter((key) => !used.has(key));
  assert.deepEqual(unused, [], 'remove these messages or use them');
});

test('translations keep the same substitutions', () => {
  for (const key of Object.keys(catalogs.en)) {
    const expected = [...catalogs.en[key].message.matchAll(/\$[1-9]/g)].map((m) => m[0]).sort();
    for (const locale of locales) {
      const actual = [...catalogs[locale][key].message.matchAll(/\$[1-9]/g)].map((m) => m[0]).sort();
      assert.deepEqual(actual, expected, `${locale}:${key}`);
    }
  }
});
