import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { checkDirectory, checkManifest, checkPackage, matchPatternError, shortcutError } from '../../scripts/check-manifest.mjs';

const png = (side) => {
  const header = Buffer.alloc(33);
  header.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  header.writeUInt32BE(13, 8);
  header.write('IHDR', 12, 'latin1');
  header.writeUInt32BE(side, 16);
  header.writeUInt32BE(side, 20);
  return Buffer.concat([header, deflateSync(Buffer.alloc(1))]);
};

const base = () => ({
  manifest_version: 3,
  name: 'X',
  version: '1.2',
  browser_specific_settings: { tarn: { runtime: 1 } },
});

const packageFiles = (extra = {}) =>
  new Map(Object.entries({ 'manifest.json': Buffer.from('{"manifest_version":3}'), ...extra }).map(([k, v]) => [k, Buffer.from(v)]));

const refused = (manifest, named, files = new Map()) => {
  const errors = checkManifest(manifest, { files });
  assert.ok(
    errors.some((e) => e.includes(named)),
    named + ' not reported in ' + JSON.stringify(errors),
  );
};

test('the real src/ package is valid for Tarn', () => {
  const { errors } = checkDirectory(new URL('../../src', import.meta.url).pathname);
  assert.deepEqual(errors, []);
});

test('a minimal manifest passes', () => {
  assert.deepEqual(checkManifest(base()), []);
});

test('manifest version and runtime opt-in', () => {
  refused({ ...base(), manifest_version: 2 }, 'Manifest V3');
  refused({ ...base(), browser_specific_settings: { tarn: { runtime: 2 } } }, 'runtime');
  refused({ ...base(), browser_specific_settings: undefined }, 'runtime');
});

test('unknown top-level key', () => {
  refused({ ...base(), chrome_url_overrides: {} }, '"chrome_url_overrides" is not supported');
});

test('unsupported permission', () => {
  refused({ ...base(), permissions: ['storage', 'clipboardWrite'] }, 'permission "clipboardWrite" is not supported');
  refused({ ...base(), optional_permissions: ['history'] }, '"history"');
});

test('command keys', () => {
  const key = (value) => ({ ...base(), commands: { go: { suggested_key: { default: value } } } });
  assert.deepEqual(checkManifest(key('Ctrl+Shift+Y')), []);
  assert.deepEqual(checkManifest(key('Alt+Period')), []);
  assert.deepEqual(checkManifest(key('MediaPlayPause')), []);
  for (const bad of ['F5', 'Shift+K', 'Ctrl+F13', 'Ctrl+', 'Ctrl+Ctrl+K', 'ctrl+K']) refused(key(bad), '"' + bad + '"');
  assert.equal(shortcutError('MacCtrl+Y', 'mac'), null);
  assert.match(shortcutError('MacCtrl+Y', 'windows'), /not valid/);
  refused({ ...base(), commands: { go: { suggested_key: { ios: 'Ctrl+Y' } } } }, '"ios"');
  refused({ ...base(), commands: { go: { onclick: 1 } } }, '"onclick"');
  refused({ ...base(), commands: Object.fromEntries(Array.from({ length: 17 }, (_, i) => ['c' + i, {}])) }, 'at most 16 commands');
});

test('background needs a plain service_worker', () => {
  const files = new Map([['bg.js', Buffer.from('')]]);
  assert.deepEqual(checkManifest({ ...base(), background: { service_worker: 'bg.js', type: 'module' } }, { files }), []);
  refused({ ...base(), background: { scripts: ['bg.js'] } }, '"scripts" alone is not supported');
  refused({ ...base(), background: { service_worker: 'bg.js', type: 'esm' } }, '"background.type"');
  refused({ ...base(), background: { service_worker: 'gone.js' } }, 'missing from the package');
});

test('version format', () => {
  for (const version of ['1.0-beta', '', '1..2', 'v1', '1.2.', '1'.repeat(65), 3]) {
    refused({ ...base(), version }, '"version" must be dotted numbers');
  }
  for (const version of ['1', '0.1.0', '2024.12.3']) assert.deepEqual(checkManifest({ ...base(), version }), []);
});

test('content script keys, patterns and files', () => {
  const script = (extra) => ({ ...base(), content_scripts: [{ matches: ['https://*/*'], js: ['c.js'], ...extra }] });
  const files = new Map([['c.js', Buffer.from('x')]]);
  assert.deepEqual(checkManifest(script({ run_at: 'document_start', all_frames: true }), { files }), []);
  refused(script({ persist_across_sessions: true }), '"persist_across_sessions" is not supported', files);
  refused(script({ world: 'USER_SCRIPT' }), '"world"', files);
  refused(script({ run_at: 'later' }), '"run_at"', files);
  refused(script({ js: ['../c.js'] }), 'unsafe path', files);
  refused(script({ matches: ['file:///*'] }), 'file:///*', files);
  refused(script({ js: undefined }), 'names no "js" or "css"', files);
  refused(script({ matches: undefined }), 'needs "matches"', files);
});

test('match pattern grammar', () => {
  for (const ok of ['<all_urls>', '*://*.example.com/news/*', 'https://a.test/*.js', 'http://[::1]/*']) {
    assert.equal(matchPatternError(ok), null, ok);
  }
  for (const bad of [
    'file:///*',
    'chrome://*/*',
    '*://a.test',
    '*://*a.test/*',
    'https://a.test:8080/*',
    'http://[a.test]/*',
    'ftp://a.test/*',
  ]) {
    assert.ok(matchPatternError(bad), bad);
  }
});

test('content script files must exist, be UTF-8 and stay within limits', () => {
  const script = { ...base(), content_scripts: [{ matches: ['<all_urls>'], js: ['c.js'] }] };
  refused(script, 'content script file "c.js" is missing');
  refused(script, 'is not UTF-8', new Map([['c.js', Buffer.from([0xff, 0xfe, 0xfd])]]));
  refused(script, 'too large', new Map([['c.js', Buffer.alloc((4 << 20) + 1, 97)]]));
  const main = { ...base(), content_scripts: [{ matches: ['<all_urls>'], js: ['c.js'], world: 'MAIN' }] };
  assert.deepEqual(checkManifest(main), []);
});

test('referenced pages must exist', () => {
  refused({ ...base(), action: { default_popup: 'popup/popup.html' } }, 'popup/popup.html');
  refused({ ...base(), options_ui: { page: 'o.html' } }, 'o.html');
  refused({ ...base(), options_ui: { page: '../o.html' } }, 'unsafe path');
  refused({ ...base(), action: { default_popup: 'p.html', browser_style: true } }, '"browser_style"');
});

test('locales: default_locale and __MSG_ keys', () => {
  const messages = (obj) => Buffer.from(JSON.stringify(obj));
  const withLocale = { ...base(), name: '__MSG_Title__', default_locale: 'en' };
  const files = new Map([['_locales/en/messages.json', messages({ title: { message: 'T' } })]]);
  assert.deepEqual(checkManifest(withLocale, { files }), []);
  refused({ ...withLocale, description: '__MSG_missing__' }, '__MSG_missing__ does not resolve', files);
  refused(withLocale, '_locales/en/messages.json is missing');
  refused({ ...withLocale, default_locale: undefined }, 'needs "default_locale"', files);
  refused(withLocale, 'is invalid', new Map([['_locales/en/messages.json', messages({ 'bad name': { message: 'x' } })]]));
  refused(withLocale, 'is not JSON', new Map([['_locales/en/messages.json', Buffer.from('{')]]));
});

test('icons', () => {
  const icon = (size, path = 'i.png') => ({ ...base(), icons: { [size]: path } });
  const files = new Map([['i.png', png(16)]]);
  assert.deepEqual(checkManifest(icon(16), { files }), []);
  for (const size of ['0', '1025', 'big', '-1']) refused(icon(size), 'invalid icon', files);
  refused(icon(16, '../i.png'), 'invalid icon', files);
  refused(icon(16), 'is missing from the package');
  refused(icon(16), 'not a PNG', new Map([['i.png', Buffer.from('GIF89a' + ' '.repeat(30))]]));
  refused(icon(16), '513x513', new Map([['i.png', png(513)]]));
});

test("other sections keep Tarn's shapes", () => {
  refused({ ...base(), web_accessible_resources: { resources: [] } }, '"web_accessible_resources"');
  refused({ ...base(), content_security_policy: { isolated_world: 'x' } }, '"isolated_world"');
  refused({ ...base(), storage: { managed_schema: '../s.json' } }, '"storage.managed_schema"');
  refused({ ...base(), incognito: 'sometimes' }, '"incognito"');
  refused({ ...base(), side_panel: { default_path: 'p.html' } }, 'needs the "sidePanel" permission');
  refused({ ...base(), declarative_net_request: { rule_resources: [] } }, '"declarativeNetRequest"');
});

test('archive entry names', () => {
  const bad = [
    '../evil.js',
    'a/../b.js',
    'a/./b.js',
    '/abs.js',
    'a//b.js',
    'a\\b.js',
    'C:evil.js',
    'a.js:stream',
    'a\u0001b.js',
    'x'.repeat(256),
    Array(17).fill('d').join('/') + '/f.js',
    'CON',
    'nul.js',
    'a/Com1.txt',
    'aux.tar.gz',
    'CONIN$',
    'lpt²',
    'b.js.',
    'c.js ',
  ];
  for (const name of bad) assert.ok(checkPackage(packageFiles({ [name]: '' })).length > 0, JSON.stringify(name));
  for (const name of ['console.js', 'com10.js', 'lpt0.js', 'a/b/c.js']) {
    assert.deepEqual(checkPackage(packageFiles({ [name]: '' })), [], name);
  }
  assert.ok(checkPackage(packageFiles({ 'A.js': '', 'a.js': '' })).some((e) => e.includes('same name')));
  assert.ok(checkPackage(packageFiles({ 'café.js': '', 'café.js': '' })).some((e) => e.includes('same name')));
});

test('archive-level limits and manifest.json', () => {
  assert.ok(checkPackage(new Map()).some((e) => e.includes('no manifest.json')));
  assert.ok(checkPackage(new Map([['sub/manifest.json', Buffer.from('{}')]])).some((e) => e.includes('no manifest.json')));
  assert.ok(checkPackage(new Map([['manifest.json', Buffer.from('{')]])).some((e) => e.includes('not valid JSON')));
  assert.ok(checkPackage(new Map([['manifest.json', Buffer.from('{"manifest_version":4}')]])).some((e) => e.includes('manifest_version')));
  const big = Buffer.from('{"manifest_version":3,"x":"' + 'a'.repeat(1 << 20) + '"}');
  assert.ok(checkPackage(new Map([['manifest.json', big]])).some((e) => e.includes('1 MiB')));
  const many = new Map([['manifest.json', Buffer.from('{"manifest_version":3}')]]);
  for (let i = 0; i < 4000; i += 1) many.set('f' + i + '.js', Buffer.alloc(0));
  assert.ok(checkPackage(many).some((e) => e.includes('4000')));
});
