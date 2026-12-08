import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdir, readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { buildNewCipher } from '../../src/lib/cipher.js';
import { randomBytes, SymmetricKey } from '../../src/lib/crypto.js';
import { toBase64 } from '../../src/lib/encoding.js';
import { compactSync } from '../../src/lib/session.js';
import { CipherType, Vault } from '../../src/lib/vault.js';
import { createAccount, rsaEncrypt } from '../helpers/account.js';

const SRC = fileURLToPath(new URL('../../src/', import.meta.url));
const SHOTS = process.env.POPUP_SCREENSHOTS ?? null;
const TYPES = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};
const EMAIL = 'alex.morgan@example.com';
const SERVER = 'https://vault.example.com';

let server;
let origin;
let browser;
let fixture;

async function buildFixture() {
  const account = await createAccount({ email: EMAIL, password: 'correct horse battery staple' });
  const userKey = account.userKey;
  const orgKeyBytes = randomBytes(64);
  const orgKey = await SymmetricKey.fromBytes(orgKeyBytes);
  const orgId = 'org-1';
  const sync = {
    profile: {
      id: 'profile-1',
      email: EMAIL,
      privateKey: account.encryptedPrivateKey,
      organizations: [{ id: orgId, name: 'Example Team', key: await rsaEncrypt(account.publicKey, orgKeyBytes) }],
    },
    folders: [
      { id: 'folder-work', name: await userKey.encryptString('Work') },
      { id: 'folder-home', name: await userKey.encryptString('Home') },
    ],
    collections: [{ id: 'col-1', organizationId: orgId, name: await orgKey.encryptString('Engineering'), readOnly: false }],
    ciphers: [],
  };
  const vault = await Vault.open(userKey, sync);
  const drafts = [
    {
      type: CipherType.Login,
      name: 'GitHub',
      favorite: true,
      folderId: 'folder-work',
      login: { username: EMAIL, password: 'Tr0ub4dor&3-horse!', totp: 'JBSWY3DPEHPK3PXP', uris: ['https://github.com'] },
    },
    {
      type: CipherType.Login,
      name: 'GitHub · Example Team',
      organizationId: orgId,
      collectionIds: ['col-1'],
      login: { username: 'alex@team.example.com', password: 'q8#Lm2!vZr7pX', uris: ['https://github.com/login'] },
    },
    { type: CipherType.Login, name: 'Fastmail', login: { username: EMAIL, password: 'xK3$fj29sLq', uris: ['https://fastmail.com'] } },
    {
      type: CipherType.Login,
      name: 'Linear',
      folderId: 'folder-work',
      login: { username: EMAIL, password: 'pw-linear-91', uris: ['https://linear.app'] },
    },
    { type: CipherType.Login, name: 'Mastodon', login: { username: 'alexm', password: 'toot-toot-42', uris: ['https://mastodon.social'] } },
    {
      type: CipherType.Login,
      name: 'Figma',
      favorite: true,
      login: { username: EMAIL, password: 'Fig!ma-2026', uris: ['https://figma.com'] },
    },
    {
      type: CipherType.Card,
      name: 'Travel card',
      folderId: 'folder-home',
      card: { cardholderName: 'Alex Morgan', brand: 'Visa', number: '4111111111111111', expMonth: '7', expYear: '2029', code: '123' },
    },
    {
      type: CipherType.Identity,
      name: 'Alex Morgan',
      identity: { firstName: 'Alex', lastName: 'Morgan', email: EMAIL, phone: '+1 555 0100', city: 'Springfield', country: 'US' },
    },
    { type: CipherType.SecureNote, name: 'Router recovery codes', notes: 'alpha-bravo-charlie' },
  ];
  let index = 0;
  for (const draft of drafts) {
    const { cipher, collectionIds } = await buildNewCipher(vault, draft);
    index += 1;
    sync.ciphers.push({
      ...cipher,
      id: `cipher-${index}`,
      collectionIds,
      edit: true,
      viewPassword: true,
      revisionDate: '2026-12-01T10:00:00Z',
    });
  }
  const json = JSON.stringify(compactSync(sync));
  const now = Date.now();
  return {
    session: {
      session: {
        serverUrl: SERVER,
        email: EMAIL,
        userKey: toBase64(account.userKeyBytes),
        encryptedUserKey: account.encryptedUserKey,
        kdf: account.kdf,
        tokens: { accessToken: 'access-token', refreshToken: 'refresh-token', expiresAt: now + 3600_000 },
        chunks: 1,
        syncedAt: now - 4 * 60_000,
        unlockedAt: now,
        lastUsedAt: now,
      },
      'sync.0': json,
    },
    settings: { serverUrl: SERVER, email: EMAIL, deviceId: '00000000-0000-4000-8000-000000000000' },
  };
}

function serve(req, res) {
  const path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^(\.\.[/\\])+/, '');
  const file = join(SRC, path);
  if (!file.startsWith(SRC)) {
    res.writeHead(403).end();
    return;
  }
  readFile(file)
    .then((body) => {
      res.writeHead(200, { 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream' });
      res.end(body);
    })
    .catch(() => res.writeHead(404).end());
}

before(async () => {
  fixture = await buildFixture();
  server = http.createServer(serve);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  server?.close();
});

function installChrome(data) {
  const clone = (value) => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)));
  const listeners = [];
  const area = (items) => ({
    async get(keys) {
      const list = keys === null || keys === undefined ? Object.keys(items) : Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(list.filter((k) => k in items).map((k) => [k, clone(items[k])]));
    },
    async set(patch) {
      Object.assign(items, clone(patch));
      listeners.forEach((f) => f(patch));
    },
    async remove(keys) {
      for (const key of Array.isArray(keys) ? keys : [keys]) delete items[key];
    },
  });
  const calls = [];
  window.__calls = calls;
  const event = () => ({ addListener() {} });
  window.chrome = {
    i18n: {
      getUILanguage: () => data.locale,
      getMessage(key, subs = []) {
        const message = data.messages[key]?.message ?? '';
        const list = Array.isArray(subs) ? subs : [subs];
        return message.replace(/\$(\d)/g, (_, n) => list[Number(n) - 1] ?? '');
      },
    },
    storage: {
      local: area({ settings: data.settings }),
      session: area(data.session),
      onChanged: { addListener: (f) => listeners.push(f) },
    },
    runtime: {
      id: 'extension',
      getManifest: () => ({ version: '0.1.0' }),
      getURL: (path) => `${location.origin}/${path}`,
      sendMessage: async () => undefined,
      onMessage: event(),
    },
    tabs: {
      query: async () => [{ id: 7, windowId: 3, url: data.tabUrl }],
      create: async (props) => calls.push(['tabs.create', props]),
      sendMessage: async () => ({ ok: true, filled: { username: true, password: true, totp: false } }),
      onActivated: event(),
      onUpdated: event(),
    },
    windows: { create: async (props) => calls.push(['windows.create', props]) },
    sidePanel: { open: async (props) => calls.push(['sidePanel.open', props]) },
    alarms: { create: async () => undefined, clear: async () => true },
    commands: {
      getAll: async () => [
        { name: '_execute_action', shortcut: 'Ctrl+Shift+Y' },
        { name: 'fill-login', description: data.messages.commandFill.message, shortcut: 'Ctrl+Shift+L' },
        { name: 'lock-vault', description: data.messages.commandLock.message, shortcut: '' },
      ],
    },
    permissions: { contains: async () => true, request: async () => true },
  };
  window.close = () => calls.push(['window.close']);
}

async function open({
  page: entry = 'popup/popup.html',
  locale = 'en',
  scheme = 'dark',
  locked = false,
  viewport = null,
  motion = false,
} = {}) {
  const messages = JSON.parse(await readFile(join(SRC, '_locales', locale, 'messages.json'), 'utf8'));
  const context = await browser.newContext({
    viewport: viewport ?? { width: 392, height: 580 },
    colorScheme: scheme,
    reducedMotion: motion ? 'no-preference' : 'reduce',
    deviceScaleFactor: SHOTS ? 2 : 1,
  });
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.route(`${SERVER}/**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      headers: { 'Access-Control-Allow-Origin': '*' },
      body: '"2026-12-08T10:00:00Z"',
    }),
  );
  await page.addInitScript(installChrome, {
    locale,
    messages,
    settings: fixture.settings,
    session: locked ? {} : fixture.session,
    tabUrl: 'https://github.com/login',
  });
  await page.goto(`${origin}/${entry}`);
  await page.waitForSelector(locked ? '.gate' : '.view');
  return { page, errors, close: () => context.close() };
}

async function overflow(page) {
  return page.evaluate(() =>
    [...document.querySelectorAll('.view *')]
      .filter((el) => el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX === 'visible' && el.clientWidth > 0)
      .filter((el) => el.getBoundingClientRect().right > document.documentElement.clientWidth + 1)
      .map((el) => el.className || el.tagName),
  );
}

test('the popup asks Tarn for 392 × 580 and the vault fits it', async () => {
  const { page, errors, close } = await open();
  const size = await page.evaluate(() => {
    const root = document.documentElement;
    root.style.width = 'max-content';
    const width = Math.ceil(root.getBoundingClientRect().width);
    root.style.width = width + 'px';
    return [width, Math.ceil(root.getBoundingClientRect().height)];
  });
  assert.deepEqual(size, [392, 580]);
  assert.equal(await page.locator('.item.match').count(), 2);
  assert.equal(await page.locator('.topbar .avatar').textContent(), 'AM');
  assert.equal(await page.locator('.fab').count(), 1);
  assert.deepEqual(await overflow(page), []);
  assert.deepEqual(errors, []);
  await close();
});

test('a copy grows a toast out of the dock, then hands its countdown to the dock', async () => {
  const { page, close } = await open();
  await page.locator('.item.match').first().hover();
  await page.locator('.item.match').first().getByRole('button', { name: 'Copy password' }).click();
  const toast = page.locator('#dock > #toast');
  await toast.waitFor({ state: 'visible' });
  assert.match(await toast.textContent(), /Password copied · clears in 30 s/);
  assert.equal(await toast.getAttribute('data-open'), 'true');
  const [toastBox, barBox] = await Promise.all([toast.boundingBox(), page.locator('#tabbar').boundingBox()]);
  assert.ok(toastBox.y + toastBox.height <= barBox.y, 'the toast sits on the dock');
  await page.waitForFunction(() => document.getElementById('toast').dataset.open === 'false', null, { timeout: 5000 });
  assert.equal(await page.locator('.dock-timer').getAttribute('data-running'), 'true');
  await close();
});

test('the floating add button opens a new login with the current site', async () => {
  const { page, close } = await open();
  await page.locator('.fab').click();
  await page.waitForSelector('.editor');
  assert.equal(await page.locator('.detail-title').textContent(), 'New item');
  assert.equal(await page.locator('.type-picker button[aria-pressed="true"]').textContent(), 'Login');
  assert.equal(await page.locator('.uri-row input').inputValue(), 'https://github.com/login');
  assert.deepEqual(await overflow(page), []);
  await close();
});

test('the avatar opens the account sheet and its actions', async () => {
  const { page, close } = await open();
  await page.locator('.avatar-btn').click();
  const sheet = page.locator('dialog.sheet');
  await sheet.waitFor({ state: 'visible' });
  assert.equal(await sheet.locator('#account-email').textContent(), EMAIL);
  assert.deepEqual(await sheet.locator('.sheet-label').allTextContents(), ['Sync vault', 'Test connection', 'Lock now', 'Sign out']);
  await sheet.getByRole('button', { name: /Test connection/ }).click();
  await page.waitForSelector('.sheet-meta.good');
  await page.keyboard.press('Escape');
  await sheet.waitFor({ state: 'detached' });
  await close();
});

test('settings show every category as an accordion, in the popup and the options page', async () => {
  for (const entry of ['popup/popup.html', 'options/options.html']) {
    const { page, errors, close } = await open({ page: entry, viewport: entry.startsWith('options') ? { width: 900, height: 700 } : null });
    if (entry.startsWith('popup')) await page.locator('#tabbar [data-tab="settings"]').click();
    await page.waitForSelector('.settings');
    assert.equal(await page.locator('.acc').count(), 4);
    assert.equal(await page.locator('.acc[data-open="true"] .acc-title').textContent(), 'Security');
    await page.locator('.acc-head', { hasText: 'Keyboard shortcuts' }).click();
    await page.locator('.keys kbd').first().waitFor();
    assert.equal(await page.locator('.acc[data-open="true"]').count(), 2);
    assert.deepEqual(errors, []);
    await close();
  }
});

test('settings stay reachable while the vault is locked', async () => {
  const { page, errors, close } = await open({ locked: true });
  await page.locator('.gate-corner').click();
  await page.waitForSelector('.settings');
  assert.equal(await page.locator('#tabbar').isHidden(), true);
  assert.equal(await page.locator('.avatar-btn').count(), 0);
  await page.locator('.detail-head .icon-btn').click();
  await page.waitForSelector('.gate');
  assert.deepEqual(errors, []);
  await close();
});

test('the popup opens the side panel and the window on the current view', async () => {
  const { page, close } = await open();
  await page.locator('.surface-pair button').nth(1).click();
  const calls = await page.evaluate(() => window.__calls);
  assert.equal(calls[0][0], 'windows.create');
  assert.match(calls[0][1].url, /options\/options\.html$/);
  assert.deepEqual(calls.at(-1), ['window.close']);
  await close();
});

test('nothing overflows in Spanish', async () => {
  const { page, close } = await open({ locale: 'es' });
  for (const tab of ['vault', 'generator', 'settings']) {
    await page.locator(`#tabbar [data-tab="${tab}"]`).click();
    await page.waitForTimeout(50);
    assert.deepEqual(await overflow(page), [], tab);
  }
  await close();
});

if (SHOTS) {
  test('screenshots', async () => {
    await mkdir(SHOTS, { recursive: true });
    for (const locale of ['en', 'es']) {
      for (const scheme of ['dark', 'light']) {
        const name = (view) => join(SHOTS, `${view}-${locale}-${scheme}.png`);
        const { page, close } = await open({ locale, scheme });
        await page.screenshot({ path: name('vault') });
        await page.locator('.item.match').first().hover();
        await page.locator('.item.match .icon-btn').nth(1).click();
        await page.locator('#toast[data-open="true"]').waitFor();
        await page.screenshot({ path: name('toast') });
        await page.locator('.item.match .item-main').first().click();
        await page.waitForSelector('.detail-hero');
        await page.screenshot({ path: name('detail') });
        await page
          .locator('.detail-head .icon-btn')
          .nth(1)
          .click()
          .catch(() => undefined);
        await page.locator('#tabbar [data-tab="vault"]').click();
        await page.locator('.fab').click();
        await page.waitForSelector('.editor');
        await page.screenshot({ path: name('editor') });
        await page.locator('.type-picker button').nth(1).click();
        await page.screenshot({ path: name('editor-card') });
        await page.locator('#tabbar [data-tab="generator"]').click();
        await page.waitForSelector('.gen-card');
        await page.screenshot({ path: name('generator') });
        await page.locator('.seg-track button').nth(1).click();
        await page.screenshot({ path: name('passphrase') });
        await page.locator('#tabbar [data-tab="settings"]').click();
        await page.waitForSelector('.settings');
        await page.screenshot({ path: name('settings') });
        await page.locator('.avatar-btn').click();
        await page.locator('dialog.sheet').waitFor();
        await page.screenshot({ path: name('account') });
        await close();
        const locked = await open({ locale, scheme, locked: true });
        await locked.page.screenshot({ path: name('unlock') });
        await locked.close();
      }
    }
    const moving = await open({ motion: true });
    await moving.page.locator('.item.match').first().hover();
    await moving.page.locator('.item.match .icon-btn').nth(1).click();
    for (const at of [40, 110, 200, 330, 700]) {
      await moving.page.waitForTimeout(at === 40 ? 40 : at - [40, 110, 200, 330, 700][[40, 110, 200, 330, 700].indexOf(at) - 1]);
      await moving.page.screenshot({
        path: join(SHOTS, `motion-${String(at).padStart(3, '0')}.png`),
        clip: { x: 0, y: 380, width: 392, height: 200 },
      });
    }
    await moving.close();
    const wide = await open({ page: 'options/options.html', viewport: { width: 900, height: 640 } });
    await wide.page.screenshot({ path: join(SHOTS, 'window-en-dark.png') });
    await wide.close();
  });
}
