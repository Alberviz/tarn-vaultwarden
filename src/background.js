import { isInsecureFill } from './lib/domain.js';
import { loadSettings } from './lib/settings.js';
import { openVault, SESSION_KEYS, withAuth } from './lib/session.js';
import { totp } from './lib/totp.js';
import { activeTab, ALARM_AUTO_LOCK, createClient, isAutoLockDue, lockNow, MESSAGE, sendFill, sessionStore } from './lib/runtime.js';
import { CipherType } from './lib/vault.js';

let cachedVault = null;
let cachedKey = null;

function invalidateVaultCache() {
  cachedVault = null;
  cachedKey = null;
}

async function checkAutoLock() {
  const store = sessionStore();
  const meta = await store.meta();
  if (!meta) {
    invalidateVaultCache();
    await chrome.alarms.clear(ALARM_AUTO_LOCK);
    return;
  }
  const settings = await loadSettings();
  if (isAutoLockDue(meta, settings)) {
    invalidateVaultCache();
    await lockNow(store);
  }
}

async function vaultFromSession(store, meta, settings) {
  const cacheId = `${meta.unlockedAt}:${meta.syncedAt ?? 0}:${meta.chunks ?? 0}`;
  if (cachedVault && cachedKey === cacheId) return cachedVault;
  let sync = await store.cachedSync(meta);
  if (!sync) {
    const client = createClient(settings);
    sync = await withAuth(client, store, (token) => client.sync(token));
  }
  cachedVault = await openVault(meta, sync);
  cachedKey = cacheId;
  return cachedVault;
}

async function unlockedContext() {
  const store = sessionStore();
  const meta = await store.meta();
  const settings = await loadSettings();
  if (!meta || isAutoLockDue(meta, settings)) {
    invalidateVaultCache();
    if (meta) await lockNow(store);
    return null;
  }
  const vault = await vaultFromSession(store, meta, settings);
  return { store, meta, settings, vault };
}

function safeInlineLogin(item, pageUrl, defaultMatch) {
  if (item.type !== CipherType.Login || item.reprompt) return false;
  return !isInsecureFill(item.uris, pageUrl, { defaultMatch });
}

async function handleInlineQuery(kind, pageUrl) {
  const ctx = await unlockedContext();
  if (!ctx) return { locked: true, items: [] };
  const { vault, settings } = ctx;
  const isHttps = pageUrl.startsWith('https:');
  let items = [];
  if (kind === 'login') {
    items = vault
      .matching(pageUrl, { defaultMatch: settings.defaultUriMatch })
      .filter((item) => safeInlineLogin(item, pageUrl, settings.defaultUriMatch))
      .sort((a, b) => (b.revisionDate ?? '').localeCompare(a.revisionDate ?? ''));
  } else if (kind === 'card' && isHttps) {
    items = vault.list().filter((item) => item.type === CipherType.Card && !item.reprompt);
  } else if (kind === 'identity') {
    items = vault.list().filter((item) => item.type === CipherType.Identity && !item.reprompt);
  }
  return {
    locked: false,
    items: items.slice(0, 8).map((item) => ({
      id: item.id,
      type: item.type,
      name: item.name,
      subtitle: item.subtitle,
    })),
  };
}

async function handleInlineFill(id, kind, pageUrl) {
  const ctx = await unlockedContext();
  if (!ctx) return { ok: false, reason: 'locked' };
  const { store, vault, settings } = ctx;
  const item = vault.get(id);
  if (!item || item.reprompt) return { ok: false, reason: 'denied' };

  if (kind === 'login') {
    const allowed = vault
      .matching(pageUrl, { defaultMatch: settings.defaultUriMatch })
      .some((m) => m.id === id && safeInlineLogin(m, pageUrl, settings.defaultUriMatch));
    if (!allowed) return { ok: false, reason: 'origin' };
    const secret = item.hasTotp ? await vault.reveal(id, 'totp') : null;
    const data = {
      username: item.username,
      password: await vault.reveal(id, 'password'),
      totp: secret ? (await totp(secret)).code : null,
    };
    await store.touch();
    return { ok: true, kind: 'login', data };
  }

  if (kind === 'card') {
    if (item.type !== CipherType.Card || !pageUrl.startsWith('https:')) return { ok: false, reason: 'denied' };
    const detail = await vault.detail(id);
    if (!detail?.card) return { ok: false, reason: 'missing' };
    await store.touch();
    return { ok: true, kind: 'card', data: detail.card };
  }

  if (kind === 'identity') {
    if (item.type !== CipherType.Identity) return { ok: false, reason: 'denied' };
    const detail = await vault.detail(id);
    if (!detail?.identity) return { ok: false, reason: 'missing' };
    await store.touch();
    return { ok: true, kind: 'identity', data: detail.identity };
  }

  return { ok: false, reason: 'unsupported' };
}

async function fillFromShortcut() {
  const tab = await activeTab();
  if (!tab?.url || !/^https?:/.test(tab.url)) return;
  const ctx = await unlockedContext();
  if (!ctx) {
    await chrome.action.setBadgeText({ text: '!', tabId: tab.id });
    await chrome.action.setTitle({ title: chrome.i18n.getMessage('shortcutLocked'), tabId: tab.id });
    return;
  }
  const { store, vault, settings } = ctx;
  const matches = vault
    .matching(tab.url, { defaultMatch: settings.defaultUriMatch })
    .filter((item) => item.type === CipherType.Login && !item.reprompt);
  if (matches.length === 0) return;
  const item = [...matches].sort((a, b) => (b.revisionDate ?? '').localeCompare(a.revisionDate ?? ''))[0];
  const secret = item.hasTotp ? await vault.reveal(item.id, 'totp') : null;
  await sendFill(tab, {
    username: item.username,
    password: await vault.reveal(item.id, 'password'),
    totp: secret ? (await totp(secret)).code : null,
  });
  await store.touch();
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'session') return;
  if (SESSION_KEYS.meta in changes || Object.keys(changes).some((k) => k.startsWith(SESSION_KEYS.chunkPrefix))) {
    invalidateVaultCache();
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== 'object') return;
  if (sender?.id !== chrome.runtime.id) return;
  if (sender.frameId !== 0) return;
  const pageUrl = sender.tab?.url;
  if (!pageUrl || !/^https?:/.test(pageUrl)) return;

  if (message.type === MESSAGE.inlineQuery && typeof message.kind === 'string') {
    handleInlineQuery(message.kind, pageUrl)
      .then(sendResponse)
      .catch(() => sendResponse({ locked: false, items: [] }));
    return true;
  }
  if (message.type === MESSAGE.inlineFill && typeof message.id === 'string' && typeof message.kind === 'string') {
    handleInlineFill(message.id, message.kind, pageUrl)
      .then(sendResponse)
      .catch(() => sendResponse({ ok: false, reason: 'error' }));
    return true;
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_AUTO_LOCK) checkAutoLock();
});

chrome.commands.onCommand.addListener((command) => {
  if (command === 'fill-login') fillFromShortcut();
  if (command === 'lock-vault') {
    invalidateVaultCache();
    lockNow();
  }
});

chrome.runtime.onStartup.addListener(() => {
  invalidateVaultCache();
  sessionStore().clear();
});
