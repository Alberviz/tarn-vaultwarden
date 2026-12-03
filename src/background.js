import { loadSettings } from './lib/settings.js';
import { openVault, accessToken } from './lib/session.js';
import { totp } from './lib/totp.js';
import { activeTab, ALARM_AUTO_LOCK, createClient, isAutoLockDue, lockNow, sendFill, sessionStore } from './lib/runtime.js';
import { CipherType } from './lib/vault.js';

async function checkAutoLock() {
  const store = sessionStore();
  const meta = await store.meta();
  if (!meta) {
    await chrome.alarms.clear(ALARM_AUTO_LOCK);
    return;
  }
  const settings = await loadSettings();
  if (isAutoLockDue(meta, settings)) await lockNow(store);
}

async function vaultFromSession(store, meta, settings) {
  let sync = await store.cachedSync(meta);
  if (!sync) {
    const client = createClient(settings);
    sync = await client.sync(await accessToken(client, store, meta));
  }
  return openVault(meta, sync);
}

async function fillFromShortcut() {
  const tab = await activeTab();
  if (!tab?.url || !/^https?:/.test(tab.url)) return;
  const store = sessionStore();
  const meta = await store.meta();
  const settings = await loadSettings();
  if (!meta || isAutoLockDue(meta, settings)) {
    if (meta) await lockNow(store);
    await chrome.action.setBadgeText({ text: '!', tabId: tab.id });
    await chrome.action.setTitle({ title: chrome.i18n.getMessage('shortcutLocked'), tabId: tab.id });
    return;
  }
  const vault = await vaultFromSession(store, meta, settings);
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

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_AUTO_LOCK) checkAutoLock();
});

chrome.commands.onCommand.addListener((command) => {
  if (command === 'fill-login') fillFromShortcut();
  if (command === 'lock-vault') lockNow();
});

chrome.runtime.onStartup.addListener(() => {
  sessionStore().clear();
});
