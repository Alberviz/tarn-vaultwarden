import { ApiError, BitwardenClient, DEVICE_TYPE_CHROME_EXTENSION, serverOrigins } from './api.js';
import { SessionStore } from './session.js';

export const MESSAGE = Object.freeze({
  fill: 'tvw:fill',
  probe: 'tvw:probe',
  locked: 'tvw:locked',
  unlocked: 'tvw:unlocked',
  inlineQuery: 'tvw:inline-query',
  inlineFill: 'tvw:inline-fill',
});

export const ALARM_AUTO_LOCK = 'auto-lock';
export const LAUNCH_KEY = 'launch';

export function extensionVersion() {
  return chrome.runtime.getManifest().version;
}

export function createClient(settings) {
  return new BitwardenClient({
    serverUrl: settings.serverUrl,
    clientVersion: extensionVersion(),
    device: { type: DEVICE_TYPE_CHROME_EXTENSION, identifier: settings.deviceId, name: 'Tarn' },
  });
}

export async function ensureServerAccess(serverUrl) {
  const permissions = globalThis.chrome?.permissions;
  if (typeof permissions?.contains !== 'function' || typeof permissions?.request !== 'function') return;
  const origins = serverOrigins(serverUrl);
  if (await permissions.contains({ origins })) return;
  if (!(await permissions.request({ origins }))) {
    throw new ApiError('Tarn did not allow access to the server', { code: 'server-access' });
  }
}

export function sessionStore() {
  return new SessionStore(chrome.storage.session);
}

export async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab ?? null;
}

export async function scheduleAutoLock() {
  await chrome.alarms.create(ALARM_AUTO_LOCK, { periodInMinutes: 1 });
}

export async function lockNow(store = sessionStore()) {
  await store.clear();
  await chrome.alarms.clear(ALARM_AUTO_LOCK);
  try {
    await chrome.runtime.sendMessage({ type: MESSAGE.locked });
  } catch {
    return;
  }
}

export function isAutoLockDue(meta, settings, now = Date.now()) {
  if (!meta) return false;
  if (settings.autoLockMinutes === 0) return false;
  return now - meta.lastUsedAt >= settings.autoLockMinutes * 60 * 1000;
}

export async function sendFill(tab, payload) {
  const expectedOrigin = new URL(tab.url).origin;
  return chrome.tabs.sendMessage(tab.id, { type: MESSAGE.fill, expectedOrigin, ...payload }, { frameId: 0 });
}

export function argon2idInWorker(params) {
  const worker = new Worker(new URL('./argon2-worker.js', import.meta.url), { type: 'module' });
  return new Promise((resolve, reject) => {
    worker.onmessage = ({ data }) => (data.error ? reject(new Error(data.error)) : resolve(data.hash));
    worker.onerror = (event) => reject(new Error(event.message || 'Argon2id worker failed'));
    worker.postMessage(params);
  }).finally(() => worker.terminate());
}
