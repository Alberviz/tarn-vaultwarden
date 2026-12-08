import { UriMatch } from './domain.js';
import { GENERATOR_DEFAULTS, sanitizeGeneratorOptions } from './generator.js';

export const AUTO_LOCK_CHOICES = Object.freeze([1, 5, 15, 30, 60, 240, 0]);
export const CLIPBOARD_CHOICES = Object.freeze([10, 20, 30, 60, 120, 0]);

export const DEFAULTS = Object.freeze({
  serverUrl: '',
  email: '',
  deviceId: '',
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
  defaultUriMatch: UriMatch.Domain,
  rememberTwoFactor: false,
  twoFactorRemember: null,
  generator: GENERATOR_DEFAULTS,
});

const SETTINGS_KEY = 'settings';

function sanitize(raw) {
  const value = { ...DEFAULTS, ...(raw && typeof raw === 'object' ? raw : {}) };
  if (!AUTO_LOCK_CHOICES.includes(value.autoLockMinutes)) value.autoLockMinutes = DEFAULTS.autoLockMinutes;
  if (!CLIPBOARD_CHOICES.includes(value.clipboardClearSeconds)) value.clipboardClearSeconds = DEFAULTS.clipboardClearSeconds;
  if (![UriMatch.Domain, UriMatch.Host, UriMatch.StartsWith, UriMatch.Exact].includes(value.defaultUriMatch)) {
    value.defaultUriMatch = DEFAULTS.defaultUriMatch;
  }
  value.rememberTwoFactor = Boolean(value.rememberTwoFactor);
  if (!value.rememberTwoFactor) value.twoFactorRemember = null;
  value.generator = sanitizeGeneratorOptions(value.generator);
  return value;
}

export async function loadSettings(area = chrome.storage.local) {
  const { [SETTINGS_KEY]: stored } = await area.get(SETTINGS_KEY);
  const settings = sanitize(stored);
  if (!settings.deviceId) {
    settings.deviceId = crypto.randomUUID();
    await area.set({ [SETTINGS_KEY]: settings });
  }
  return settings;
}

export async function saveSettings(patch, area = chrome.storage.local) {
  const current = await loadSettings(area);
  const next = sanitize({ ...current, ...patch });
  await area.set({ [SETTINGS_KEY]: next });
  return next;
}

export async function forgetAccount(area = chrome.storage.local) {
  const { deviceId } = await loadSettings(area);
  await area.set({ [SETTINGS_KEY]: { ...DEFAULTS, deviceId } });
}
