import { ApiError } from '../lib/api.js';
import { displayHost, UriMatch } from '../lib/domain.js';
import { AUTO_LOCK_CHOICES, CLIPBOARD_CHOICES, forgetAccount, loadSettings, saveSettings } from '../lib/settings.js';
import { createClient, ensureServerAccess, extensionVersion, lockNow, sessionStore } from '../lib/runtime.js';
import { animate, EASE_OUT, h } from '../ui/dom.js';
import { localize, t } from '../ui/i18n.js';

const TROUBLESHOOTING = 'https://github.com/Alberviz/tarn-vaultwarden/blob/main/docs/troubleshooting.md';
const $ = (id) => document.getElementById(id);
let settings;

function minutes(value) {
  if (value === 0) return t('lockOnRestart');
  if (value < 60) return t('minutesCount', [String(value)]);
  return t('hoursCount', [String(value / 60)]);
}

function seconds(value) {
  if (value === 0) return t('clipboardNever');
  return value < 60 ? t('secondsCount', [String(value)]) : t('minutesCount', [String(value / 60)]);
}

function fillSelect(select, choices, label, current) {
  select.replaceChildren(...choices.map((value) => h('option', { value: String(value), selected: value === current }, label(value))));
}

function toast(text) {
  const el = $('toast');
  el.textContent = text;
  el.hidden = false;
  animate(
    el,
    [
      { opacity: 0, transform: 'translate(-50%, 8px)' },
      { opacity: 1, transform: 'translate(-50%, 0)' },
    ],
    { duration: 220, easing: EASE_OUT },
  );
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (el.hidden = true), 1800);
}

async function renderAccount() {
  const meta = await sessionStore().meta();
  $('server-value').textContent = settings.serverUrl || t('notConnected');
  $('email-value').textContent = settings.email || '—';
  const badge = $('lock-state');
  badge.textContent = meta ? t('stateUnlocked') : t('stateLocked');
  badge.classList.toggle('open', Boolean(meta));
  $('test-connection').disabled = !settings.serverUrl;
  $('sign-out').disabled = !settings.serverUrl;
}

async function testConnection() {
  const result = $('connection-result');
  const button = $('test-connection');
  button.disabled = true;
  result.hidden = true;
  try {
    await ensureServerAccess(settings.serverUrl);
    const ok = await createClient(settings).alive();
    if (!ok) throw new ApiError('alive', { code: 'alive' });
    result.className = 'result';
    result.replaceChildren(t('connectionOk', [displayHost(settings.serverUrl)]));
  } catch (error) {
    result.className = 'result error';
    result.replaceChildren(
      error.code === 'network'
        ? t('errorNetwork', [displayHost(settings.serverUrl)])
        : error.code === 'server-access'
          ? t('errorServerAccess', [displayHost(settings.serverUrl)])
          : t('connectionFailed'),
      ' ',
      h('a', { href: TROUBLESHOOTING, target: '_blank', rel: 'noreferrer' }, t('errorNetworkLink')),
    );
  } finally {
    result.hidden = false;
    button.disabled = false;
  }
}

async function renderShortcuts() {
  const list = $('shortcuts');
  const commands = await chrome.commands.getAll().catch(() => []);
  const rows = commands.filter((c) => c.shortcut);
  if (!rows.length) {
    list.replaceChildren(h('dd', {}, t('shortcutsNone')));
    return;
  }
  list.replaceChildren(
    ...rows.flatMap((c) => [
      h('dt', {}, c.name === '_execute_action' ? t('commandOpen') : c.description),
      h(
        'dd',
        {},
        c.shortcut.split('+').flatMap((k, i) => [i ? '+' : '', h('kbd', {}, k)]),
      ),
    ]),
  );
}

async function start() {
  localize();
  settings = await loadSettings();
  $('version').textContent = t('versionLabel', [extensionVersion()]);
  fillSelect($('auto-lock'), AUTO_LOCK_CHOICES, minutes, settings.autoLockMinutes);
  fillSelect($('clipboard'), CLIPBOARD_CHOICES, seconds, settings.clipboardClearSeconds);
  fillSelect(
    $('uri-match'),
    [UriMatch.Domain, UriMatch.Host, UriMatch.StartsWith, UriMatch.Exact],
    (v) => t(`uriMatch${v}`),
    settings.defaultUriMatch,
  );
  $('remember-2fa').checked = settings.rememberTwoFactor;
  await renderAccount();
  await renderShortcuts();

  const persist = async (patch) => {
    settings = await saveSettings(patch);
    toast(t('toastSaved'));
  };
  $('auto-lock').addEventListener('change', (e) => persist({ autoLockMinutes: Number(e.target.value) }));
  $('clipboard').addEventListener('change', (e) => persist({ clipboardClearSeconds: Number(e.target.value) }));
  $('uri-match').addEventListener('change', (e) => persist({ defaultUriMatch: Number(e.target.value) }));
  $('remember-2fa').addEventListener('change', (e) => persist({ rememberTwoFactor: e.target.checked }));
  $('test-connection').addEventListener('click', testConnection);
  $('sign-out').addEventListener('click', async () => {
    await lockNow();
    await forgetAccount();
    settings = await loadSettings();
    await renderAccount();
    toast(t('toastSignedOut'));
  });
  chrome.storage.onChanged.addListener(() => renderAccount());
}

start();
