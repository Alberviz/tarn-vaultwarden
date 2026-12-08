import { ApiError, TwoFactorProvider, normalizeServerUrl } from '../lib/api.js';
import { buildNewCipher, buildUpdatedCipher, decryptCipherForEdit } from '../lib/cipher.js';
import { CryptoError, normalizeEmail } from '../lib/crypto.js';
import { fromBase64, wipe } from '../lib/encoding.js';
import { UriMatch, displayHost, isInsecureFill } from '../lib/domain.js';
import { classifyChar, estimateEntropy, generateSecret, PASS_SEPARATORS, sanitizeGeneratorOptions } from '../lib/generator.js';
import { logIn, openVault, verifyMasterPassword, withAuth } from '../lib/session.js';
import { AUTO_LOCK_CHOICES, CLIPBOARD_CHOICES, forgetAccount, loadSettings, saveSettings } from '../lib/settings.js';
import { totp } from '../lib/totp.js';
import { CipherType, PERSONAL_VAULT } from '../lib/vault.js';
import {
  activeTab,
  argon2idInWorker,
  createClient,
  isAutoLockDue,
  lockNow,
  MESSAGE,
  scheduleAutoLock,
  sendFill,
  sessionStore,
} from '../lib/runtime.js';
import { animate, clear, EASE_OUT, h, reducedMotion } from '../ui/dom.js';
import { t } from '../ui/i18n.js';
import { brandMark, icon } from '../ui/icons.js';

const PAGE_SIZE = 120;
const TROUBLESHOOTING = 'https://github.com/Alberviz/tarn-vaultwarden/blob/main/docs/troubleshooting.md';
const MONOGRAM = ['#ff453a', '#ff9f0a', '#d9a400', '#30b158', '#2fb5cc', '#0a84ff', '#5e5ce6', '#bf5af2', '#ff375f', '#8e8e93'];

const app = document.getElementById('app');
const tabbarEl = document.getElementById('tabbar');
const toastEl = document.getElementById('toast');
const store = sessionStore();

const TABS = [
  { id: 'vault', icon: 'vault', label: () => t('tabVault') },
  { id: 'generator', icon: 'dice', label: () => t('tabGenerator') },
  { id: 'settings', icon: 'settings', label: () => t('actionSettings') },
];

const EMPTY_FILTERS = Object.freeze({
  type: null,
  folderId: undefined,
  organizationId: null,
  collectionId: null,
});

const state = {
  settings: null,
  meta: null,
  vault: null,
  tab: null,
  activeTabName: 'vault',
  insecureConfirmed: null,
  query: '',
  filters: { ...EMPTY_FILTERS },
  filtersOpen: false,
  limit: PAGE_SIZE,
  selected: -1,
  challenge: null,
  reprompted: new Set(),
};

function hasActiveFilters() {
  const { type, folderId, organizationId, collectionId } = state.filters;
  return type !== null || folderId !== undefined || organizationId !== null || collectionId !== null;
}

function resetVaultViewState() {
  state.query = '';
  state.filters = { ...EMPTY_FILTERS };
  state.filtersOpen = false;
  state.limit = PAGE_SIZE;
  state.selected = -1;
}

let ticker = null;
let toastTimer = null;
let clipboardTimer = null;

function ensureTabbar() {
  if (tabbarEl.childElementCount) return;
  const indicator = h('span', { class: 'tabbar-indicator', 'aria-hidden': 'true' });
  tabbarEl.replaceChildren(
    indicator,
    ...TABS.map((item) =>
      h(
        'button',
        {
          type: 'button',
          role: 'tab',
          'data-tab': item.id,
          'aria-selected': 'false',
          onclick: () => switchTab(item.id),
        },
        icon(item.icon, { size: 18 }),
        h('span', {}, item.label()),
      ),
    ),
  );
  tabbarEl.setAttribute('role', 'tablist');
}

function syncTabbar(tab) {
  if (!tab) {
    tabbarEl.hidden = true;
    return;
  }
  ensureTabbar();
  tabbarEl.hidden = false;
  const index = Math.max(
    0,
    TABS.findIndex((item) => item.id === tab),
  );
  const indicator = tabbarEl.querySelector('.tabbar-indicator');
  if (indicator) indicator.style.transform = `translateX(${index * 100}%)`;
  for (const btn of tabbarEl.querySelectorAll('button[data-tab]')) {
    btn.setAttribute('aria-selected', String(btn.dataset.tab === tab));
  }
}

function switchTab(next) {
  if (!state.vault || next === state.activeTabName) return;
  const prevIndex = TABS.findIndex((item) => item.id === state.activeTabName);
  const nextIndex = TABS.findIndex((item) => item.id === next);
  const from = nextIndex > prevIndex ? 'right' : 'left';
  state.activeTabName = next;
  if (next === 'vault') return renderVault({ from });
  if (next === 'generator') return renderGenerator({ from });
  return renderPopupSettings({ from });
}

function setView(node, { from = null, tab = null } = {}) {
  clearInterval(ticker);
  ticker = null;
  syncTabbar(tab);
  if (tab) state.activeTabName = tab;
  const previous = app.firstElementChild;
  clear(app).append(node);
  if (from === 'right') {
    animate(
      node,
      [
        { transform: 'translateX(24px)', opacity: 0 },
        { transform: 'none', opacity: 1 },
      ],
      { duration: 240, easing: EASE_OUT },
    );
  } else if (from === 'left') {
    animate(
      node,
      [
        { transform: 'translateX(-24px)', opacity: 0 },
        { transform: 'none', opacity: 1 },
      ],
      { duration: 240, easing: EASE_OUT },
    );
  } else if (previous) animate(node, [{ opacity: 0 }, { opacity: 1 }], { duration: 180, easing: EASE_OUT });
}

function setLocked(locked) {
  if (locked) document.body.dataset.locked = '';
  else delete document.body.dataset.locked;
}

function monogram(item) {
  const glyph = {
    [CipherType.Card]: 'card',
    [CipherType.SecureNote]: 'note',
    [CipherType.Identity]: 'identity',
    [CipherType.SshKey]: 'terminal',
  }[item.type];
  const seed = [...(item.hosts[0] ?? item.name)].reduce((sum, c) => (sum * 31 + c.codePointAt(0)) >>> 0, 7);
  const color = MONOGRAM[seed % MONOGRAM.length];
  const letter = [...(item.name.trim() || '?')][0].toUpperCase();
  return h(
    'span',
    { class: 'monogram', style: `background: linear-gradient(160deg, color-mix(in srgb, ${color} 88%, #fff), ${color})` },
    glyph ? icon(glyph, { size: 17 }) : letter,
  );
}

function crystal() {
  const svg = icon('sync', { size: 14, className: 'crystal' });
  svg.innerHTML = '<path d="M12 3v18M4.2 7.5l15.6 9M4.2 16.5l15.6-9"/>';
  return svg;
}

function message(text, { kind = 'error', link = null } = {}) {
  return h(
    'div',
    { class: `message ${kind === 'info' ? 'info' : ''}`, role: kind === 'info' ? 'status' : 'alert' },
    icon(kind === 'info' ? 'shield' : 'alert', { size: 16 }),
    h('span', {}, text, link && [' ', h('a', { href: link.href, target: '_blank', rel: 'noreferrer' }, link.label)]),
  );
}

function describeError(error) {
  if (error instanceof ApiError) {
    switch (error.code) {
      case 'network':
        return {
          text: t('errorNetwork', [displayHost(state.settings.serverUrl) ?? '']),
          link: { href: TROUBLESHOOTING, label: t('errorNetworkLink') },
        };
      case 'credentials':
        return { text: t('errorCredentials') };
      case 'two-factor-invalid':
        return { text: t('errorTwoFactorInvalid') };
      case 'server-missing':
      case 'server-invalid':
        return { text: t('errorServerUrl') };
      default:
        return { text: error.message };
    }
  }
  if (error instanceof CryptoError) {
    if (error.code === 'wrong-password') return { text: t('errorCredentials') };
    if (error.code === 'kdf-unsupported') return { text: t('errorKdfUnsupported') };
    return { text: t('errorCrypto') };
  }
  return { text: t('errorUnexpected') };
}

function passwordInput({ id, placeholder, autocomplete = 'current-password' }) {
  const input = h('input', { id, class: 'input', type: 'password', placeholder, autocomplete, spellcheck: 'false', required: true });
  const toggle = h(
    'button',
    { type: 'button', class: 'icon-btn', title: t('actionShow'), 'aria-label': t('actionShow') },
    icon('eye', { size: 17 }),
  );
  toggle.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.replaceChildren(icon(show ? 'eyeOff' : 'eye', { size: 17 }));
    toggle.title = t(show ? 'actionHide' : 'actionShow');
    input.focus();
  });
  return { input, wrap: h('div', { class: 'password-wrap' }, input, toggle) };
}

function gate({ title, sub, body, foot }) {
  const mark = h('div', { class: 'gate-mark' }, brandMark(56));
  const view = h(
    'section',
    { class: 'view gate' },
    h('header', { class: 'gate-head' }, mark, h('h1', {}, title), sub && h('p', { class: 'gate-sub' }, sub)),
    body,
    foot && h('footer', { class: 'gate-foot' }, foot),
  );
  return { view, mark };
}

function busyForm(form, mark, button, status) {
  const controls = [...form.querySelectorAll('input, button, select')];
  return {
    start(text) {
      controls.forEach((c) => (c.disabled = true));
      mark.classList.add('busy');
      status.replaceChildren(crystal(), h('span', {}, text));
    },
    step(text) {
      status.replaceChildren(crystal(), h('span', {}, text));
    },
    stop() {
      controls.forEach((c) => (c.disabled = false));
      mark.classList.remove('busy');
      status.replaceChildren();
    },
    fail(error, focus) {
      this.stop();
      const { text, link } = describeError(error);
      form.querySelector('.message')?.remove();
      form.insertBefore(message(text, { link }), button);
      if (focus) {
        focus.setAttribute('aria-invalid', 'true');
        focus.focus();
        focus.select?.();
        focus.addEventListener('input', () => focus.removeAttribute('aria-invalid'), { once: true });
      }
      form.classList.remove('shake');
      void form.offsetWidth;
      form.classList.add('shake');
    },
  };
}

function renderConnect() {
  setLocked(true);
  const server = h('input', {
    id: 'server',
    class: 'input',
    type: 'url',
    inputmode: 'url',
    placeholder: 'https://vault.example.com',
    autocomplete: 'url',
    spellcheck: 'false',
    required: true,
    value: state.settings.serverUrl || '',
  });
  const email = h('input', {
    id: 'email',
    class: 'input',
    type: 'email',
    placeholder: t('fieldEmailPlaceholder'),
    autocomplete: 'username',
    spellcheck: 'false',
    required: true,
    value: state.settings.email || '',
  });
  const { input: password, wrap } = passwordInput({ id: 'password', placeholder: '' });
  const button = h('button', { class: 'btn btn-primary', type: 'submit' }, t('actionLogIn'));
  const status = h('div', { class: 'status', 'aria-live': 'polite' });
  const form = h(
    'form',
    { class: 'gate-form', novalidate: true },
    h('label', { class: 'field' }, h('span', { class: 'field-label' }, t('fieldServer')), server),
    h('label', { class: 'field' }, h('span', { class: 'field-label' }, t('fieldEmail')), email),
    h('label', { class: 'field' }, h('span', { class: 'field-label' }, t('fieldMasterPassword')), wrap),
    button,
    status,
  );
  const { view, mark } = gate({ title: t('connectTitle'), sub: t('connectSubtitle'), body: form });
  const busy = busyForm(form, mark, button, status);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    let serverUrl;
    try {
      serverUrl = normalizeServerUrl(server.value);
    } catch (error) {
      return busy.fail(error, server);
    }
    if (!email.value.includes('@')) return busy.fail(new ApiError(t('errorEmail'), { code: 'email' }), email);
    if (!password.value) return busy.fail(new CryptoError('', 'wrong-password'), password);
    state.settings = await saveSettings({ serverUrl, email: normalizeEmail(email.value), twoFactorRemember: null });
    await unlock(password, busy);
  });
  setView(view);
  (state.settings.serverUrl ? (state.settings.email ? password : email) : server).focus();
}

function renderUnlock(notice = null) {
  setLocked(true);
  const { input: password, wrap } = passwordInput({ id: 'password', placeholder: t('fieldMasterPassword') });
  const button = h('button', { class: 'btn btn-primary', type: 'submit' }, t('actionUnlock'));
  const status = h('div', { class: 'status', 'aria-live': 'polite' });
  const form = h(
    'form',
    { class: 'gate-form', novalidate: true },
    h('label', { class: 'field' }, h('span', { class: 'sr-only' }, t('fieldMasterPassword')), wrap),
    notice && message(notice, { kind: 'info' }),
    button,
    status,
  );
  const host = displayHost(state.settings.serverUrl);
  const { view, mark } = gate({
    title: t('unlockTitle'),
    sub: h('span', {}, h('strong', {}, state.settings.email), ` · ${host}`),
    body: form,
    foot: h(
      'button',
      { class: 'btn btn-link', type: 'button', onclick: switchAccount },
      icon('logout', { size: 15 }),
      t('actionSwitchAccount'),
    ),
  });
  const busy = busyForm(form, mark, button, status);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!password.value) return busy.fail(new CryptoError('', 'wrong-password'), password);
    await unlock(password, busy);
  });
  setView(view);
  password.focus();
}

async function switchAccount() {
  await lockNow(store);
  await forgetAccount();
  state.settings = await loadSettings();
  resetVaultViewState();
  renderConnect();
}

async function unlock(passwordInputEl, busy, twoFactor = undefined) {
  const client = createClient(state.settings);
  const password = passwordInputEl.value;
  const remembered =
    twoFactor === undefined && state.settings.twoFactorRemember
      ? { provider: TwoFactorProvider.Remember, token: state.settings.twoFactorRemember, remember: false }
      : (twoFactor ?? null);
  busy.start(t('stepDeriving'));
  try {
    const session = await logIn(client, { email: state.settings.email, password, twoFactor: remembered, argon2id: argon2idInWorker });
    passwordInputEl.value = '';
    await finishLogin(client, session, busy);
  } catch (error) {
    if (error instanceof ApiError && error.code === 'two-factor-required') {
      passwordInputEl.value = '';
      if (remembered) state.settings = await saveSettings({ twoFactorRemember: null });
      state.challenge = { prepared: error.prepared, providers: error.details.providers, info: error.details.info };
      busy.stop();
      return renderTwoFactor();
    }
    if (error instanceof ApiError && error.code === 'new-device-otp') {
      passwordInputEl.value = '';
      state.challenge = { prepared: error.prepared, providers: ['device'], info: {} };
      busy.stop();
      return renderTwoFactor();
    }
    busy.fail(error, passwordInputEl);
  }
}

async function finishLogin(client, session, busy) {
  try {
    if (session.rememberToken && state.settings.rememberTwoFactor) {
      state.settings = await saveSettings({ twoFactorRemember: session.rememberToken });
    }
    busy.step(t('stepSyncing'));
    const sync = await client.sync(session.tokens.accessToken);
    busy.step(t('stepDecrypting'));
    await store.save({ ...session, serverUrl: state.settings.serverUrl, email: state.settings.email, sync });
    state.meta = await store.meta();
    state.vault = await openVault(state.meta, sync);
    await scheduleAutoLock();
  } finally {
    wipe(session.userKeyBytes);
  }
  state.challenge = null;
  await thaw();
}

async function thaw() {
  document.body.classList.add('thawing');
  const gateView = app.firstElementChild;
  const mark = gateView?.querySelector('.gate-mark img');
  if (mark) {
    animate(
      mark,
      [
        { transform: 'none' },
        { transform: 'scale(1.08) rotate(-6deg)', filter: 'brightness(1.3)' },
        { transform: 'scale(0.6)', opacity: 0 },
      ],
      { duration: 520, easing: EASE_OUT },
    );
  }
  if (gateView) {
    await animate(
      gateView,
      [
        { opacity: 1, transform: 'none' },
        { opacity: 0, transform: 'scale(0.98)' },
      ],
      { duration: 420, delay: 160, easing: EASE_OUT },
    );
  }
  setLocked(false);
  await renderVault({ entrance: true });
  setTimeout(() => document.body.classList.remove('thawing'), 800);
}

function renderTwoFactor() {
  setLocked(true);
  const { providers } = state.challenge;
  const supported = providers.filter(
    (p) => p === 'device' || [TwoFactorProvider.Authenticator, TwoFactorProvider.Email, TwoFactorProvider.YubiKey].includes(p),
  );
  let provider = supported[0];
  const code = h('input', {
    id: 'code',
    class: 'input otp-input',
    inputmode: 'numeric',
    autocomplete: 'one-time-code',
    spellcheck: 'false',
    maxlength: '64',
    placeholder: '••••••',
    required: true,
  });
  const remember = h('input', { type: 'checkbox', checked: state.settings.rememberTwoFactor });
  const button = h('button', { class: 'btn btn-primary', type: 'submit' }, t('actionContinue'));
  const status = h('div', { class: 'status', 'aria-live': 'polite' });
  const hint = h('p', { class: 'gate-sub' });
  const sendButton = h('button', { class: 'btn btn-quiet', type: 'button' }, t('actionSendCode'));
  const labels = {
    device: 'twoFactorDevice',
    [TwoFactorProvider.Authenticator]: 'twoFactorAuthenticator',
    [TwoFactorProvider.Email]: 'twoFactorEmail',
    [TwoFactorProvider.YubiKey]: 'twoFactorYubiKey',
  };
  const switcher =
    supported.length > 1
      ? h(
          'div',
          { class: 'segmented', role: 'group' },
          supported.map((p) =>
            h('button', { type: 'button', 'aria-pressed': String(p === provider), onclick: () => choose(p) }, t(`${labels[p]}Short`)),
          ),
        )
      : null;
  const choose = (next) => {
    provider = next;
    switcher?.querySelectorAll('button').forEach((b, i) => b.setAttribute('aria-pressed', String(supported[i] === next)));
    hint.textContent = t(`${labels[next]}Hint`);
    sendButton.hidden = next !== TwoFactorProvider.Email;
    code.inputMode = next === TwoFactorProvider.YubiKey ? 'text' : 'numeric';
    code.value = '';
    code.focus();
  };
  const form = h(
    'form',
    { class: 'gate-form', novalidate: true },
    switcher,
    hint,
    code,
    sendButton,
    provider !== 'device' && h('label', { class: 'check' }, remember, t('twoFactorRemember')),
    button,
    status,
  );
  if (!supported.length) {
    form.replaceChildren(
      message(t('twoFactorUnsupported')),
      h('button', { class: 'btn btn-quiet', type: 'button', onclick: () => renderUnlock() }, t('actionBack')),
    );
  }
  const { view, mark } = gate({
    title: t('twoFactorTitle'),
    body: form,
    foot: h(
      'button',
      {
        class: 'btn btn-link',
        type: 'button',
        onclick: () => {
          state.challenge = null;
          renderUnlock();
        },
      },
      icon('back', { size: 15 }),
      t('actionCancel'),
    ),
  });
  const busy = busyForm(form, mark, button, status);
  sendButton.addEventListener('click', async () => {
    busy.start(t('stepSendingCode'));
    try {
      await createClient(state.settings).sendEmailCode({
        email: state.settings.email,
        passwordHash: state.challenge.prepared.passwordHash,
      });
      busy.stop();
      form.querySelector('.message')?.remove();
      form.insertBefore(message(t('twoFactorEmailSent'), { kind: 'info' }), button);
      code.focus();
    } catch (error) {
      busy.fail(error);
    }
  });
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const value = code.value.replace(/\s+/g, '');
    if (!value) return busy.fail(new ApiError(t('errorTwoFactorInvalid'), { code: 'two-factor-invalid' }), code);
    const client = createClient(state.settings);
    busy.start(t('stepSigningIn'));
    try {
      if (remember.checked !== state.settings.rememberTwoFactor) {
        state.settings = await saveSettings({ rememberTwoFactor: remember.checked });
      }
      const options =
        provider === 'device' ? { newDeviceOtp: value } : { twoFactor: { provider, token: value, remember: remember.checked } };
      const session = await logIn(client, { email: state.settings.email, prepared: state.challenge.prepared, ...options });
      await finishLogin(client, session, busy);
    } catch (error) {
      busy.fail(error, code);
    }
  });
  setView(view, { from: 'right' });
  if (supported.length) choose(provider);
}

function sortedMatches() {
  if (!state.vault || !state.tab?.url) return [];
  return state.vault.matching(state.tab.url, { defaultMatch: state.settings.defaultUriMatch });
}

function itemRow(item, { match = false } = {}) {
  const actions = h('div', { class: 'item-actions' });
  if (item.type === CipherType.Login) {
    if (item.username) actions.append(quickCopy(item, 'username', 'user', t('actionCopyUsername'), t('fieldUsername')));
    if (item.hasPassword) actions.append(quickCopy(item, 'password', 'key', t('actionCopyPassword'), t('fieldPassword')));
    if (item.hasTotp) actions.append(quickCopy(item, 'totp', 'clock', t('actionCopyTotp'), t('fieldTotp')));
    if (match) {
      actions.append(
        h(
          'button',
          {
            class: 'fill-btn',
            type: 'button',
            onclick: (e) => {
              e.stopPropagation();
              fill(item);
            },
          },
          t('actionFill'),
        ),
      );
    }
  }
  const row = h(
    'div',
    { class: `item ${match ? 'match' : ''}`, role: 'option', dataset: { id: item.id } },
    h(
      'div',
      {
        class: 'item-main',
        tabindex: '0',
        onclick: () => renderDetail(item.id),
        onkeydown: (e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            match ? fill(item) : renderDetail(item.id);
          }
        },
      },
      monogram(item),
      h(
        'div',
        { class: 'item-text' },
        h(
          'span',
          { class: 'item-name' },
          h('span', { class: 'item-title' }, item.name || t('untitled')),
          item.organizationId !== null &&
            h('span', { class: 'item-org', title: item.organization || t('fieldOrganization') }, icon('org', { size: 12 })),
          item.favorite && icon('star', { size: 12, className: 'item-star' }),
        ),
        h('span', { class: 'item-sub' }, item.subtitle ?? item.hosts[0] ?? typeLabel(item.type)),
      ),
    ),
    actions,
  );
  return row;
}

function typeLabel(type) {
  return t(
    {
      [CipherType.Login]: 'typeLogin',
      [CipherType.Card]: 'typeCard',
      [CipherType.Identity]: 'typeIdentity',
      [CipherType.SecureNote]: 'typeNote',
      [CipherType.SshKey]: 'typeSshKey',
    }[type] ?? 'typeLogin',
  );
}

function quickCopy(item, field, glyph, label, fieldLabel) {
  return h(
    'button',
    {
      class: 'icon-btn',
      type: 'button',
      title: label,
      'aria-label': label,
      onclick: async (e) => {
        e.stopPropagation();
        if (!(await allowSecret(item, field))) return;
        let value = field === 'username' ? item.username : await state.vault.reveal(item.id, field);
        if (field === 'totp' && value) value = (await totp(value)).code;
        await copy(value, fieldLabel, e.currentTarget);
      },
    },
    icon(glyph, { size: 16 }),
  );
}

async function allowSecret(item, field) {
  if (!item.reprompt || field === 'username' || state.reprompted.has(item.id)) return true;
  const ok = await askMasterPassword(item);
  if (ok) state.reprompted.add(item.id);
  return ok;
}

function askMasterPassword(item) {
  return new Promise((resolve) => {
    const { input, wrap } = passwordInput({ id: 'reprompt', placeholder: t('fieldMasterPassword') });
    const button = h('button', { class: 'btn btn-primary', type: 'submit' }, t('actionConfirm'));
    const status = h('div', { class: 'status' });
    const form = h('form', { class: 'gate-form', novalidate: true }, wrap, button, status);
    const back = app.firstElementChild;
    const { view, mark } = gate({
      title: t('repromptTitle'),
      sub: t('repromptSubtitle', [item.name]),
      body: form,
      foot: h(
        'button',
        {
          class: 'btn btn-link',
          type: 'button',
          onclick: () => {
            setView(back);
            resolve(false);
          },
        },
        t('actionCancel'),
      ),
    });
    const busy = busyForm(form, mark, button, status);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      busy.start(t('stepDeriving'));
      const ok = await verifyMasterPassword(state.meta, input.value, { argon2id: argon2idInWorker });
      input.value = '';
      if (!ok) return busy.fail(new CryptoError('', 'wrong-password'), input);
      setView(back);
      resolve(true);
    });
    setView(view);
    input.focus();
  });
}

const FILTER_TYPES = Object.freeze([
  { type: CipherType.Login, label: 'typeLogin' },
  { type: CipherType.Card, label: 'typeCard' },
  { type: CipherType.Identity, label: 'typeIdentity' },
  { type: CipherType.SecureNote, label: 'typeNote' },
  { type: CipherType.SshKey, label: 'typeSshKey' },
]);

function sanitizeFilters() {
  if (!state.vault) return;
  const orgs = state.vault.organizations();
  const folders = state.vault.folders();
  if (!orgs.length) {
    state.filters.organizationId = null;
    state.filters.collectionId = null;
  } else if (
    state.filters.organizationId !== null &&
    state.filters.organizationId !== PERSONAL_VAULT &&
    !orgs.some((o) => o.id === state.filters.organizationId)
  ) {
    state.filters.organizationId = null;
  }
  if (state.filters.organizationId === PERSONAL_VAULT) {
    state.filters.collectionId = null;
  } else if (state.filters.collectionId !== null) {
    const allowed = state.vault.collections(state.filters.organizationId);
    if (!allowed.some((c) => c.id === state.filters.collectionId)) state.filters.collectionId = null;
  }
  if (!folders.length) {
    state.filters.folderId = undefined;
  } else if (
    state.filters.folderId !== undefined &&
    state.filters.folderId !== null &&
    !folders.some((f) => f.id === state.filters.folderId)
  ) {
    state.filters.folderId = undefined;
  }
}

async function renderVault({ entrance = false, keepScroll = false, from = null } = {}) {
  sanitizeFilters();
  const previousList = app.querySelector('.list');
  const scroll = keepScroll && previousList ? previousList.scrollTop : 0;
  const host = state.tab?.url ? displayHost(state.tab.url) : null;
  const syncButton = h(
    'button',
    { class: 'icon-btn', type: 'button', title: t('actionSync'), 'aria-label': t('actionSync'), onclick: () => resync(syncButton) },
    icon('sync', { size: 17 }),
  );
  const search = h('input', {
    class: 'input',
    type: 'search',
    placeholder: t('searchPlaceholder', [String(state.vault.size)]),
    value: state.query,
    spellcheck: 'false',
    'aria-label': t('searchLabel'),
  });
  const filterBtn = h(
    'button',
    {
      class: 'icon-btn filter-btn',
      type: 'button',
      title: t('actionFilter'),
      'aria-label': t('actionFilter'),
      'aria-expanded': String(state.filtersOpen),
      dataset: { active: String(hasActiveFilters()) },
      disabled: state.vault.size === 0,
    },
    icon('sliders', { size: 17 }),
    h('span', { class: 'filter-dot', 'aria-hidden': 'true' }),
  );
  const filterPanel = h('div', { class: 'filter-panel', hidden: !state.filtersOpen });
  const list = h('div', { class: 'list', role: 'listbox', 'aria-label': t('vaultTitle') });
  const view = h(
    'section',
    { class: 'view vault' },
    h(
      'header',
      { class: 'topbar' },
      brandMark(24),
      h(
        'div',
        { class: 'site-chip' },
        h('b', {}, t('vaultTitle')),
        h('span', {}, `${state.settings.email} · ${displayHost(state.settings.serverUrl)}`),
      ),
      h(
        'button',
        { class: 'icon-btn', type: 'button', title: t('actionAdd'), 'aria-label': t('actionAdd'), onclick: () => renderEditor() },
        icon('plus', { size: 17 }),
      ),
      syncButton,
      h(
        'button',
        { class: 'icon-btn', type: 'button', title: t('actionLock'), 'aria-label': t('actionLock'), onclick: lock },
        icon('lock', { size: 17 }),
      ),
    ),
    h(
      'div',
      { class: 'search-row' },
      h('div', { class: 'search' }, icon('search', { size: 16 }), search, !state.query && h('kbd', {}, '/')),
      filterBtn,
    ),
    filterPanel,
    list,
  );

  const syncFilterIndicator = () => {
    filterBtn.dataset.active = String(hasActiveFilters());
  };

  const clearAllFilters = () => {
    state.filters = { ...EMPTY_FILTERS };
    state.limit = PAGE_SIZE;
    renderFilterControls();
    syncFilterIndicator();
    fillList();
  };

  const renderFilterControls = () => {
    const orgs = state.vault.organizations();
    const folders = state.vault.folders();
    const visibleCollections = state.filters.organizationId === PERSONAL_VAULT ? [] : state.vault.collections(state.filters.organizationId);
    const controls = [];

    if (orgs.length) {
      const orgSelect = h(
        'select',
        { class: 'filter-select', dataset: { active: String(state.filters.organizationId !== null) } },
        h('option', { value: '', selected: state.filters.organizationId === null }, t('filterAllVaults')),
        h('option', { value: PERSONAL_VAULT, selected: state.filters.organizationId === PERSONAL_VAULT }, t('filterPersonalVault')),
        ...orgs.map((o) => h('option', { value: o.id, selected: o.id === state.filters.organizationId }, o.name)),
      );
      orgSelect.addEventListener('change', () => {
        state.filters.organizationId = orgSelect.value || null;
        if (state.filters.organizationId === PERSONAL_VAULT) {
          state.filters.collectionId = null;
        } else if (state.filters.collectionId !== null) {
          const allowed = state.vault.collections(state.filters.organizationId);
          if (!allowed.some((c) => c.id === state.filters.collectionId)) state.filters.collectionId = null;
        }
        state.limit = PAGE_SIZE;
        renderFilterControls();
        syncFilterIndicator();
        fillList();
      });
      controls.push(h('label', { class: 'filter-field' }, h('span', { class: 'filter-label' }, t('filterVault')), orgSelect));
    }

    if (visibleCollections.length) {
      const colSelect = h(
        'select',
        { class: 'filter-select', dataset: { active: String(state.filters.collectionId !== null) } },
        h('option', { value: '', selected: state.filters.collectionId === null }, t('filterAllCollections')),
        ...visibleCollections.map((c) => h('option', { value: c.id, selected: c.id === state.filters.collectionId }, c.name)),
      );
      colSelect.addEventListener('change', () => {
        state.filters.collectionId = colSelect.value || null;
        state.limit = PAGE_SIZE;
        renderFilterControls();
        syncFilterIndicator();
        fillList();
      });
      controls.push(h('label', { class: 'filter-field' }, h('span', { class: 'filter-label' }, t('filterCollection')), colSelect));
    }

    if (folders.length) {
      const folderValue = state.filters.folderId === undefined ? 'all' : state.filters.folderId === null ? 'none' : state.filters.folderId;
      const folderSelect = h(
        'select',
        { class: 'filter-select', dataset: { active: String(state.filters.folderId !== undefined) } },
        h('option', { value: 'all', selected: folderValue === 'all' }, t('filterAllFolders')),
        h('option', { value: 'none', selected: folderValue === 'none' }, t('editorNoFolder')),
        ...folders.map((f) => h('option', { value: f.id, selected: f.id === folderValue }, f.name)),
      );
      folderSelect.addEventListener('change', () => {
        state.filters.folderId = folderSelect.value === 'all' ? undefined : folderSelect.value === 'none' ? null : folderSelect.value;
        state.limit = PAGE_SIZE;
        renderFilterControls();
        syncFilterIndicator();
        fillList();
      });
      controls.push(h('label', { class: 'filter-field' }, h('span', { class: 'filter-label' }, t('fieldFolder')), folderSelect));
    }

    const typeValue = state.filters.type === null ? '' : String(state.filters.type);
    const typeSelect = h(
      'select',
      { class: 'filter-select', dataset: { active: String(state.filters.type !== null) } },
      h('option', { value: '', selected: typeValue === '' }, t('filterAllTypes')),
      ...FILTER_TYPES.map((entry) =>
        h('option', { value: String(entry.type), selected: String(entry.type) === typeValue }, t(entry.label)),
      ),
    );
    typeSelect.addEventListener('change', () => {
      state.filters.type = typeSelect.value ? Number(typeSelect.value) : null;
      state.limit = PAGE_SIZE;
      renderFilterControls();
      syncFilterIndicator();
      fillList();
    });
    controls.push(h('label', { class: 'filter-field' }, h('span', { class: 'filter-label' }, t('filterType')), typeSelect));

    const children = [h('div', { class: 'filter-grid' }, ...controls)];
    if (hasActiveFilters()) {
      children.push(
        h(
          'div',
          { class: 'filter-foot' },
          h('button', { class: 'filter-clear', type: 'button', onclick: clearAllFilters }, t('actionClearFilters')),
        ),
      );
    }
    filterPanel.replaceChildren(...children);
  };

  let filterToggleId = 0;
  let filterAnims = [];
  const toggleFilters = (open = !state.filtersOpen) => {
    if (open === state.filtersOpen) return;
    state.filtersOpen = open;
    filterBtn.setAttribute('aria-expanded', String(open));
    filterToggleId += 1;
    const myId = filterToggleId;
    for (const anim of filterAnims) anim.cancel();
    filterAnims = [];

    if (reducedMotion() || typeof filterPanel.animate !== 'function') {
      filterPanel.hidden = !open;
      if (open) filterPanel.querySelector('select')?.focus();
      return;
    }

    if (open) {
      filterPanel.hidden = false;
      const shift = filterPanel.offsetHeight + 8;
      const pAnim = filterPanel.animate(
        [
          { opacity: 0, transform: 'translateY(-8px) scale(0.97)' },
          { opacity: 1, transform: 'none' },
        ],
        { duration: 200, easing: EASE_OUT },
      );
      const lAnim = list.animate([{ transform: `translateY(${-shift}px)` }, { transform: 'none' }], {
        duration: 200,
        easing: EASE_OUT,
      });
      filterAnims = [pAnim, lAnim];
      Promise.all([pAnim.finished, lAnim.finished])
        .catch(() => undefined)
        .then(() => {
          if (filterToggleId === myId) filterAnims = [];
        });
      filterPanel.querySelector('select')?.focus();
      return;
    }

    const shift = filterPanel.offsetHeight + 8;
    const pAnim = filterPanel.animate(
      [
        { opacity: 1, transform: 'none' },
        { opacity: 0, transform: 'translateY(-6px) scale(0.97)' },
      ],
      { duration: 160, easing: EASE_OUT, fill: 'forwards' },
    );
    const lAnim = list.animate([{ transform: 'none' }, { transform: `translateY(${-shift}px)` }], {
      duration: 160,
      easing: EASE_OUT,
      fill: 'forwards',
    });
    filterAnims = [pAnim, lAnim];
    Promise.all([pAnim.finished, lAnim.finished])
      .then(() => {
        if (filterToggleId !== myId) return;
        filterPanel.hidden = true;
        pAnim.cancel();
        lAnim.cancel();
        filterAnims = [];
      })
      .catch(() => undefined);
  };

  filterBtn.addEventListener('click', () => toggleFilters());
  filterPanel.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      toggleFilters(false);
      filterBtn.focus();
    }
  });

  const fillList = () => {
    clear(list);
    state.selected = -1;
    const query = state.query.trim();
    const active = hasActiveFilters();
    const filtered = Boolean(query) || active;
    if (state.vault.size === 0) {
      list.append(
        h('div', { class: 'empty' }, icon('folder', { size: 28 }), h('b', {}, t('emptyVaultTitle')), h('span', {}, t('emptyVaultBody'))),
      );
      return;
    }
    if (!filtered) {
      const matches = sortedMatches();
      if (host) {
        list.append(
          h(
            'div',
            { class: 'section-title' },
            t('sectionThisSite'),
            h('span', { class: 'count' }, matches.length || ''),
            h('span', { class: 'host' }, host),
          ),
        );
        if (matches.length) matches.forEach((item) => list.append(itemRow(item, { match: true })));
        else list.append(h('div', { class: 'hint' }, t('noMatchesForSite')));
      }
      const favorites = state.vault.list().filter((i) => i.favorite);
      if (favorites.length) {
        list.append(h('div', { class: 'section-title' }, t('sectionFavorites'), h('span', { class: 'count' }, favorites.length)));
        favorites.forEach((item) => list.append(itemRow(item)));
      }
    }
    const results = filtered ? state.vault.filter({ query, ...state.filters }) : state.vault.list();
    list.append(
      h('div', { class: 'section-title' }, filtered ? t('sectionResults') : t('sectionAll'), h('span', { class: 'count' }, results.length)),
    );
    if (!results.length) {
      list.append(
        h(
          'div',
          { class: 'empty' },
          icon('search', { size: 26 }),
          h('b', {}, t('noResultsTitle')),
          h('span', {}, query ? t('noResultsBody', [query]) : t('noFilteredResultsBody')),
          active && h('button', { class: 'btn btn-quiet', type: 'button', onclick: clearAllFilters }, t('actionClearFilters')),
        ),
      );
      return;
    }
    results.slice(0, state.limit).forEach((item) => list.append(itemRow(item, { match: false })));
    if (results.length > state.limit) {
      list.append(
        h(
          'button',
          {
            class: 'btn btn-quiet more',
            type: 'button',
            onclick: () => {
              state.limit += PAGE_SIZE;
              fillList();
            },
          },
          t('showMore', [String(results.length - state.limit)]),
        ),
      );
    }
  };

  search.addEventListener('input', () => {
    state.query = search.value;
    state.limit = PAGE_SIZE;
    view.querySelector('.search kbd')?.remove();
    fillList();
  });
  search.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && search.value) {
      event.preventDefault();
      search.value = '';
      search.dispatchEvent(new Event('input'));
    } else if (event.key === 'Escape' && state.filtersOpen) {
      event.preventDefault();
      toggleFilters(false);
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      moveSelection(list, 1);
    } else if (event.key === 'Enter') {
      const first = list.querySelector('.item .item-main');
      first?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    }
  });
  list.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      moveSelection(list, event.key === 'ArrowDown' ? 1 : -1, search);
    }
  });

  renderFilterControls();
  fillList();
  setView(view, { from: from ?? (keepScroll ? 'left' : null), tab: 'vault' });
  list.scrollTop = scroll;
  search.focus();
  if (entrance) {
    [...list.children].slice(0, 9).forEach((el, i) =>
      animate(
        el,
        [
          { opacity: 0, transform: 'translateY(8px)' },
          { opacity: 1, transform: 'none' },
        ],
        { duration: 320, delay: 60 + i * 28, easing: EASE_OUT },
      ),
    );
  }
}

function moveSelection(list, delta, search) {
  const rows = [...list.querySelectorAll('.item .item-main')];
  if (!rows.length) return;
  const current = rows.indexOf(document.activeElement);
  const next = current + delta;
  if (next < 0) return search?.focus();
  rows[Math.min(next, rows.length - 1)].focus();
}

async function resync(button) {
  if (button.classList.contains('spinning')) return;
  button.classList.add('spinning');
  try {
    const client = createClient(state.settings);
    const sync = await withAuth(client, store, (token) => client.sync(token));
    await store.save({ ...state.meta, userKeyBytes: fromBase64(state.meta.userKey), sync });
    state.meta = await store.meta();
    state.vault = await openVault(state.meta, sync);
    await renderVault({ keepScroll: true });
    toast(t('toastSynced'));
  } catch (error) {
    if (error instanceof ApiError && error.code === 'unauthorized') return lock(t('sessionExpired'));
    toast(describeError(error).text, { error: true });
  } finally {
    button.classList.remove('spinning');
  }
}

async function lock(notice = null) {
  await lockNow(store);
  state.vault = null;
  state.meta = null;
  state.reprompted.clear();
  resetVaultViewState();
  renderUnlock(typeof notice === 'string' ? notice : null);
}

function prop(label, value, { secret = false, multiline = false, copyLabel = label, item = null, field = null } = {}) {
  const heading = label ? h('div', { class: 'prop-label' }, label) : null;
  if (value === null || value === undefined || value === '') return null;
  let shown = !secret;
  const valueEl = h(
    'div',
    { class: `prop-value ${secret ? 'secret masked' : ''} ${multiline ? 'pre' : ''}` },
    secret ? '••••••••••' : value,
  );
  const actions = h('div', { class: 'prop-actions' });
  if (secret) {
    const toggle = h(
      'button',
      { class: 'icon-btn', type: 'button', title: t('actionShow'), 'aria-label': t('actionShow') },
      icon('eye', { size: 16 }),
    );
    toggle.addEventListener('click', async () => {
      if (!shown && item && !(await allowSecret(item, field))) return;
      shown = !shown;
      valueEl.textContent = shown ? value : '••••••••••';
      valueEl.classList.toggle('masked', !shown);
      toggle.replaceChildren(icon(shown ? 'eyeOff' : 'eye', { size: 16 }));
    });
    actions.append(toggle);
  }
  actions.append(
    h(
      'button',
      {
        class: 'icon-btn',
        type: 'button',
        title: t('actionCopy'),
        'aria-label': `${t('actionCopy')} ${label}`,
        onclick: async (e) => {
          if (secret && item && !(await allowSecret(item, field))) return;
          copy(value, copyLabel, e.currentTarget);
        },
      },
      icon('copy', { size: 16 }),
    ),
  );
  return h('div', { class: 'prop' }, h('div', {}, heading, valueEl), actions);
}

function totpProp(secret) {
  const codeEl = h('span', { class: 'totp-code' }, '··· ···');
  const ns = 'http://www.w3.org/2000/svg';
  const ring = document.createElementNS(ns, 'svg');
  ring.setAttribute('viewBox', '0 0 24 24');
  ring.setAttribute('class', 'ring');
  ring.innerHTML =
    '<circle class="track" cx="12" cy="12" r="9.5"/><circle class="left" cx="12" cy="12" r="9.5" stroke-dasharray="59.69" stroke-dashoffset="0"/>';
  const left = ring.querySelector('.left');
  let current = null;
  const tick = async () => {
    try {
      const { code, period, remaining } = await totp(secret);
      current = code;
      const half = Math.ceil(code.length / 2);
      codeEl.textContent = code.length === 6 || code.length === 8 ? `${code.slice(0, half)} ${code.slice(half)}` : code;
      const ending = remaining <= 5;
      codeEl.classList.toggle('ending', ending);
      ring.classList.toggle('ending', ending);
      left.style.strokeDashoffset = String(59.69 * (1 - remaining / period));
    } catch {
      codeEl.textContent = t('totpInvalid');
    }
  };
  tick();
  ticker = setInterval(tick, 1000);
  return h(
    'div',
    { class: 'prop' },
    h('div', {}, h('div', { class: 'prop-label' }, t('fieldTotp')), h('div', { class: 'totp' }, codeEl, ring)),
    h(
      'div',
      { class: 'prop-actions' },
      h(
        'button',
        {
          class: 'icon-btn',
          type: 'button',
          title: t('actionCopy'),
          'aria-label': t('actionCopyTotp'),
          onclick: (e) => current && copy(current, t('fieldTotp'), e.currentTarget),
        },
        icon('copy', { size: 16 }),
      ),
    ),
  );
}

function group(title, ...props) {
  const rows = props.flat().filter(Boolean);
  if (!rows.length) return null;
  return [title && h('div', { class: 'group-title' }, title), h('div', { class: 'group' }, rows)].filter(Boolean);
}

async function renderDetail(id) {
  const item = state.vault.get(id);
  if (!item) return;
  const detail = await state.vault.detail(id);
  const matches = sortedMatches().some((m) => m.id === id);
  const body = h('div', { class: 'detail-body' });
  const back = h(
    'button',
    {
      class: 'icon-btn',
      type: 'button',
      title: t('actionBack'),
      'aria-label': t('actionBack'),
      onclick: () => renderVault({ keepScroll: true }),
    },
    icon('back', { size: 18 }),
  );
  const canEdit = item.edit && item.type !== CipherType.SshKey;
  const canFill =
    Boolean(state.tab?.url && /^https?:/i.test(state.tab.url)) &&
    ((matches && item.type === CipherType.Login) || item.type === CipherType.Card || item.type === CipherType.Identity);
  const view = h(
    'section',
    { class: 'view detail' },
    h(
      'header',
      { class: 'detail-head' },
      back,
      h('div', { class: 'detail-title' }, monogram(item), h('b', {}, item.name || t('untitled'))),
      canEdit &&
        h(
          'button',
          { class: 'icon-btn', type: 'button', title: t('actionEdit'), 'aria-label': t('actionEdit'), onclick: () => openEditor(item) },
          icon('edit', { size: 17 }),
        ),
      canFill && h('button', { class: 'fill-btn', type: 'button', onclick: () => fill(item) }, t('actionFill')),
    ),
    body,
  );
  const secretOpts = (field) => ({ secret: true, item, field });
  if (detail.login) {
    body.append(
      ...(group(
        null,
        prop(t('fieldUsername'), detail.login.username),
        prop(t('fieldPassword'), detail.login.password, { ...secretOpts('password'), copyLabel: t('fieldPassword') }),
        detail.login.totp &&
          (item.reprompt && !state.reprompted.has(id)
            ? prop(t('fieldTotp'), detail.login.totp, secretOpts('totp'))
            : totpProp(detail.login.totp)),
      ) ?? []),
    );
    if (detail.login.uris.length) {
      body.append(
        ...group(
          t('fieldWebsites'),
          detail.login.uris.map(({ uri }) => {
            const host = displayHost(uri);
            return h(
              'div',
              { class: 'prop' },
              h('div', { class: 'uri' }, h('span', {}, host ?? uri)),
              h(
                'div',
                { class: 'prop-actions' },
                host &&
                  h(
                    'button',
                    {
                      class: 'icon-btn',
                      type: 'button',
                      title: t('actionOpen'),
                      'aria-label': t('actionOpen'),
                      onclick: () => chrome.tabs.create({ url: /^https?:/i.test(uri) ? uri : `https://${uri}` }),
                    },
                    icon('external', { size: 16 }),
                  ),
                h(
                  'button',
                  {
                    class: 'icon-btn',
                    type: 'button',
                    title: t('actionCopy'),
                    'aria-label': t('actionCopy'),
                    onclick: (e) => copy(uri, t('fieldWebsite'), e.currentTarget),
                  },
                  icon('copy', { size: 16 }),
                ),
              ),
            );
          }),
        ),
      );
    }
  }
  if (detail.card) {
    const c = detail.card;
    const expiry = [c.expMonth && c.expMonth.padStart(2, '0'), c.expYear].filter(Boolean).join(' / ');
    body.append(
      ...(group(
        null,
        prop(t('fieldCardholder'), c.cardholderName),
        prop(t('fieldCardNumber'), c.number, secretOpts('cardNumber')),
        prop(t('fieldExpiry'), expiry),
        prop(t('fieldSecurityCode'), c.code, secretOpts('cardCode')),
      ) ?? []),
    );
  }
  if (detail.identity) {
    const i = detail.identity;
    const name = [i.title, i.firstName, i.middleName, i.lastName].filter(Boolean).join(' ');
    const address = [i.address1, i.address2, [i.postalCode, i.city].filter(Boolean).join(' '), i.state, i.country]
      .filter(Boolean)
      .join('\n');
    body.append(
      ...(group(
        null,
        prop(t('fieldName'), name),
        prop(t('fieldEmail'), i.email),
        prop(t('fieldPhone'), i.phone),
        prop(t('fieldCompany'), i.company),
        prop(t('fieldUsername'), i.username),
        prop(t('fieldAddress'), address, { multiline: true }),
      ) ?? []),
    );
  }
  if (detail.sshKey) {
    body.append(
      ...(group(
        null,
        prop(t('fieldFingerprint'), detail.sshKey.fingerprint),
        prop(t('fieldPublicKey'), detail.sshKey.publicKey, { multiline: true }),
        prop(t('fieldPrivateKey'), detail.sshKey.privateKey, secretOpts('notes')),
      ) ?? []),
    );
  }
  if (detail.fields.length) {
    body.append(
      ...(group(
        t('fieldCustom'),
        detail.fields.map((f) =>
          f.type === 2
            ? prop(f.name ?? '', f.value === 'true' ? t('yes') : t('no'))
            : prop(f.name ?? '', f.value, f.type === 1 ? { secret: true, item, field: 'notes' } : {}),
        ),
      ) ?? []),
    );
  }
  if (detail.notes) {
    body.append(
      ...group(
        t('fieldNotes'),
        prop(null, detail.notes, {
          copyLabel: t('fieldNotes'),
          multiline: true,
          secret: item.reprompt && !state.reprompted.has(id),
          item,
          field: 'notes',
        }),
      ),
    );
  }
  const meta = [
    item.folder && h('span', {}, icon('folder', { size: 13 }), ' ', item.folder),
    item.organization && h('span', {}, icon('shield', { size: 13 }), ' ', item.organization),
  ].filter(Boolean);
  if (meta.length) body.append(h('div', { class: 'status' }, meta));
  setView(view, { from: 'right' });
  back.focus();
  view.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' || (e.key === 'ArrowLeft' && e.altKey)) {
      e.preventDefault();
      renderVault({ keepScroll: true });
    }
  });
}

const EDITOR_TYPES = Object.freeze([
  { type: CipherType.Login, label: 'typeLogin' },
  { type: CipherType.Card, label: 'typeCard' },
  { type: CipherType.Identity, label: 'typeIdentity' },
  { type: CipherType.SecureNote, label: 'typeNote' },
]);

function editorField(label, control) {
  return h('label', { class: 'field' }, h('span', { class: 'field-label' }, label), control);
}

function editorInput({ value = '', type = 'text', placeholder = '', autocomplete = 'off', mono = false } = {}) {
  return h('input', {
    class: `input ${mono ? 'mono' : ''}`.trim(),
    type,
    value: value ?? '',
    placeholder,
    autocomplete,
    spellcheck: 'false',
  });
}

function editorSecretInput({ value = '', autocomplete = 'off', onGenerate = null } = {}) {
  const input = editorInput({ value, type: 'password', autocomplete, mono: true });
  const toggle = h(
    'button',
    { type: 'button', class: 'icon-btn', title: t('actionShow'), 'aria-label': t('actionShow') },
    icon('eye', { size: 16 }),
  );
  toggle.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.replaceChildren(icon(show ? 'eyeOff' : 'eye', { size: 16 }));
    toggle.title = t(show ? 'actionHide' : 'actionShow');
    input.focus();
  });
  const genButton = onGenerate
    ? h(
        'button',
        { type: 'button', class: 'icon-btn', title: t('tabGenerator'), 'aria-label': t('tabGenerator'), onclick: onGenerate },
        icon('dice', { size: 16 }),
      )
    : null;
  const actions = genButton ? h('div', { class: 'password-actions' }, genButton, toggle) : toggle;
  return { input, wrap: h('div', { class: `password-wrap ${genButton ? 'has-actions' : ''}`.trim() }, input, actions) };
}

async function openEditor(item) {
  if (item.reprompt && !state.reprompted.has(item.id)) {
    const ok = await allowSecret(item, 'password');
    if (!ok) return;
  }
  try {
    const client = createClient(state.settings);
    const raw = await withAuth(client, store, (token) => client.getCipher(token, item.id));
    const initial = await decryptCipherForEdit(state.vault, raw);
    renderEditor({ existing: raw, initial });
  } catch (error) {
    if (error instanceof ApiError && error.code === 'unauthorized') return lock(t('sessionExpired'));
    toast(describeError(error).text, { error: true });
  }
}

function renderEditor({ existing = null, initial = null, from = 'right' } = {}) {
  const isEdit = Boolean(existing && initial);
  const currentTabUrl = state.tab?.url && /^https?:/i.test(state.tab.url) ? state.tab.url : '';
  const draft = initial ?? {
    type: CipherType.Login,
    organizationId: null,
    folderId: null,
    collectionIds: [],
    favorite: false,
    reprompt: false,
    viewPassword: true,
    name: currentTabUrl ? (displayHost(currentTabUrl) ?? '') : '',
    notes: '',
    login: { username: '', password: '', totp: '', uris: currentTabUrl ? [{ uri: currentTabUrl, match: null }] : [] },
    card: { cardholderName: '', brand: '', number: '', expMonth: '', expYear: '', code: '' },
    identity: {
      title: '',
      firstName: '',
      lastName: '',
      email: '',
      phone: '',
      company: '',
      username: '',
      address1: '',
      address2: '',
      city: '',
      state: '',
      postalCode: '',
      country: '',
    },
  };

  let activeType = draft.type;
  const status = h('div', { class: 'status', 'aria-live': 'polite' });
  const saveButton = h('button', { class: 'fill-btn', type: 'submit', form: 'editor-form' }, t('actionSave'));
  const backButton = h(
    'button',
    {
      class: 'icon-btn',
      type: 'button',
      title: t('actionBack'),
      'aria-label': t('actionBack'),
      onclick: () => (isEdit ? renderDetail(initial.id) : renderVault({ keepScroll: true })),
    },
    icon('back', { size: 18 }),
  );

  const nameInput = editorInput({ value: draft.name });
  const folderSelect = h(
    'select',
    { class: 'input' },
    h('option', { value: '' }, t('editorNoFolder')),
    ...state.vault.folders().map((f) => h('option', { value: f.id, selected: f.id === draft.folderId }, f.name)),
  );

  const writableOrgs = isEdit ? [] : state.vault.organizations().filter((org) => state.vault.collections(org.id).some((c) => !c.readOnly));
  const orgSelect = writableOrgs.length
    ? h(
        'select',
        { class: 'input' },
        h('option', { value: '' }, t('editorPersonal')),
        ...writableOrgs.map((o) => h('option', { value: o.id, selected: o.id === draft.organizationId }, o.name)),
      )
    : null;
  const collectionsWrap = h('div', { class: 'field', hidden: true });
  const selectedCollections = new Set();

  const renderCollections = (preset = null) => {
    clear(collectionsWrap);
    selectedCollections.clear();
    const orgId = orgSelect?.value || '';
    if (!orgId) {
      collectionsWrap.hidden = true;
      return;
    }
    const cols = state.vault.collections(orgId).filter((c) => !c.readOnly);
    if (!cols.length) {
      collectionsWrap.hidden = true;
      return;
    }
    const presetSet = preset?.length ? new Set(preset) : null;
    const listEl = h(
      'div',
      { class: 'collection-list' },
      ...cols.map((col, idx) => {
        const checked = presetSet ? presetSet.has(col.id) : idx === 0;
        const cb = h('input', { type: 'checkbox', value: col.id, checked });
        if (checked) selectedCollections.add(col.id);
        cb.addEventListener('change', () => {
          if (cb.checked) selectedCollections.add(col.id);
          else selectedCollections.delete(col.id);
        });
        return h('label', { class: 'collection-item' }, cb, h('span', {}, col.name));
      }),
    );
    collectionsWrap.append(h('span', { class: 'field-label' }, t('fieldCollections')), listEl);
    collectionsWrap.hidden = false;
  };
  orgSelect?.addEventListener('change', () => renderCollections());
  if (orgSelect?.value) renderCollections(draft.collectionIds);

  const favInput = h('input', { type: 'checkbox', role: 'switch', checked: Boolean(draft.favorite) });
  const repromptInput = h('input', { type: 'checkbox', role: 'switch', checked: Boolean(draft.reprompt) });
  const notesInput = h('textarea', { class: 'input', rows: '3' }, draft.notes ?? '');

  const snapshotDraft = () => ({
    ...draft,
    type: activeType,
    organizationId: isEdit ? initial.organizationId : orgSelect?.value || null,
    folderId: folderSelect.value || null,
    collectionIds: [...selectedCollections],
    favorite: favInput.checked,
    reprompt: repromptInput.checked,
    name: nameInput.value,
    notes: notesInput.value,
    login: {
      username: loginControls.username.value,
      password: loginControls.password ? loginControls.password.input.value : (draft.login?.password ?? ''),
      totp: loginControls.totp ? loginControls.totp.value : (draft.login?.totp ?? ''),
      uris: loginControls.uris.map((u) => ({ ...u })),
    },
    card: Object.fromEntries(Object.entries(cardControls).map(([k, el]) => [k, 'input' in el ? el.input.value : el.value])),
    identity: Object.fromEntries(Object.entries(idControls).map(([k, el]) => [k, el.value])),
  });

  const openGeneratorForPassword = () => {
    const savedDraft = snapshotDraft();
    renderGenerator({
      from: 'right',
      onUse: (generated) => {
        if (generated) savedDraft.login.password = generated;
        renderEditor({ existing, initial: savedDraft, from: 'left' });
      },
    });
  };

  const loginControls = {
    username: editorInput({ value: draft.login?.username ?? '', autocomplete: 'username' }),
    password:
      draft.viewPassword !== false
        ? editorSecretInput({ value: draft.login?.password ?? '', autocomplete: 'new-password', onGenerate: openGeneratorForPassword })
        : null,
    totp: draft.viewPassword !== false ? editorInput({ value: draft.login?.totp ?? '', mono: true }) : null,
    uris: (draft.login?.uris?.length ? draft.login.uris : [{ uri: '', match: null }]).map((u) => ({ ...u })),
  };

  const cardControls = {
    cardholderName: editorInput({ value: draft.card?.cardholderName ?? '' }),
    brand: editorInput({ value: draft.card?.brand ?? '' }),
    number: editorInput({ value: draft.card?.number ?? '', mono: true }),
    expMonth: editorInput({ value: draft.card?.expMonth ?? '', placeholder: 'MM', mono: true }),
    expYear: editorInput({ value: draft.card?.expYear ?? '', placeholder: 'YYYY', mono: true }),
    code: editorSecretInput({ value: draft.card?.code ?? '' }),
  };

  const idControls = {
    title: editorInput({ value: draft.identity?.title ?? '' }),
    firstName: editorInput({ value: draft.identity?.firstName ?? '' }),
    lastName: editorInput({ value: draft.identity?.lastName ?? '' }),
    email: editorInput({ value: draft.identity?.email ?? '', type: 'email' }),
    phone: editorInput({ value: draft.identity?.phone ?? '', type: 'tel' }),
    company: editorInput({ value: draft.identity?.company ?? '' }),
    username: editorInput({ value: draft.identity?.username ?? '' }),
    address1: editorInput({ value: draft.identity?.address1 ?? '' }),
    address2: editorInput({ value: draft.identity?.address2 ?? '' }),
    city: editorInput({ value: draft.identity?.city ?? '' }),
    state: editorInput({ value: draft.identity?.state ?? '' }),
    postalCode: editorInput({ value: draft.identity?.postalCode ?? '' }),
    country: editorInput({ value: draft.identity?.country ?? '' }),
  };

  const dynamicSection = h('div', { class: 'editor-section' });

  const renderUriRows = (container) => {
    clear(container);
    loginControls.uris.forEach((entry, index) => {
      const input = editorInput({ value: entry.uri, type: 'url', placeholder: 'https://example.com' });
      input.addEventListener('input', () => (entry.uri = input.value));
      const remove = h(
        'button',
        {
          type: 'button',
          class: 'icon-btn',
          title: t('actionRemove'),
          'aria-label': t('actionRemove'),
          onclick: () => {
            loginControls.uris.splice(index, 1);
            if (!loginControls.uris.length) loginControls.uris.push({ uri: '', match: null });
            renderUriRows(container);
          },
        },
        icon('trash', { size: 15 }),
      );
      container.append(h('div', { class: 'uri-row' }, input, remove));
    });
  };

  const renderTypeFields = () => {
    clear(dynamicSection);
    if (activeType === CipherType.Login) {
      const uriList = h('div', { class: 'uri-list' });
      renderUriRows(uriList);
      const addUri = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-quiet add-uri-btn',
          onclick: () => {
            loginControls.uris.push({ uri: '', match: null });
            renderUriRows(uriList);
            uriList.lastElementChild?.querySelector('input')?.focus();
          },
        },
        icon('plus', { size: 14 }),
        t('actionAddWebsite'),
      );
      dynamicSection.append(
        editorField(t('fieldUsername'), loginControls.username),
        loginControls.password && editorField(t('fieldPassword'), loginControls.password.wrap),
        loginControls.totp && editorField(t('fieldTotp'), loginControls.totp),
        h('div', { class: 'field' }, h('span', { class: 'field-label' }, t('fieldWebsites')), uriList, addUri),
      );
    } else if (activeType === CipherType.Card) {
      dynamicSection.append(
        editorField(t('fieldCardholder'), cardControls.cardholderName),
        editorField(t('fieldBrand'), cardControls.brand),
        editorField(t('fieldCardNumber'), cardControls.number),
        h(
          'div',
          { class: 'field-row' },
          editorField(t('fieldExpMonth'), cardControls.expMonth),
          editorField(t('fieldExpYear'), cardControls.expYear),
        ),
        editorField(t('fieldSecurityCode'), cardControls.code.wrap),
      );
    } else if (activeType === CipherType.Identity) {
      dynamicSection.append(
        h(
          'div',
          { class: 'field-row' },
          editorField(t('fieldTitle'), idControls.title),
          editorField(t('fieldFirstName'), idControls.firstName),
        ),
        editorField(t('fieldLastName'), idControls.lastName),
        h('div', { class: 'field-row' }, editorField(t('fieldEmail'), idControls.email), editorField(t('fieldPhone'), idControls.phone)),
        h(
          'div',
          { class: 'field-row' },
          editorField(t('fieldCompany'), idControls.company),
          editorField(t('fieldUsername'), idControls.username),
        ),
        editorField(t('fieldAddress1'), idControls.address1),
        editorField(t('fieldAddress2'), idControls.address2),
        h('div', { class: 'field-row' }, editorField(t('fieldCity'), idControls.city), editorField(t('fieldState'), idControls.state)),
        h(
          'div',
          { class: 'field-row' },
          editorField(t('fieldPostalCode'), idControls.postalCode),
          editorField(t('fieldCountry'), idControls.country),
        ),
      );
    }
  };

  let typeBar = null;
  if (!isEdit) {
    const thumb = h('span', { class: 'segmented-thumb', 'aria-hidden': 'true' });
    const buttons = EDITOR_TYPES.map((entry, idx) => {
      const btn = h('button', { type: 'button', 'aria-pressed': String(entry.type === activeType) }, t(entry.label));
      btn.addEventListener('click', () => {
        if (activeType === entry.type) return;
        activeType = entry.type;
        buttons.forEach((b, i) => b.setAttribute('aria-pressed', String(i === idx)));
        thumb.style.transform = `translateX(${idx * 100}%)`;
        renderTypeFields();
        animate(
          dynamicSection,
          [
            { opacity: 0, transform: 'translateY(4px)' },
            { opacity: 1, transform: 'none' },
          ],
          { duration: 180, easing: EASE_OUT },
        );
      });
      return btn;
    });
    const activeIdx = Math.max(
      0,
      EDITOR_TYPES.findIndex((e) => e.type === activeType),
    );
    thumb.style.transform = `translateX(${activeIdx * 100}%)`;
    typeBar = h('div', { class: 'segmented', role: 'group' }, thumb, ...buttons);
  }

  renderTypeFields();

  const form = h(
    'form',
    { id: 'editor-form', class: 'editor-form', novalidate: true },
    status,
    typeBar,
    editorField(t('fieldName'), nameInput),
    dynamicSection,
    editorField(t('fieldNotes'), notesInput),
    editorField(t('fieldFolder'), folderSelect),
    orgSelect && editorField(t('fieldOrganization'), orgSelect),
    collectionsWrap,
    h('label', { class: 'editor-toggle' }, h('span', {}, t('fieldFavorite')), favInput),
    h('label', { class: 'editor-toggle' }, h('span', {}, t('fieldReprompt')), repromptInput),
  );

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    clear(status);
    const name = nameInput.value.trim();
    if (!name) {
      status.append(message(t('errorNameRequired')));
      nameInput.setAttribute('aria-invalid', 'true');
      nameInput.focus();
      return;
    }
    nameInput.removeAttribute('aria-invalid');

    const organizationId = isEdit ? initial.organizationId : orgSelect?.value || null;
    if (!isEdit && organizationId && selectedCollections.size === 0) {
      status.append(message(t('errorCollectionRequired')));
      return;
    }

    const payloadDraft = {
      type: activeType,
      organizationId,
      folderId: folderSelect.value || null,
      collectionIds: [...selectedCollections],
      name,
      notes: notesInput.value,
      favorite: favInput.checked,
      reprompt: repromptInput.checked,
    };

    if (activeType === CipherType.Login) {
      payloadDraft.login = {
        username: loginControls.username.value,
        uris: loginControls.uris.filter((u) => u.uri.trim()),
      };
      if (loginControls.password) payloadDraft.login.password = loginControls.password.input.value;
      if (loginControls.totp) payloadDraft.login.totp = loginControls.totp.value.trim();
    } else if (activeType === CipherType.Card) {
      payloadDraft.card = {
        cardholderName: cardControls.cardholderName.value,
        brand: cardControls.brand.value,
        number: cardControls.number.value,
        expMonth: cardControls.expMonth.value,
        expYear: cardControls.expYear.value,
        code: cardControls.code.input.value,
      };
    } else if (activeType === CipherType.Identity) {
      payloadDraft.identity = Object.fromEntries(Object.entries(idControls).map(([k, el]) => [k, el.value]));
    }

    saveButton.disabled = true;
    try {
      const client = createClient(state.settings);
      let saved;
      if (isEdit) {
        const cipher = await buildUpdatedCipher(state.vault, existing, payloadDraft);
        saved = await withAuth(client, store, (token) => client.updateCipher(token, initial.id, cipher));
      } else {
        const { cipher, collectionIds } = await buildNewCipher(state.vault, payloadDraft);
        saved = organizationId
          ? await withAuth(client, store, (token) => client.createOrgCipher(token, cipher, collectionIds))
          : await withAuth(client, store, (token) => client.createCipher(token, cipher));
      }
      const sync = await withAuth(client, store, (token) => client.sync(token));
      await store.save({ ...state.meta, userKeyBytes: fromBase64(state.meta.userKey), sync });
      state.meta = await store.meta();
      state.vault = await openVault(state.meta, sync);
      await store.touch();
      const savedId = saved?.id ?? saved?.Id ?? initial?.id;
      toast(t('toastSaved'));
      if (savedId && state.vault.get(savedId)) await renderDetail(savedId);
      else await renderVault();
    } catch (error) {
      if (error instanceof ApiError && error.code === 'unauthorized') return lock(t('sessionExpired'));
      const info = describeError(error);
      status.append(message(info.text, { link: info.link }));
    } finally {
      saveButton.disabled = false;
    }
  });

  const view = h(
    'section',
    { class: 'view detail' },
    h(
      'header',
      { class: 'detail-head' },
      backButton,
      h('div', { class: 'detail-title' }, h('b', {}, isEdit ? t('editorEditTitle') : t('editorNewTitle'))),
      saveButton,
    ),
    h('div', { class: 'detail-body' }, form),
  );

  setView(view, { from, tab: null });
  nameInput.focus();
}

async function fill(item) {
  if (!state.tab?.url) return toast(t('fillNoTab'), { error: true });
  const secretField = item.type === CipherType.Card ? 'cardNumber' : 'password';
  if (!(await allowSecret(item, secretField))) return;
  const insecureLogin = item.type === CipherType.Login && item.uris.some((u) => isInsecureFill(u.uri, state.tab.url));
  const insecureCard = item.type === CipherType.Card && state.tab.url.startsWith('http:');
  if ((insecureLogin || insecureCard) && state.insecureConfirmed !== item.id) {
    state.insecureConfirmed = item.id;
    return toast(t('fillInsecureConfirm', [displayHost(state.tab.url)]), { error: true, duration: 5000 });
  }
  state.insecureConfirmed = null;
  let payload;
  let totpSecret = null;
  if (item.type === CipherType.Card) {
    const detail = await state.vault.detail(item.id);
    payload = { card: detail.card };
  } else if (item.type === CipherType.Identity) {
    const detail = await state.vault.detail(item.id);
    payload = { identity: detail.identity };
  } else {
    totpSecret = item.hasTotp ? await state.vault.reveal(item.id, 'totp') : null;
    payload = {
      username: item.username,
      password: await state.vault.reveal(item.id, 'password'),
      totp: totpSecret ? (await totp(totpSecret)).code : null,
    };
  }
  let result;
  try {
    result = await sendFill(state.tab, payload);
  } catch {
    return toast(t('fillNoAccess'), { error: true });
  }
  if (!result?.ok) return toast(t(result?.reason === 'navigated' ? 'fillNavigated' : 'fillNoFields'), { error: true });
  await store.touch();
  if (item.type === CipherType.Login && item.hasTotp && result.filled.password && totpSecret) {
    await copy((await totp(totpSecret)).code, t('fieldTotp'));
  }
  toast(t('toastFilled'));
  setTimeout(() => window.close(), 450);
}

async function writeClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = h('textarea', { style: 'position:fixed;opacity:0;pointer-events:none', 'aria-hidden': 'true' });
    area.value = text;
    document.body.append(area);
    area.select();
    try {
      return document.execCommand('copy');
    } catch {
      return false;
    } finally {
      area.value = '';
      area.remove();
    }
  }
}

function strengthMeta(bits) {
  if (bits < 45) return { level: 'weak', label: t('strengthWeak') };
  if (bits < 70) return { level: 'fair', label: t('strengthFair') };
  if (bits < 100) return { level: 'strong', label: t('strengthStrong') };
  return { level: 'very-strong', label: t('strengthVeryStrong') };
}

function separatorLabel(sep) {
  if (sep === '-') return t('separatorHyphen');
  if (sep === ' ') return t('separatorSpace');
  if (sep === '.') return t('separatorDot');
  if (sep === '_') return t('separatorUnderscore');
  return t('separatorNone');
}

function stepperControl({ value, min, max, onChange }) {
  const num = h('span', {}, String(value));
  const dec = h(
    'button',
    {
      type: 'button',
      'aria-label': t('actionDecrease'),
      disabled: value <= min,
      onclick: () => onChange(Math.max(min, value - 1)),
    },
    '−',
  );
  const inc = h(
    'button',
    {
      type: 'button',
      'aria-label': t('actionIncrease'),
      disabled: value >= max,
      onclick: () => onChange(Math.min(max, value + 1)),
    },
    '+',
  );
  return h('div', { class: 'stepper' }, dec, num, inc);
}

function renderGenerator({ onUse = null, from = null } = {}) {
  let opts = sanitizeGeneratorOptions(state.settings?.generator);
  let current = '';

  const valueEl = h('div', { class: 'gen-value' });
  const bitsEl = h('span', {});
  const strengthEl = h('span', { class: 'gen-strength' });
  const copyBtn = h(
    'button',
    {
      class: 'icon-btn',
      type: 'button',
      title: t('actionCopy'),
      'aria-label': t('actionCopy'),
      onclick: () => copy(current, opts.mode === 'passphrase' ? t('generatorLabelPassphrase') : t('generatorLabelPassword'), copyBtn),
    },
    icon('copy', { size: 17 }),
  );
  const regenIcon = icon('sync', { size: 17 });
  const regenBtn = h(
    'button',
    {
      class: 'icon-btn',
      type: 'button',
      title: t('actionRegenerate'),
      'aria-label': t('actionRegenerate'),
      onclick: () => {
        animate(regenIcon, [{ transform: 'rotate(0deg)' }, { transform: 'rotate(180deg)' }], { duration: 240, easing: EASE_OUT });
        regenerate(true);
      },
    },
    regenIcon,
  );

  const pill = h('span', { class: 'seg-pill', 'aria-hidden': 'true' });
  const pwTab = h(
    'button',
    {
      type: 'button',
      'aria-pressed': String(opts.mode === 'password'),
      onclick: () => setMode('password'),
    },
    t('generatorPassword'),
  );
  const phTab = h(
    'button',
    {
      type: 'button',
      'aria-pressed': String(opts.mode === 'passphrase'),
      onclick: () => setMode('passphrase'),
    },
    t('generatorPassphrase'),
  );
  const seg = h('div', { class: 'seg-track' }, pill, pwTab, phTab);
  const controlsBox = h('div', { class: 'gen-panel' });

  const renderTokens = (text, animateIn) => {
    valueEl.replaceChildren(...[...text].map((ch) => h('span', { class: `tok-${classifyChar(ch)}` }, ch)));
    if (animateIn) {
      animate(
        valueEl,
        [
          { opacity: 0.35, transform: 'translateY(3px)' },
          { opacity: 1, transform: 'none' },
        ],
        { duration: 150, easing: EASE_OUT },
      );
    }
  };

  const regenerate = (animateIn = false) => {
    current = generateSecret(opts);
    renderTokens(current, animateIn);
    const bits = estimateEntropy(opts);
    const info = strengthMeta(bits);
    bitsEl.textContent = t('generatorEntropy', [String(bits)]);
    strengthEl.textContent = info.label;
    strengthEl.dataset.level = info.level;
  };

  const updateOpts = (patch) => {
    opts = sanitizeGeneratorOptions({ ...opts, ...patch });
    if (state.settings) {
      state.settings.generator = opts;
      saveSettings({ generator: opts }).catch(() => {});
    }
    renderControls();
    regenerate(true);
  };

  const setMode = (mode) => {
    if (opts.mode === mode) return;
    pwTab.setAttribute('aria-pressed', String(mode === 'password'));
    phTab.setAttribute('aria-pressed', String(mode === 'passphrase'));
    pill.style.transform = `translateX(${mode === 'passphrase' ? 100 : 0}%)`;
    updateOpts({ mode });
  };

  const renderControls = () => {
    if (opts.mode === 'passphrase') {
      const wordsNum = h('span', { class: 'gen-range-num' }, String(opts.words));
      const wordsRange = h('input', {
        class: 'gen-range',
        type: 'range',
        min: '3',
        max: '10',
        value: String(opts.words),
        'aria-label': t('generatorWords'),
      });
      wordsRange.addEventListener('input', () => {
        wordsNum.textContent = wordsRange.value;
        opts = sanitizeGeneratorOptions({ ...opts, words: Number(wordsRange.value) });
        regenerate(false);
      });
      wordsRange.addEventListener('change', () => updateOpts({ words: Number(wordsRange.value) }));

      const sepSelect = h(
        'select',
        { class: 'gen-select', 'aria-label': t('generatorSeparator') },
        ...PASS_SEPARATORS.map((sep) => h('option', { value: sep, selected: sep === opts.separator }, separatorLabel(sep))),
      );
      sepSelect.addEventListener('change', () => updateOpts({ separator: sepSelect.value }));

      const capSwitch = h('input', { class: 'pset-switch', type: 'checkbox', role: 'switch', checked: opts.capitalize });
      capSwitch.addEventListener('change', () => updateOpts({ capitalize: capSwitch.checked }));

      const numSwitch = h('input', { class: 'pset-switch', type: 'checkbox', role: 'switch', checked: opts.includeNumber });
      numSwitch.addEventListener('change', () => updateOpts({ includeNumber: numSwitch.checked }));

      controlsBox.replaceChildren(
        h('div', {}, h('div', { class: 'gen-range-head' }, h('span', {}, t('generatorWords')), wordsNum), wordsRange),
        h('div', { class: 'gen-row' }, h('span', {}, t('generatorSeparator')), sepSelect),
        h('label', { class: 'gen-row' }, h('span', {}, t('generatorCapitalize')), capSwitch),
        h('label', { class: 'gen-row' }, h('span', {}, t('generatorIncludeNumber')), numSwitch),
      );
      return;
    }

    const lenNum = h('span', { class: 'gen-range-num' }, String(opts.length));
    const lenRange = h('input', {
      class: 'gen-range',
      type: 'range',
      min: '5',
      max: '128',
      value: String(opts.length),
      'aria-label': t('generatorLength'),
    });
    lenRange.addEventListener('input', () => {
      lenNum.textContent = lenRange.value;
      opts = sanitizeGeneratorOptions({ ...opts, length: Number(lenRange.value) });
      regenerate(false);
    });
    lenRange.addEventListener('change', () => updateOpts({ length: Number(lenRange.value) }));

    const chip = (key, label) =>
      h(
        'button',
        {
          class: 'chip-btn',
          type: 'button',
          'aria-pressed': String(opts[key]),
          onclick: () => updateOpts({ [key]: !opts[key] }),
        },
        label,
      );

    const ambSwitch = h('input', { class: 'pset-switch', type: 'checkbox', role: 'switch', checked: opts.avoidAmbiguous });
    ambSwitch.addEventListener('change', () => updateOpts({ avoidAmbiguous: ambSwitch.checked }));

    controlsBox.replaceChildren(
      h('div', {}, h('div', { class: 'gen-range-head' }, h('span', {}, t('generatorLength')), lenNum), lenRange),
      h(
        'div',
        { class: 'chip-grid' },
        chip('uppercase', t('generatorUppercase')),
        chip('lowercase', t('generatorLowercase')),
        chip('digits', t('generatorDigits')),
        chip('symbols', t('generatorSymbols')),
      ),
      opts.digits &&
        h(
          'div',
          { class: 'gen-row' },
          h('span', {}, t('generatorMinDigits')),
          stepperControl({ value: opts.minDigits, min: 0, max: 9, onChange: (minDigits) => updateOpts({ minDigits }) }),
        ),
      opts.symbols &&
        h(
          'div',
          { class: 'gen-row' },
          h('span', {}, t('generatorMinSymbols')),
          stepperControl({ value: opts.minSymbols, min: 0, max: 9, onChange: (minSymbols) => updateOpts({ minSymbols }) }),
        ),
      h('label', { class: 'gen-row' }, h('span', {}, t('generatorAvoidAmbiguous')), ambSwitch),
    );
  };

  pill.style.transform = `translateX(${opts.mode === 'passphrase' ? 100 : 0}%)`;
  renderControls();
  regenerate(false);

  const head = onUse
    ? h(
        'header',
        { class: 'detail-head' },
        h(
          'button',
          { class: 'icon-btn', type: 'button', title: t('actionBack'), 'aria-label': t('actionBack'), onclick: () => onUse(null) },
          icon('back', { size: 18 }),
        ),
        h('div', { class: 'detail-title' }, h('b', {}, t('generatorTitle'))),
        h('button', { class: 'fill-btn', type: 'button', onclick: () => onUse(current) }, t('actionUsePassword')),
      )
    : h(
        'header',
        { class: 'topbar' },
        brandMark(24),
        h('div', { class: 'site-chip' }, h('b', {}, t('generatorTitle')), h('span', {}, state.settings.email)),
        h(
          'button',
          { class: 'icon-btn', type: 'button', title: t('actionLock'), 'aria-label': t('actionLock'), onclick: lock },
          icon('lock', { size: 17 }),
        ),
      );

  const view = h(
    'section',
    { class: 'view generator' },
    head,
    h(
      'div',
      { class: 'gen-body' },
      seg,
      h(
        'div',
        { class: 'gen-card' },
        h('div', { class: 'gen-output-row' }, valueEl, h('div', { class: 'gen-actions' }, regenBtn, copyBtn)),
        h('div', { class: 'gen-meta' }, bitsEl, strengthEl),
      ),
      controlsBox,
    ),
  );
  setView(view, { from, tab: onUse ? null : 'generator' });
}

function renderPopupSettings({ from = null } = {}) {
  const autoLockSelect = h(
    'select',
    { class: 'pset-select', 'aria-label': t('optionsAutoLock') },
    ...AUTO_LOCK_CHOICES.map((v) =>
      h(
        'option',
        { value: String(v), selected: v === state.settings.autoLockMinutes },
        v === 0 ? t('lockOnRestart') : v < 60 ? t('minutesCount', [String(v)]) : t('hoursCount', [String(v / 60)]),
      ),
    ),
  );
  const clipSelect = h(
    'select',
    { class: 'pset-select', 'aria-label': t('optionsClipboard') },
    ...CLIPBOARD_CHOICES.map((v) =>
      h(
        'option',
        { value: String(v), selected: v === state.settings.clipboardClearSeconds },
        v === 0 ? t('clipboardNever') : v < 60 ? t('secondsCount', [String(v)]) : t('minutesCount', [String(v / 60)]),
      ),
    ),
  );
  const matchSelect = h(
    'select',
    { class: 'pset-select', 'aria-label': t('optionsUriMatch') },
    ...[UriMatch.Domain, UriMatch.Host, UriMatch.StartsWith, UriMatch.Exact].map((v) =>
      h('option', { value: String(v), selected: v === state.settings.defaultUriMatch }, t(`uriMatch${v}`)),
    ),
  );
  const twoFaSwitch = h('input', {
    class: 'pset-switch',
    type: 'checkbox',
    role: 'switch',
    checked: state.settings.rememberTwoFactor,
  });

  const persist = async (patch) => {
    state.settings = await saveSettings(patch);
    toast(t('toastSaved'));
  };
  autoLockSelect.addEventListener('change', () => persist({ autoLockMinutes: Number(autoLockSelect.value) }));
  clipSelect.addEventListener('change', () => persist({ clipboardClearSeconds: Number(clipSelect.value) }));
  matchSelect.addEventListener('change', () => persist({ defaultUriMatch: Number(matchSelect.value) }));
  twoFaSwitch.addEventListener('change', () => persist({ rememberTwoFactor: twoFaSwitch.checked }));

  const testBtn = h(
    'button',
    {
      class: 'btn btn-quiet',
      type: 'button',
      onclick: async () => {
        testBtn.disabled = true;
        try {
          const ok = await createClient(state.settings).alive();
          if (!ok) throw new ApiError('alive', { code: 'alive' });
          toast(t('connectionOk', [displayHost(state.settings.serverUrl)]));
        } catch (error) {
          toast(error.code === 'network' ? t('errorNetwork', [displayHost(state.settings.serverUrl)]) : t('connectionFailed'), {
            error: true,
          });
        } finally {
          testBtn.disabled = false;
        }
      },
    },
    t('actionTestConnection'),
  );

  const signOutBtn = h(
    'button',
    {
      class: 'btn btn-danger',
      type: 'button',
      onclick: async () => {
        await lockNow(store);
        await forgetAccount();
        state.settings = await loadSettings();
        state.vault = null;
        state.meta = null;
        resetVaultViewState();
        renderConnect();
      },
    },
    t('actionSignOut'),
  );

  const view = h(
    'section',
    { class: 'view popup-settings' },
    h(
      'header',
      { class: 'topbar' },
      brandMark(24),
      h('div', { class: 'site-chip' }, h('b', {}, t('actionSettings')), h('span', {}, state.settings.email)),
      h(
        'button',
        { class: 'icon-btn', type: 'button', title: t('actionLock'), 'aria-label': t('actionLock'), onclick: lock },
        icon('lock', { size: 17 }),
      ),
    ),
    h(
      'div',
      { class: 'pset-body' },
      h(
        'section',
        { class: 'pset-card' },
        h('h2', {}, t('optionsAccount')),
        h(
          'div',
          { class: 'pset-row' },
          h('div', {}, h('div', {}, t('fieldServer')), h('div', { class: 'pset-meta' }, state.settings.serverUrl)),
        ),
        h('div', { class: 'pset-actions' }, testBtn, signOutBtn),
      ),
      h(
        'section',
        { class: 'pset-card' },
        h('h2', {}, t('optionsSecurity')),
        h('label', { class: 'pset-row' }, h('span', {}, t('optionsAutoLock')), autoLockSelect),
        h('label', { class: 'pset-row' }, h('span', {}, t('optionsClipboard')), clipSelect),
        h('label', { class: 'pset-row' }, h('span', {}, t('optionsRememberTwoFactor')), twoFaSwitch),
      ),
      h(
        'section',
        { class: 'pset-card' },
        h('h2', {}, t('optionsAutofill')),
        h('label', { class: 'pset-row' }, h('span', {}, t('optionsUriMatch')), matchSelect),
      ),
      h(
        'button',
        {
          class: 'btn btn-quiet',
          type: 'button',
          onclick: () => chrome.runtime.openOptionsPage(),
        },
        t('optionsOpenFull'),
      ),
    ),
  );
  setView(view, { from, tab: 'settings' });
}

async function copy(value, label, button = null) {
  if (!value) return;
  const ok = await writeClipboard(value);
  if (!ok) return toast(t('toastCopyFailed'), { error: true });
  await store.touch();
  if (button) {
    const original = [...button.childNodes];
    button.replaceChildren(icon('check', { size: 16 }));
    button.style.color = 'var(--success)';
    animate(button, [{ transform: 'scale(0.7)' }, { transform: 'scale(1.12)' }, { transform: 'none' }], {
      duration: 320,
      easing: EASE_OUT,
    });
    setTimeout(() => {
      button.replaceChildren(...original);
      button.style.color = '';
    }, 1300);
  }
  const seconds = state.settings.clipboardClearSeconds;
  toast(seconds ? t('toastCopiedClears', [label, String(seconds)]) : t('toastCopied', [label]), {
    duration: seconds ? seconds * 1000 : 1800,
    progress: Boolean(seconds),
  });
  clearTimeout(clipboardTimer);
  if (seconds) {
    clipboardTimer = setTimeout(() => writeClipboard(''), seconds * 1000);
  }
}

function toast(text, { error = false, duration = 1800, progress = false } = {}) {
  clearTimeout(toastTimer);
  toastEl.className = `toast ${error ? 'error' : ''}`;
  const bar = progress ? h('span', { class: 'bar' }) : null;
  toastEl.replaceChildren(icon(error ? 'alert' : 'check', { size: 15 }), h('span', {}, text), bar ?? '');
  toastEl.hidden = false;
  animate(
    toastEl,
    [
      { opacity: 0, transform: 'translate(-50%, 10px) scale(0.96)' },
      { opacity: 1, transform: 'translate(-50%, 0) scale(1)' },
    ],
    { duration: 260, easing: EASE_OUT },
  );
  if (bar) bar.animate([{ transform: 'scaleX(1)' }, { transform: 'scaleX(0)' }], { duration, easing: 'linear', fill: 'forwards' });
  toastTimer = setTimeout(
    async () => {
      await animate(toastEl, [{ opacity: 1 }, { opacity: 0, transform: 'translate(-50%, 6px)' }], { duration: 180 });
      toastEl.hidden = true;
    },
    Math.min(duration, 6000),
  );
}

document.addEventListener('keydown', (event) => {
  const search = app.querySelector('.search input');
  if (event.key === '/' && search && document.activeElement !== search && !(event.target instanceof HTMLInputElement)) {
    event.preventDefault();
    search.focus();
  }
});

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === MESSAGE.locked && state.vault) {
    state.vault = null;
    state.meta = null;
    state.reprompted.clear();
    resetVaultViewState();
    renderUnlock();
  }
});

async function start() {
  document.title = t('extensionName');
  state.settings = await loadSettings();
  state.tab = await activeTab().catch(() => null);
  if (!state.settings.serverUrl || !state.settings.email) return renderConnect();
  let meta = await store.meta();
  if (meta && (isAutoLockDue(meta, state.settings) || meta.email !== state.settings.email || meta.serverUrl !== state.settings.serverUrl)) {
    await lockNow(store);
    meta = null;
  }
  if (!meta) return renderUnlock();
  state.meta = meta;
  try {
    let sync = await store.cachedSync(meta);
    if (!sync) {
      const client = createClient(state.settings);
      sync = await withAuth(client, store, (token) => client.sync(token));
    }
    state.vault = await openVault(meta, sync);
    await store.touch();
    await renderVault();
  } catch (error) {
    if (error instanceof ApiError && (error.code === 'unauthorized' || error.status === 400)) return lock(t('sessionExpired'));
    renderUnlock(describeError(error).text);
  }
}

start();
