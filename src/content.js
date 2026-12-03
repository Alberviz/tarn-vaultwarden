(() => {
  'use strict';

  const FILL = 'tvw:fill';
  const PROBE = 'tvw:probe';
  if (globalThis.__tarnVaultwardenContent) return;
  Object.defineProperty(globalThis, '__tarnVaultwardenContent', { value: true });

  const USERNAME_HINTS = /user|login|email|e-mail|mail|account|ident|nick|usuario|correo|benutzer|utilisateur/i;
  const TOTP_HINTS = /otp|totp|2fa|mfa|one.?time|token|verification|security.?code|auth.?code|code/i;
  const TEXT_TYPES = new Set(['text', 'email', 'tel', '']);

  function visible(el) {
    if (!el.isConnected || el.disabled || el.readOnly) return false;
    const style = getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none' || Number(style.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 1 && rect.height > 1;
  }

  function describe(el) {
    return [el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute('aria-label'), el.className]
      .filter((v) => typeof v === 'string')
      .join(' ');
  }

  function deepInputs(root = document) {
    const out = [];
    const walk = (node) => {
      for (const el of node.querySelectorAll('input')) out.push(el);
      for (const host of node.querySelectorAll('*')) if (host.shadowRoot) walk(host.shadowRoot);
    };
    walk(root);
    return out;
  }

  function isTotpField(el) {
    if (el.autocomplete === 'one-time-code') return true;
    if (!TEXT_TYPES.has(el.type) && el.type !== 'number') return false;
    const text = describe(el);
    return TOTP_HINTS.test(text) && !USERNAME_HINTS.test(text) && (el.maxLength <= 0 || el.maxLength <= 10);
  }

  function isUsernameField(el) {
    if (!TEXT_TYPES.has(el.type)) return false;
    if (el.autocomplete === 'username' || el.autocomplete === 'email' || el.type === 'email') return true;
    return USERNAME_HINTS.test(describe(el)) && !isTotpField(el);
  }

  function usernameBefore(password, inputs) {
    const scope = password.form ? [...password.form.elements] : inputs;
    const before = scope.filter(
      (el) => el instanceof HTMLInputElement && visible(el) && el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING,
    );
    return before.reverse().find(isUsernameField) ?? before.find((el) => TEXT_TYPES.has(el.type)) ?? null;
  }

  function scan() {
    const inputs = deepInputs().filter(visible);
    const passwords = inputs.filter((el) => el.type === 'password' && el.autocomplete !== 'new-password');
    const password = passwords[0] ?? null;
    const username = password ? usernameBefore(password, inputs) : (inputs.find(isUsernameField) ?? null);
    const totp = inputs.find(isTotpField) ?? null;
    return { username, password, totp: password ? null : totp };
  }

  function setValue(el, value) {
    el.focus({ preventScroll: true });
    const proto = Object.getPrototypeOf(el);
    const setter =
      Object.getOwnPropertyDescriptor(proto, 'value')?.set ?? Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(el, value);
    el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertReplacementText', data: value }));
    el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
    el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true, composed: true }));
  }

  function flash(el) {
    if (typeof el.animate !== 'function' || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    el.animate(
      [
        { boxShadow: '0 0 0 0 rgba(94, 196, 255, 0)' },
        { boxShadow: '0 0 0 4px rgba(94, 196, 255, 0.55)' },
        { boxShadow: '0 0 0 0 rgba(94, 196, 255, 0)' },
      ],
      { duration: 700, easing: 'cubic-bezier(0.22, 1, 0.36, 1)' },
    );
  }

  function fill(message) {
    if (window.top !== window) return { ok: false, reason: 'frame' };
    if (location.origin !== message.expectedOrigin) return { ok: false, reason: 'navigated' };
    const fields = scan();
    const filled = { username: false, password: false, totp: false };
    if (fields.username && typeof message.username === 'string' && message.username) {
      setValue(fields.username, message.username);
      flash(fields.username);
      filled.username = true;
    }
    if (fields.password && typeof message.password === 'string') {
      setValue(fields.password, message.password);
      flash(fields.password);
      filled.password = true;
    }
    if (!fields.password && fields.totp && typeof message.totp === 'string' && message.totp) {
      setValue(fields.totp, message.totp);
      flash(fields.totp);
      filled.totp = true;
    }
    const target = filled.password ? fields.password : filled.totp ? fields.totp : fields.username;
    if (target) target.focus({ preventScroll: true });
    return { ok: filled.username || filled.password || filled.totp, filled };
  }

  function probe() {
    const fields = scan();
    return { hasUsername: Boolean(fields.username), hasPassword: Boolean(fields.password), hasTotp: Boolean(fields.totp) };
  }

  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (!message || typeof message !== 'object') return;
    if (sender && sender.id && sender.id !== chrome.runtime.id) return;
    if (message.type === FILL) respond(fill(message));
    else if (message.type === PROBE) respond(probe());
  });
})();
