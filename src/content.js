(() => {
  'use strict';

  const FILL = 'tvw:fill';
  const PROBE = 'tvw:probe';
  const INLINE_QUERY = 'tvw:inline-query';
  const INLINE_FILL = 'tvw:inline-fill';
  if (globalThis.__tarnVaultwardenContent) return;
  Object.defineProperty(globalThis, '__tarnVaultwardenContent', { value: true });

  const USERNAME_HINTS = /user|login|email|e-mail|mail|account|ident|nick|usuario|correo|benutzer|utilisateur/i;
  const TOTP_HINTS = /otp|totp|2fa|mfa|one.?time|token|verification|security.?code|auth.?code|code/i;
  const TEXT_TYPES = new Set(['text', 'email', 'tel', '']);
  const MONTH_NAMES = [
    ['jan', 'january', 'ene', 'enero'],
    ['feb', 'february', 'febrero'],
    ['mar', 'march', 'marzo'],
    ['apr', 'april', 'abr', 'abril'],
    ['may', 'mayo'],
    ['jun', 'june', 'junio'],
    ['jul', 'july', 'julio'],
    ['aug', 'august', 'ago', 'agosto'],
    ['sep', 'sept', 'september', 'septiembre'],
    ['oct', 'october', 'octubre'],
    ['nov', 'november', 'noviembre'],
    ['dec', 'december', 'dic', 'diciembre'],
  ];

  const CARD_RULES = [
    ['cardholderName', ['cc-name'], /card.?holder|name.?on.?card|titular/i],
    ['number', ['cc-number'], /card.?num|cc.?num|credit.?card|tarjeta|num.?tarjeta/i],
    ['expMonth', ['cc-exp-month'], /exp.?month|cc.?month|mes.?caduc|card.?month/i],
    ['expYear', ['cc-exp-year'], /exp.?year|cc.?year|a[ñn]o.?caduc|card.?year/i],
    ['exp', ['cc-exp'], /expir|caduc|mm\s*\/\s*yy|valid.?thru/i],
    ['code', ['cc-csc'], /cvv|cvc|csc|security.?code|c[oó]digo.?seguridad/i],
  ];

  const IDENTITY_RULES = [
    ['title', ['honorific-prefix'], /\b(title|salutation|tratamiento)\b/i],
    ['firstName', ['given-name'], /first.?name|given.?name|fname|\bnombre\b/i],
    ['middleName', ['additional-name'], /middle.?name|mname/i],
    ['lastName', ['family-name'], /last.?name|family.?name|surname|lname|apellido/i],
    ['fullName', ['name'], /full.?name|your.?name|nombre.?completo/i],
    ['email', ['email'], /\b(e-?mail|correo)\b/i],
    ['phone', ['tel', 'tel-national'], /phone|mobile|tel[eé]fono|m[oó]vil/i],
    ['company', ['organization'], /company|org(anization)?|empresa/i],
    ['address1', ['address-line1', 'street-address'], /address.?1|street|direcci[oó]n(?!.*2)|calle/i],
    ['address2', ['address-line2'], /address.?2|apt|suite|piso|puerta/i],
    ['city', ['address-level2'], /\b(city|town|ciudad|localidad)\b/i],
    ['state', ['address-level1'], /\b(state|province|region|provincia|estado)\b/i],
    ['postalCode', ['postal-code'], /postal|zip|c[oó]digo.?postal|\bcp\b/i],
    ['country', ['country', 'country-name'], /\b(country|pa[ií]s)\b/i],
  ];

  function visible(el) {
    if (!el.isConnected || el.disabled || el.readOnly) return false;
    const style = getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none' || Number(style.opacity) === 0) return false;
    if (style.clip === 'rect(0px, 0px, 0px, 0px)' || style.clipPath === 'inset(100%)' || style.clipPath === 'inset(50%)') return false;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 1 || rect.height <= 1) return false;
    if (rect.right <= 0 || rect.bottom <= 0) return false;
    return true;
  }

  function labelText(el) {
    if (el.labels && el.labels.length) return [...el.labels].map((l) => l.textContent || '').join(' ');
    return '';
  }

  function describe(el) {
    return [el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute('aria-label'), el.className, labelText(el)]
      .filter((v) => typeof v === 'string')
      .join(' ');
  }

  function autocompleteTokens(el) {
    return String(el.autocomplete || '')
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
  }

  function deepFields(root = document, selector = 'input') {
    const out = [];
    const walk = (node) => {
      for (const el of node.querySelectorAll(selector)) out.push(el);
      for (const host of node.querySelectorAll('*')) if (host.shadowRoot) walk(host.shadowRoot);
    };
    walk(root);
    return out;
  }

  function isTotpField(el) {
    if (!(el instanceof HTMLInputElement)) return false;
    if (el.autocomplete === 'one-time-code') return true;
    if (!TEXT_TYPES.has(el.type) && el.type !== 'number') return false;
    const text = describe(el);
    return TOTP_HINTS.test(text) && !USERNAME_HINTS.test(text) && (el.maxLength <= 0 || el.maxLength <= 10);
  }

  function isUsernameField(el) {
    if (!(el instanceof HTMLInputElement)) return false;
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

  function scan(scope = null) {
    const inputs = (scope ? [...scope.querySelectorAll('input')] : deepFields(document, 'input')).filter(visible);
    const passwords = inputs.filter((el) => el.type === 'password' && el.autocomplete !== 'new-password');
    const password = passwords[0] ?? null;
    const username = password ? usernameBefore(password, inputs) : (inputs.find(isUsernameField) ?? null);
    const totp = inputs.find(isTotpField) ?? null;
    return { username, password, totp: password ? null : totp };
  }

  function matchSelectOption(select, rawValue, fieldName) {
    const target = String(rawValue ?? '').trim();
    if (!target) return null;
    const norm = target.toLowerCase();
    const options = [...select.options].filter((o) => !o.disabled);

    const exact = options.find((o) => o.value.trim().toLowerCase() === norm || o.textContent.trim().toLowerCase() === norm);
    if (exact) return exact.value;

    if (fieldName === 'expMonth') {
      const monthNum = parseInt(target, 10);
      if (monthNum >= 1 && monthNum <= 12) {
        const padded = String(monthNum).padStart(2, '0');
        const names = MONTH_NAMES[monthNum - 1];
        const found = options.find((o) => {
          const v = o.value.trim().toLowerCase();
          const txt = o.textContent.trim().toLowerCase();
          if (v === String(monthNum) || v === padded || txt === String(monthNum) || txt === padded) return true;
          if (txt.startsWith(`${padded} `) || txt.startsWith(`${padded}-`) || txt.startsWith(`${monthNum} `)) return true;
          return names.some((n) => v === n || txt === n || txt.startsWith(n));
        });
        if (found) return found.value;
      }
    }

    if (fieldName === 'expYear') {
      const digits = target.replace(/\D/g, '');
      const full = digits.length === 2 ? `20${digits}` : digits;
      const short = full.slice(-2);
      const found = options.find((o) => {
        const v = o.value.trim();
        const txt = o.textContent.trim();
        return v === full || v === short || txt === full || txt === short;
      });
      if (found) return found.value;
    }

    const partial = options.find((o) => o.textContent.trim().toLowerCase().includes(norm));
    return partial ? partial.value : null;
  }

  function setValue(el, value, fieldName = null) {
    if (el instanceof HTMLSelectElement) {
      const matched = matchSelectOption(el, value, fieldName);
      if (matched === null) return false;
      el.focus({ preventScroll: true });
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
      if (setter) setter.call(el, matched);
      else el.value = matched;
      el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
      el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
      return true;
    }

    el.focus({ preventScroll: true });
    const proto = Object.getPrototypeOf(el);
    const fallbackProto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set ?? Object.getOwnPropertyDescriptor(fallbackProto, 'value').set;
    setter.call(el, value);
    el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertReplacementText', data: value }));
    el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
    el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true, composed: true }));
    return true;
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

  function matchFieldRule(el, rules) {
    if (
      el instanceof HTMLInputElement &&
      (el.type === 'hidden' || el.type === 'submit' || el.type === 'button' || el.type === 'checkbox' || el.type === 'radio')
    ) {
      return null;
    }
    const tokens = autocompleteTokens(el);
    for (const [key, acList] of rules) {
      if (acList.some((ac) => tokens.includes(ac))) return key;
    }
    const text = describe(el);
    for (const [key, , regex] of rules) {
      if (regex.test(text)) return key;
    }
    return null;
  }

  function scopeFields(anchorEl) {
    if (anchorEl?.form) {
      return [...anchorEl.form.elements].filter(
        (el) => (el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) && visible(el),
      );
    }
    if (anchorEl) {
      const container = anchorEl.closest('section, main, fieldset, [role="form"], div') ?? document;
      return [...container.querySelectorAll('input, select, textarea')].filter(visible);
    }
    return deepFields(document, 'input, select, textarea').filter(visible);
  }

  function formatExpiry(card, el) {
    const month = String(card.expMonth ?? '')
      .replace(/\D/g, '')
      .padStart(2, '0');
    const yearDigits = String(card.expYear ?? '').replace(/\D/g, '');
    if (!month || month === '00' || !yearDigits) return null;
    const fullYear = yearDigits.length === 2 ? `20${yearDigits}` : yearDigits;
    const shortYear = fullYear.slice(-2);
    const maxLen = el instanceof HTMLInputElement && el.maxLength > 0 ? el.maxLength : 0;
    const useLong = maxLen >= 7 || /yyyy/i.test(el.placeholder || '');
    return `${month}/${useLong ? fullYear : shortYear}`;
  }

  function fillCard(card, anchorEl = null) {
    const fields = scopeFields(anchorEl);
    const filled = {};
    let lastTarget = null;
    for (const el of fields) {
      const key = matchFieldRule(el, CARD_RULES);
      if (!key || filled[key]) continue;
      let val = null;
      if (key === 'exp') val = formatExpiry(card, el);
      else if (card[key]) val = String(card[key]);
      if (!val) continue;
      if (setValue(el, val, key)) {
        flash(el);
        filled[key] = true;
        lastTarget = el;
      }
    }
    if (lastTarget) lastTarget.focus({ preventScroll: true });
    return { ok: Object.keys(filled).length > 0, filled };
  }

  function fillIdentity(identity, anchorEl = null) {
    const fields = scopeFields(anchorEl);
    const filled = {};
    let lastTarget = null;
    const fullName = [identity.firstName, identity.middleName, identity.lastName].filter(Boolean).join(' ');
    for (const el of fields) {
      const key = matchFieldRule(el, IDENTITY_RULES);
      if (!key || filled[key]) continue;
      const val = key === 'fullName' ? fullName : identity[key];
      if (!val) continue;
      if (setValue(el, String(val), key)) {
        flash(el);
        filled[key] = true;
        lastTarget = el;
      }
    }
    if (lastTarget) lastTarget.focus({ preventScroll: true });
    return { ok: Object.keys(filled).length > 0, filled };
  }

  function fillLogin(message, anchorEl = null) {
    const fields = scan(anchorEl?.form ?? null);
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

  function fill(message) {
    if (window.top !== window) return { ok: false, reason: 'frame' };
    if (location.origin !== message.expectedOrigin) return { ok: false, reason: 'navigated' };
    if (message.card && typeof message.card === 'object') return fillCard(message.card);
    if (message.identity && typeof message.identity === 'object') return fillIdentity(message.identity);
    return fillLogin(message);
  }

  function probe() {
    const fields = scan();
    return { hasUsername: Boolean(fields.username), hasPassword: Boolean(fields.password), hasTotp: Boolean(fields.totp) };
  }

  function detectInlineKind(el) {
    if (!visible(el)) return null;
    if (el instanceof HTMLInputElement) {
      if (el.type === 'password') return el.autocomplete === 'new-password' ? null : 'login';
      if (el.type === 'search' || /\bsearch\b/i.test(el.name || '')) return null;
    }
    if (matchFieldRule(el, CARD_RULES)) return 'card';
    if (el instanceof HTMLInputElement && (isUsernameField(el) || isTotpField(el))) return 'login';
    if (matchFieldRule(el, IDENTITY_RULES)) return 'identity';
    return null;
  }

  const INLINE_CSS = `
    :host { all: initial; }
    .tvw-anchor {
      position: fixed;
      z-index: 2147483647;
      font-family: system-ui, -apple-system, 'Inter', 'Cantarell', sans-serif;
      font-size: 13px;
      color: #eef4fb;
    }
    .tvw-trigger {
      display: grid;
      place-items: center;
      width: 24px;
      height: 24px;
      padding: 0;
      border: 1px solid rgba(143, 216, 255, 0.32);
      border-radius: 7px;
      background: linear-gradient(180deg, #1c3d63, #0d1f35);
      color: #8fd8ff;
      box-shadow: 0 4px 12px rgba(2, 9, 18, 0.35);
      cursor: pointer;
      transition: transform 140ms cubic-bezier(0.22, 1, 0.36, 1), border-color 140ms;
    }
    .tvw-trigger:hover { transform: scale(1.06); border-color: #8fd8ff; }
    .tvw-trigger:active { transform: scale(0.95); }
    .tvw-menu {
      position: fixed;
      z-index: 2147483647;
      min-width: 220px;
      max-width: 300px;
      max-height: 240px;
      overflow-y: auto;
      padding: 6px;
      border-radius: 12px;
      background: linear-gradient(180deg, #1a3658, #0e2036);
      border: 1px solid rgba(255, 255, 255, 0.16);
      box-shadow: 0 14px 36px rgba(2, 9, 18, 0.55);
      display: grid;
      gap: 2px;
      animation: tvw-in 160ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    @keyframes tvw-in {
      from { opacity: 0; transform: translateY(-4px) scale(0.98); }
      to { opacity: 1; transform: none; }
    }
    .tvw-item {
      display: grid;
      gap: 1px;
      width: 100%;
      padding: 7px 10px;
      border: 0;
      border-radius: 8px;
      background: transparent;
      color: #eef4fb;
      text-align: left;
      cursor: pointer;
      transition: background-color 120ms;
    }
    .tvw-item:hover, .tvw-item:focus-visible { background: rgba(143, 216, 255, 0.14); outline: none; }
    .tvw-item-name { font-weight: 600; font-size: 13px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .tvw-item-sub { font-size: 11.5px; color: #a6b8cc; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    @media (prefers-reduced-motion: reduce) {
      .tvw-trigger, .tvw-menu, .tvw-item { animation: none !important; transition: none !important; }
    }
  `;

  let inlineHost = null;
  let inlineRoot = null;
  let activeField = null;
  let activeKind = null;
  let activeItems = [];
  let menuOpen = false;
  let querySeq = 0;

  function createShieldSvg() {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', '14');
    svg.setAttribute('height', '14');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', 'M12 3.5 19 6v5.5c0 4.3-3 7.6-7 9-4-1.4-7-4.7-7-9V6Z');
    svg.append(path);
    return svg;
  }

  function ensureInlineRoot() {
    if (inlineRoot && inlineHost?.isConnected) return inlineRoot;
    inlineHost = document.createElement('div');
    inlineHost.setAttribute('data-tvw-inline', '');
    inlineRoot = inlineHost.attachShadow({ mode: 'closed' });
    let styled = false;
    if (typeof CSSStyleSheet === 'function' && 'adoptedStyleSheets' in inlineRoot) {
      try {
        const sheet = new CSSStyleSheet();
        sheet.replaceSync(INLINE_CSS);
        inlineRoot.adoptedStyleSheets = [sheet];
        styled = true;
      } catch {
        styled = false;
      }
    }
    if (!styled) {
      const style = document.createElement('style');
      style.textContent = INLINE_CSS;
      inlineRoot.append(style);
    }
    document.documentElement.append(inlineHost);
    return inlineRoot;
  }

  function closeInline() {
    menuOpen = false;
    activeField = null;
    activeKind = null;
    activeItems = [];
    if (inlineHost?.isConnected) inlineHost.remove();
    inlineHost = null;
    inlineRoot = null;
  }

  function renderInline() {
    if (!activeField || !visible(activeField) || !activeItems.length) {
      closeInline();
      return;
    }
    const root = ensureInlineRoot();
    for (const child of [...root.children]) if (child.tagName !== 'STYLE') child.remove();
    const rect = activeField.getBoundingClientRect();
    const anchor = document.createElement('div');
    anchor.className = 'tvw-anchor';
    const top = Math.max(4, Math.min(window.innerHeight - 28, rect.top + (rect.height - 24) / 2));
    const left = Math.max(4, Math.min(window.innerWidth - 28, rect.right - 28));
    anchor.style.top = `${top}px`;
    anchor.style.left = `${left}px`;

    const trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.className = 'tvw-trigger';
    trigger.setAttribute('aria-label', 'Vaultwarden');
    trigger.setAttribute('aria-expanded', String(menuOpen));
    trigger.append(createShieldSvg());
    trigger.addEventListener('mousedown', (e) => e.preventDefault());
    trigger.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopPropagation();
      menuOpen = !menuOpen;
      renderInline();
    });
    anchor.append(trigger);
    root.append(anchor);

    if (menuOpen) {
      const menu = document.createElement('div');
      menu.className = 'tvw-menu';
      menu.setAttribute('role', 'listbox');
      const menuTop = Math.min(window.innerHeight - 120, rect.bottom + 4);
      const menuLeft = Math.max(8, Math.min(window.innerWidth - 240, rect.left));
      menu.style.top = `${menuTop}px`;
      menu.style.left = `${menuLeft}px`;
      menu.style.minWidth = `${Math.max(220, Math.min(300, rect.width))}px`;

      for (const item of activeItems) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'tvw-item';
        btn.setAttribute('role', 'option');
        const name = document.createElement('span');
        name.className = 'tvw-item-name';
        name.textContent = item.name || 'Untitled';
        btn.append(name);
        if (item.subtitle) {
          const sub = document.createElement('span');
          sub.className = 'tvw-item-sub';
          sub.textContent = item.subtitle;
          btn.append(sub);
        }
        btn.addEventListener('mousedown', (e) => e.preventDefault());
        btn.addEventListener('click', async (e) => {
          if (!e.isTrusted) return;
          e.preventDefault();
          e.stopPropagation();
          const field = activeField;
          const kind = activeKind;
          closeInline();
          if (!field || !kind || typeof chrome?.runtime?.sendMessage !== 'function') return;
          try {
            const reply = await chrome.runtime.sendMessage({ type: INLINE_FILL, id: item.id, kind });
            if (!reply?.ok || !reply.data) return;
            if (reply.kind === 'login') fillLogin(reply.data, field);
            else if (reply.kind === 'card') fillCard(reply.data, field);
            else if (reply.kind === 'identity') fillIdentity(reply.data, field);
          } catch {
            return;
          }
        });
        menu.append(btn);
      }
      root.append(menu);
    }
  }

  async function onFieldInteract(event) {
    if (window.top !== window || !event.isTrusted) return;
    if (typeof chrome?.runtime?.sendMessage !== 'function') return;
    const target = event.composedPath?.()[0] ?? event.target;
    if (!(target instanceof HTMLInputElement || target instanceof HTMLSelectElement || target instanceof HTMLTextAreaElement)) return;
    const kind = detectInlineKind(target);
    if (!kind) {
      if (activeField) closeInline();
      return;
    }
    if (activeField === target && activeItems.length) {
      renderInline();
      return;
    }
    const seq = ++querySeq;
    try {
      const response = await chrome.runtime.sendMessage({ type: INLINE_QUERY, kind });
      if (seq !== querySeq) return;
      if (!response?.items?.length) {
        closeInline();
        return;
      }
      activeField = target;
      activeKind = kind;
      activeItems = response.items;
      menuOpen = false;
      renderInline();
    } catch {
      closeInline();
    }
  }

  document.addEventListener('focusin', onFieldInteract, true);
  document.addEventListener(
    'keydown',
    (event) => {
      if (event.key === 'Escape' && inlineHost) closeInline();
    },
    true,
  );
  document.addEventListener(
    'mousedown',
    (event) => {
      if (!inlineHost) return;
      const path = event.composedPath?.() ?? [];
      if (!path.includes(inlineHost) && !path.includes(activeField)) closeInline();
    },
    true,
  );
  window.addEventListener('scroll', () => inlineHost && closeInline(), { passive: true, capture: true });
  window.addEventListener('resize', () => inlineHost && closeInline(), { passive: true });

  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (!message || typeof message !== 'object') return;
    if (sender && sender.id && sender.id !== chrome.runtime.id) return;
    if (message.type === FILL) respond(fill(message));
    else if (message.type === PROBE) respond(probe());
  });
})();
