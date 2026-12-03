import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const RUNTIME = 1;

const MIB = 1 << 20;
const MAX_ARCHIVE_BYTES = 64 * MIB;
const MAX_ENTRIES = 4000;
const MAX_DEPTH = 16;
const MAX_COMPONENT = 255;
const MAX_MANIFEST = MIB;
const MAX_SCRIPT_BYTES = 4 * MIB;
const MAX_INJECTED_BYTES = 16 * MIB;
const MAX_RULE_BYTES = 4 * MIB;
const MAX_RULE_FILES = 5;
const MAX_MESSAGES_BYTES = MIB;
const MAX_MESSAGES = 4096;
const MAX_MESSAGE = 8192;
const MAX_CONTENT_SCRIPTS = 64;
const MAX_COMMANDS = 16;
const MAX_LIST = 256;
const MAX_ICON_BYTES = MIB;
const MAX_ICON_SIDE = 512;

const TOP_KEYS = [
  'manifest_version',
  'name',
  'version',
  'browser_specific_settings',
  'content_scripts',
  'host_permissions',
  'permissions',
  'optional_permissions',
  'declarative_net_request',
  'action',
  'options_ui',
  'options_page',
  'background',
  'description',
  'author',
  'homepage_url',
  'short_name',
  'icons',
  'default_locale',
  'optional_host_permissions',
  'update_url',
  'key',
  'minimum_chrome_version',
  'offline_enabled',
  'version_name',
  'incognito',
  'commands',
  'side_panel',
  '$schema',
  'content_security_policy',
  'web_accessible_resources',
  'storage',
];
const INERT_TEXT = ['update_url', 'key', 'minimum_chrome_version', 'version_name', '$schema'];
const SCRIPT_KEYS = [
  'matches',
  'exclude_matches',
  'js',
  'css',
  'run_at',
  'all_frames',
  'world',
  'match_about_blank',
  'match_origin_as_fallback',
];
const ACTION_KEYS = ['default_popup', 'default_icon', 'default_title'];
const BACKGROUND_KEYS = ['service_worker', 'type', 'scripts'];
const COMMAND_KEYS = ['suggested_key', 'description', 'global'];
const SUGGESTED_KEYS = ['default', 'mac', 'windows', 'linux', 'chromeos'];
const NAMED_KEYS = ['comma', 'period', 'home', 'end', 'pageup', 'pagedown', 'space', 'insert', 'delete', 'up', 'down', 'left', 'right'];
const MEDIA_KEYS = ['medianexttrack', 'mediaplaypause', 'mediaprevtrack', 'mediastop'];
const SWITCHED_APIS = ['webNavigation', 'notifications', 'sidePanel', 'cookies', 'downloads', 'identity'];
const PLAIN_PERMISSIONS = [
  'storage',
  'unlimitedStorage',
  'tabs',
  'activeTab',
  'alarms',
  'scripting',
  'contextMenus',
  'fontSettings',
  'offscreen',
  'userScripts',
  'declarativeNetRequest',
  'declarativeNetRequestWithHostAccess',
];
const CSP_KEYS = ['extension_pages', 'sandbox'];
const RESOURCE_KEYS = ['resources', 'matches', 'extension_ids', 'use_dynamic_url'];

const MANIFEST_RS = 'tarn_ext/manifest.rs';
const PATTERNS_RS = 'tarn_ext/patterns.rs';
const I18N_RS = 'tarn_ext/i18n.rs';
const MOD_RS = 'tarn_ext/mod.rs';
const PACKAGE_RS = 'ext_package.rs';
const EXTENSIONS_RS = 'extensions.rs';

const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const isString = (v) => typeof v === 'string';
const hasControl = (s) => /[\p{Cc}]/u.test(s);
const bytes = (s) => Buffer.byteLength(s, 'utf8');
const q = (s) => JSON.stringify(s);

export function packagePath(raw) {
  if (!isString(raw)) return null;
  const trimmed = raw.replace(/^(\.\/)+/, '').replace(/^\/+/, '');
  const ok =
    trimmed.length > 0 &&
    bytes(trimmed) <= 1024 &&
    trimmed.split('/').every((part) => part !== '' && part !== '.' && part !== '..' && bytes(part) <= 255) &&
    /^[\x21-\x7e]+$/.test(trimmed) &&
    !/[\\:?#%"<>|*]/.test(trimmed);
  return ok ? trimmed : null;
}

export function matchPatternError(source) {
  const bad = () => 'the match pattern ' + q(source) + ' is not supported by Tarn (' + PATTERNS_RS + ': Pattern::parse)';
  if (!isString(source)) return bad();
  if (source === '<all_urls>') return null;
  const at = source.indexOf('://');
  if (at < 0) return bad();
  const scheme = source.slice(0, at);
  const rest = source.slice(at + 3);
  if (!['*', 'http', 'https'].includes(scheme)) return bad();
  const slash = rest.indexOf('/');
  if (slash < 0) return bad();
  const host = rest.slice(0, slash);
  const path = rest.slice(slash);
  const plain = (h) => h.length > 0 && /^[A-Za-z0-9.-]+$/.test(h) && !h.startsWith('.');
  const ipv6 = (h) => h.startsWith('[') && h.endsWith(']') && h.slice(1, -1).includes(':') && /^[0-9a-fA-F:]+$/.test(h.slice(1, -1));
  if (!(host === '*' || (host.startsWith('*.') && plain(host.slice(2))) || plain(host) || ipv6(host))) return bad();
  if (bytes(path) > 2048 || [...path].some((c) => c.charCodeAt(0) <= 0x20 || c.charCodeAt(0) === 0x7f)) return bad();
  return null;
}

export function shortcutError(text, platform) {
  const bad = () =>
    'the command key ' +
    q(text) +
    ' is not valid: one key after Ctrl, Alt, Command or MacCtrl modifiers (Shift optional), such as Ctrl+Shift+Y (' +
    MANIFEST_RS +
    ': shortcut)';
  if (!isString(text)) return bad();
  const parts = text.split('+').map((p) => p.trim());
  const key = parts.pop().toLowerCase();
  const seen = { primary: false, control: false, alt: false, shift: false };
  for (const part of parts) {
    if ((part === 'Ctrl' || part === 'Command') && !seen.primary) seen.primary = true;
    else if (part === 'MacCtrl' && platform === 'mac' && !seen.control) seen.control = true;
    else if (part === 'Alt' && !seen.alt) seen.alt = true;
    else if (part === 'Shift' && !seen.shift) seen.shift = true;
    else return bad();
  }
  if (MEDIA_KEYS.includes(key)) return null;
  const plain = /^[a-z0-9]$/.test(key);
  if (!(plain || NAMED_KEYS.includes(key)) || !(seen.primary || seen.control || seen.alt)) return bad();
  return null;
}

function foldName(path) {
  return path.normalize('NFD').toLowerCase().normalize('NFC');
}

function windowsReserved(part) {
  const stem = part.split('.')[0].replace(/ +$/, '').toUpperCase();
  if (['CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$'].includes(stem)) return true;
  const n = stem.startsWith('COM') ? stem.slice(3) : stem.startsWith('LPT') ? stem.slice(3) : null;
  return n !== null && ['1', '2', '3', '4', '5', '6', '7', '8', '9', '¹', '²', '³'].includes(n);
}

export function archiveNameError(name) {
  const parts = name.split('/');
  if (parts.length > MAX_DEPTH) {
    return (
      'the archive is nested too deeply: ' +
      q(name) +
      ' has ' +
      parts.length +
      ' levels, the limit is ' +
      MAX_DEPTH +
      ' (' +
      PACKAGE_RS +
      ': entry_path)'
    );
  }
  for (const part of parts) {
    const bad =
      part === '' ||
      part === '.' ||
      part === '..' ||
      bytes(part) > MAX_COMPONENT ||
      /[\p{Cc}\\:]/u.test(part) ||
      /[. ]$/.test(part) ||
      windowsReserved(part);
    if (bad) {
      return (
        'the archive holds an unsafe file name ' +
        q(name) +
        ': empty, "." or ".." parts, control characters, backslash, ":", a trailing dot or space, a Windows reserved name or a part over 255 bytes are refused (' +
        PACKAGE_RS +
        ': entry_path)'
      );
    }
  }
  return null;
}

export function checkPackage(files) {
  const errors = [];
  const names = [...files.keys()];
  if (names.length > MAX_ENTRIES) {
    errors.push('the archive has ' + names.length + ' files, the limit is ' + MAX_ENTRIES + ' (' + PACKAGE_RS + ': MAX_ENTRIES)');
  }
  const total = names.reduce((sum, n) => sum + files.get(n).length, 0);
  if (total > MAX_ARCHIVE_BYTES) {
    errors.push('the package unpacks to ' + total + ' bytes, the limit is 64 MiB (' + PACKAGE_RS + ': MAX_WRITTEN)');
  }
  const seen = new Map();
  for (const name of names) {
    const why = archiveNameError(name);
    if (why) errors.push(why);
    const folded = foldName(name);
    if (seen.has(folded)) {
      errors.push(
        'the archive holds two files with the same name once case and Unicode form are folded: ' +
          q(seen.get(folded)) +
          ' and ' +
          q(name) +
          ' (' +
          PACKAGE_RS +
          ': fold)',
      );
    } else seen.set(folded, name);
  }
  const manifest = files.get('manifest.json');
  if (!manifest) {
    errors.push('no manifest.json at the top of the package (' + PACKAGE_RS + ': check_manifest)');
    return errors;
  }
  if (manifest.length > MAX_MANIFEST) {
    errors.push('manifest.json is ' + manifest.length + ' bytes, the limit is 1 MiB (' + PACKAGE_RS + ': MAX_MANIFEST)');
  }
  try {
    const parsed = JSON.parse(manifest.toString('utf8'));
    if (![2, 3].includes(parsed?.manifest_version)) {
      errors.push('manifest.json states no supported manifest_version (' + PACKAGE_RS + ': check_manifest)');
    }
  } catch {
    errors.push('manifest.json is not valid JSON (' + PACKAGE_RS + ': check_manifest)');
  }
  return errors;
}

function messagesError(locale, buffer) {
  const where = '_locales/' + locale + '/messages.json';
  if (buffer.length > MAX_MESSAGES_BYTES) return where + ' is larger than 1 MiB (' + I18N_RS + ': MAX_MESSAGES_BYTES)';
  let json;
  try {
    json = JSON.parse(buffer.toString('utf8'));
  } catch {
    return where + ' is not JSON (' + I18N_RS + ': read)';
  }
  if (!isObject(json) || Object.keys(json).length > MAX_MESSAGES) {
    return where + ' is not an object of at most ' + MAX_MESSAGES + ' messages (' + I18N_RS + ': parse_messages)';
  }
  for (const [name, entry] of Object.entries(json)) {
    const validName = name.length > 0 && /^[A-Za-z0-9_@]+$/.test(name);
    if (!validName || !isObject(entry) || !isString(entry.message) || bytes(entry.message) > MAX_MESSAGE) {
      return (
        where +
        ': the message ' +
        q(name) +
        ' is invalid: names are letters, digits, "_" or "@", and "message" is text of at most 8192 bytes (' +
        I18N_RS +
        ': parse_messages)'
      );
    }
  }
  return null;
}

function loadMessages(manifest, files, errors) {
  const names = [...files.keys()];
  const hasLocales = names.some((n) => n.startsWith('_locales/'));
  const defaultLocale = manifest.default_locale;
  if (defaultLocale === undefined) {
    if (hasLocales) errors.push('_locales needs "default_locale" (' + I18N_RS + ': load)');
    return null;
  }
  if (!isString(defaultLocale)) return null;
  const locale = defaultLocale.replaceAll('-', '_');
  if (!(locale.length > 0 && /^[A-Za-z0-9_]+$/.test(locale))) {
    errors.push('"default_locale" ' + q(defaultLocale) + ' is invalid (' + I18N_RS + ': load)');
    return null;
  }
  const own = files.get('_locales/' + locale + '/messages.json');
  if (!own) {
    errors.push(
      '_locales/' + locale + '/messages.json is missing but "default_locale" is ' + q(defaultLocale) + ' (' + I18N_RS + ': load)',
    );
    return null;
  }
  let keys = null;
  for (const name of names) {
    const m = /^_locales\/([^/]+)\/messages\.json$/.exec(name);
    if (!m) continue;
    const why = messagesError(m[1], files.get(name));
    if (why) errors.push(why);
    else if (name === '_locales/' + locale + '/messages.json') {
      keys = new Set(Object.keys(JSON.parse(files.get(name).toString('utf8'))).map((k) => k.toLowerCase()));
    }
  }
  return keys;
}

function collectStrings(value, out = []) {
  if (isString(value)) out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => collectStrings(v, out));
  else if (isObject(value)) Object.values(value).forEach((v) => collectStrings(v, out));
  return out;
}

function pngError(path, buffer) {
  if (buffer.length > MAX_ICON_BYTES) return 'icon ' + q(path) + ' is larger than 1 MiB (' + EXTENSIONS_RS + ': png_icon)';
  const png =
    buffer.length >= 24 &&
    buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) &&
    buffer.toString('latin1', 12, 16) === 'IHDR';
  if (!png) return 'icon ' + q(path) + ' is not a PNG with an IHDR header (' + EXTENSIONS_RS + ': png_icon)';
  const width = buffer.readUInt32BE(16);
  const height = buffer.readUInt32BE(20);
  if (!(width > 0 && width <= MAX_ICON_SIDE && height > 0 && height <= MAX_ICON_SIDE)) {
    return (
      'icon ' +
      q(path) +
      ' is ' +
      width +
      'x' +
      height +
      ', Tarn takes at most ' +
      MAX_ICON_SIDE +
      'x' +
      MAX_ICON_SIDE +
      ' (' +
      EXTENSIONS_RS +
      ': MAX_ICON_SIDE)'
    );
  }
  return null;
}

export function checkManifest(manifest, { files = new Map() } = {}) {
  const errors = [];
  const refuse = (why) => errors.push(why + ' (' + MANIFEST_RS + ')');
  const unknownKey = (place, key) => refuse(place + q(key) + ' is not supported by Tarn');

  const object = (value, what, allowed) => {
    if (!isObject(value)) {
      refuse(q(what) + ' must be an object');
      return null;
    }
    for (const key of Object.keys(value)) if (!allowed.includes(key)) unknownKey(what + '.', key);
    return value;
  };
  const strings = (value, what) => {
    const ok = Array.isArray(value) && value.length <= MAX_LIST && value.every(isString);
    if (!ok) refuse(q(what) + ' must be a list of at most ' + MAX_LIST + ' texts');
    return ok ? value : [];
  };
  const paths = (value, what) => {
    const out = [];
    for (const p of strings(value, what)) {
      const safe = packagePath(p);
      if (safe === null) refuse(q(what) + ' names an unsafe path ' + q(p));
      else out.push(safe);
    }
    return out;
  };
  const patterns = (value, what) => {
    for (const p of strings(value, what)) {
      const why = matchPatternError(p);
      if (why) errors.push(why);
    }
  };
  const safePath = (value, what) => {
    const safe = packagePath(value);
    if (safe === null) refuse(q(what) + ' names an unsafe path ' + q(value));
    return safe;
  };
  const icons = (value, what) => {
    if (isString(value)) {
      const safe = safePath(value, what);
      return safe === null ? [] : [{ size: 0, path: safe }];
    }
    if (isObject(value)) {
      const out = [];
      for (const [size, path] of Object.entries(value).slice(0, MAX_LIST)) {
        const n = /^[0-9]+$/.test(size) ? Number(size) : 0;
        const safe = packagePath(path);
        if (n > 0 && n <= 1024 && safe !== null) out.push({ size: n, path: safe });
        else refuse(q(what) + ' lists an invalid icon ' + q(size) + ': sizes are 1 to 1024 and paths are safe package paths');
      }
      return out;
    }
    refuse(q(what) + ' must name icons');
    return [];
  };

  if (!isObject(manifest)) {
    refuse('manifest.json is not an object');
    return errors;
  }
  if (manifest.manifest_version !== 3) refuse('only Manifest V3 extensions are supported, "manifest_version" must be 3');
  for (const key of Object.keys(manifest)) if (!TOP_KEYS.includes(key)) unknownKey('', key);

  const settings = manifest.browser_specific_settings;
  if (settings !== undefined) {
    if (!isObject(settings)) refuse('"browser_specific_settings" must be an object');
    else {
      if (settings.tarn !== undefined) {
        const tarn = object(settings.tarn, 'browser_specific_settings.tarn', ['runtime']);
        if (tarn && tarn.runtime !== undefined && tarn.runtime !== RUNTIME) {
          refuse('"browser_specific_settings.tarn.runtime" must be ' + RUNTIME);
        }
      }
      if (Object.values(settings).some((v) => !isObject(v))) refuse('every entry of "browser_specific_settings" must be an object');
    }
  }
  if (settings?.tarn === undefined) {
    errors.push(
      '"browser_specific_settings.tarn.runtime" is missing: Tarn only opts the package into its runtime with {"tarn": {"runtime": ' +
        RUNTIME +
        '}} (' +
        MANIFEST_RS +
        ': is_tarn)',
    );
  }
  for (const key of INERT_TEXT) if (manifest[key] !== undefined && !isString(manifest[key])) refuse(q(key) + ' must be text');
  if (manifest.offline_enabled !== undefined && typeof manifest.offline_enabled !== 'boolean') {
    refuse('"offline_enabled" must be true or false');
  }
  if (manifest.incognito !== undefined && !['not_allowed', 'spanning', 'split'].includes(manifest.incognito)) {
    refuse('"incognito" must be not_allowed, spanning or split');
  }
  if (!isString(manifest.name) || manifest.name.trim() === '') refuse('it has no "name"');
  const version = manifest.version;
  if (!(isString(version) && version.length > 0 && version.length <= 64 && version.split('.').every((p) => /^[0-9]+$/.test(p)))) {
    refuse('"version" must be dotted numbers of at most 64 characters, such as "1.2.3"; got ' + q(version));
  }
  if (manifest.description !== undefined && !isString(manifest.description)) refuse('"description" must be text');
  if (manifest.default_locale !== undefined && !isString(manifest.default_locale)) refuse('"default_locale" must be text');

  const permissions = manifest.permissions === undefined ? [] : strings(manifest.permissions, 'permissions');
  const optionalPermissions =
    manifest.optional_permissions === undefined ? [] : strings(manifest.optional_permissions, 'optional_permissions');
  const apis = new Set();
  for (const p of [...permissions, ...optionalPermissions]) {
    if (PLAIN_PERMISSIONS.includes(p)) continue;
    if (SWITCHED_APIS.includes(p)) apis.add(p);
    else refuse('permission ' + q(p) + ' is not supported by Tarn; supported: ' + [...PLAIN_PERMISSIONS, ...SWITCHED_APIS].join(', '));
  }
  const hasDnr = [...permissions, ...optionalPermissions].some((p) => p.startsWith('declarativeNetRequest'));
  if (manifest.host_permissions !== undefined) patterns(manifest.host_permissions, 'host_permissions');
  if (manifest.optional_host_permissions !== undefined) patterns(manifest.optional_host_permissions, 'optional_host_permissions');

  const injected = { budget: MAX_INJECTED_BYTES };
  const contentFile = (path) => {
    const data = files.get(path);
    if (!data || data.length > MAX_SCRIPT_BYTES || data.length > injected.budget) {
      errors.push(
        'content script file ' +
          q(path) +
          ' is ' +
          (data ? 'too large (limit 4 MiB each, 16 MiB in all)' : 'missing') +
          ' (' +
          MOD_RS +
          ': parse)',
      );
      return;
    }
    injected.budget -= data.length;
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(data);
    } catch {
      errors.push('content script file ' + q(path) + ' is not UTF-8 (' + MOD_RS + ': parse)');
    }
  };
  const mustExist = (path, what) => {
    if (path !== null && !files.has(path)) {
      errors.push(q(what) + ' names ' + q(path) + ', which is missing from the package (' + MOD_RS + ': parse)');
    }
  };

  if (manifest.content_scripts !== undefined) {
    const list = manifest.content_scripts;
    if (!Array.isArray(list) || list.length > MAX_CONTENT_SCRIPTS) {
      refuse('"content_scripts" must be a short list of at most ' + MAX_CONTENT_SCRIPTS);
    } else {
      for (const entry of list) {
        const script = object(entry, 'content_scripts', SCRIPT_KEYS);
        if (!script) continue;
        if (script.matches === undefined || strings(script.matches, 'matches').length === 0) refuse('every content script needs "matches"');
        else patterns(script.matches, 'matches');
        if (script.exclude_matches !== undefined) patterns(script.exclude_matches, 'exclude_matches');
        const js = script.js === undefined ? [] : paths(script.js, 'js');
        const css = script.css === undefined ? [] : paths(script.css, 'css');
        if (script.run_at !== undefined && !['document_start', 'document_end', 'document_idle'].includes(script.run_at)) {
          refuse('"run_at" must be document_start, document_end or document_idle');
        }
        if (script.all_frames !== undefined && typeof script.all_frames !== 'boolean') refuse('"all_frames" must be true or false');
        if (script.world !== undefined && !['ISOLATED', 'MAIN'].includes(script.world)) {
          refuse('a content script\'s "world" must be ISOLATED or MAIN');
        }
        if (['match_about_blank', 'match_origin_as_fallback'].some((k) => script[k] !== undefined && typeof script[k] !== 'boolean')) {
          refuse('"match_about_blank" and "match_origin_as_fallback" must be true or false');
        }
        if (js.length === 0 && css.length === 0) refuse('a content script names no "js" or "css"');
        if (script.world !== 'MAIN') [...js, ...css].forEach(contentFile);
      }
    }
  }

  if (manifest.declarative_net_request !== undefined) {
    const dnr = object(manifest.declarative_net_request, 'declarative_net_request', ['rule_resources']);
    if (dnr) {
      if (!hasDnr) refuse('"declarative_net_request" needs the "declarativeNetRequest" permission');
      if (!Array.isArray(dnr.rule_resources)) refuse('"declarative_net_request.rule_resources" must be a list');
      else {
        let enabled = 0;
        for (const resource of dnr.rule_resources) {
          const r = object(resource, 'declarative_net_request.rule_resources', ['id', 'enabled', 'path']);
          if (!r) continue;
          const safe = packagePath(r.path);
          if (safe === null || !isString(r.id)) refuse('a rule resource needs an "id" and a safe "path"');
          if (typeof r.enabled !== 'boolean') refuse('a rule resource\'s "enabled" must be true or false');
          if (r.enabled === true && safe !== null) {
            enabled += 1;
            const data = files.get(safe);
            if (!data || data.length > MAX_RULE_BYTES) {
              errors.push('the rule file ' + q(safe) + ' is missing or larger than 4 MiB (' + MOD_RS + ': parse)');
            }
          }
        }
        if (enabled > MAX_RULE_FILES) refuse('at most ' + MAX_RULE_FILES + ' rule files may be enabled');
      }
    }
  }

  const checkedIcons = [];
  if (manifest.action !== undefined) {
    const action = object(manifest.action, 'action', ACTION_KEYS);
    if (action) {
      if (action.default_popup !== undefined) mustExist(safePath(action.default_popup, 'default_popup'), 'default_popup');
      if (action.default_title !== undefined && !isString(action.default_title)) refuse('"default_title" must be text');
      if (action.default_icon !== undefined) checkedIcons.push(...icons(action.default_icon, 'default_icon'));
    }
  }

  if (manifest.options_ui !== undefined) {
    const options = object(manifest.options_ui, 'options_ui', ['page', 'open_in_tab']);
    if (options) {
      if (options.open_in_tab !== undefined && typeof options.open_in_tab !== 'boolean') refuse('"open_in_tab" must be true or false');
      const page = packagePath(options.page);
      if (page === null) refuse('the options page names an unsafe path');
      mustExist(page, 'options_ui.page');
    }
  } else if (manifest.options_page !== undefined) {
    const page = packagePath(manifest.options_page);
    if (page === null) refuse('the options page names an unsafe path');
    mustExist(page, 'options_page');
  }

  if (manifest.content_security_policy !== undefined) {
    const csp = object(manifest.content_security_policy, 'content_security_policy', CSP_KEYS);
    if (csp) for (const [key, policy] of Object.entries(csp)) if (!isString(policy)) refuse(q(key) + ' must be text');
  }

  if (manifest.web_accessible_resources !== undefined) {
    const list = manifest.web_accessible_resources;
    if (!Array.isArray(list) || list.length > MAX_LIST) refuse('"web_accessible_resources" must be a short list');
    else {
      for (const entry of list) {
        const resource = object(entry, 'web_accessible_resources', RESOURCE_KEYS);
        if (!resource) continue;
        for (const key of ['resources', 'matches', 'extension_ids']) if (resource[key] !== undefined) strings(resource[key], key);
        if (resource.use_dynamic_url !== undefined && typeof resource.use_dynamic_url !== 'boolean') {
          refuse('"use_dynamic_url" must be true or false');
        }
      }
    }
  }

  if (manifest.storage !== undefined) {
    const storage = object(manifest.storage, 'storage', ['managed_schema']);
    if (storage && storage.managed_schema !== undefined && packagePath(storage.managed_schema) === null) {
      refuse('"storage.managed_schema" names an unsafe path');
    }
  }

  if (manifest.background !== undefined) {
    const background = object(manifest.background, 'background', BACKGROUND_KEYS);
    if (background) {
      const script = packagePath(background.service_worker);
      if (script === null || !/^[A-Za-z0-9._/-]+$/.test(script)) {
        refuse(
          '"background.service_worker" must name a script by a plain path of letters, digits, ".", "_", "/" and "-"; "scripts" alone is not supported',
        );
      } else mustExist(script, 'background.service_worker');
      if (background.scripts !== undefined) strings(background.scripts, 'background.scripts');
      if (background.type !== undefined && !['classic', 'module'].includes(background.type)) {
        refuse('"background.type" must be classic or module');
      }
    }
  }

  if (manifest.side_panel !== undefined) {
    const panel = object(manifest.side_panel, 'side_panel', ['default_path']);
    if (panel) {
      if (!apis.has('sidePanel')) refuse('"side_panel" needs the "sidePanel" permission');
      if (panel.default_path !== undefined) mustExist(safePath(panel.default_path, 'side_panel.default_path'), 'side_panel.default_path');
    }
  }

  if (manifest.commands !== undefined) {
    const map = manifest.commands;
    if (!isObject(map) || Object.keys(map).length > MAX_COMMANDS) {
      refuse('"commands" must be an object of at most ' + MAX_COMMANDS + ' commands');
    } else {
      for (const [name, entry] of Object.entries(map)) {
        if (name === '' || [...name].length > 64 || hasControl(name)) refuse('a command name must be 1 to 64 characters');
        const command = object(entry, 'commands', COMMAND_KEYS);
        if (!command) continue;
        if (command.global !== undefined && typeof command.global !== 'boolean') refuse('a command\'s "global" must be true or false');
        if (command.description !== undefined && !isString(command.description)) refuse('"description" must be text');
        if (command.suggested_key !== undefined) {
          const suggested = object(command.suggested_key, 'commands.suggested_key', SUGGESTED_KEYS);
          if (suggested) {
            for (const [platform, text] of Object.entries(suggested)) {
              const why = shortcutError(text, platform);
              if (why) errors.push('command ' + q(name) + ': ' + why);
            }
          }
        }
      }
    }
  }

  if (manifest.icons !== undefined) checkedIcons.push(...icons(manifest.icons, 'icons'));
  for (const { path } of checkedIcons) {
    const data = files.get(path);
    if (!data) {
      errors.push('icon ' + q(path) + ' is missing from the package (' + EXTENSIONS_RS + ': png_icon)');
      continue;
    }
    const why = pngError(path, data);
    if (why) errors.push(why);
  }

  const keys = loadMessages(manifest, files, errors);
  if (keys) {
    const missing = new Set();
    for (const text of collectStrings(manifest)) {
      const m = /^__MSG_(.*)__$/.exec(text);
      if (m && !keys.has(m[1].toLowerCase())) missing.add(m[1]);
    }
    for (const name of missing) {
      errors.push(
        '__MSG_' +
          name +
          '__ does not resolve: "default_locale" has no message named ' +
          q(name) +
          ', matched case-insensitively (' +
          I18N_RS +
          ': localize)',
      );
    }
  } else if (manifest.default_locale === undefined) {
    const uses = collectStrings(manifest).filter((t) => /^__MSG_.*__$/.test(t));
    if (uses.length > 0) errors.push(uses[0] + ' needs "default_locale" and _locales/<locale>/messages.json (' + I18N_RS + ': load)');
  }

  return errors;
}

export function warnManifest(manifest, { files = new Map() } = {}) {
  const warnings = [];
  if (!isObject(manifest)) return warnings;
  const warn = (what, why) => warnings.push(what + ' ' + why);
  for (const key of ['update_url', 'key', 'minimum_chrome_version', 'version_name', '$schema']) {
    if (manifest[key] !== undefined) warn(q(key), 'is accepted but ignored by Tarn (' + MANIFEST_RS + ': INERT_TEXT)');
  }
  if (manifest.content_security_policy !== undefined) {
    warn('"content_security_policy"', 'is accepted but ignored: Tarn applies its own policy (' + MANIFEST_RS + ': CSP_KEYS)');
  }
  if (manifest.web_accessible_resources !== undefined) {
    warn('"web_accessible_resources"', 'is accepted but grants nothing in Tarn (' + MANIFEST_RS + ')');
  }
  if (manifest.incognito !== undefined) warn('"incognito"', 'is accepted but has no effect in Tarn (' + MANIFEST_RS + ')');
  if (manifest.offline_enabled !== undefined) warn('"offline_enabled"', 'is accepted but has no effect in Tarn (' + MANIFEST_RS + ')');
  if (manifest.background?.scripts !== undefined) {
    warn('"background.scripts"', 'is accepted but ignored: only "service_worker" runs (' + MANIFEST_RS + ')');
  }
  if (Array.isArray(manifest.optional_host_permissions) && manifest.optional_host_permissions.length > 0) {
    warn('"optional_host_permissions"', 'are listed but never granted by Tarn (' + MANIFEST_RS + ': optional_hosts)');
  }
  for (const p of [...(manifest.permissions ?? []), ...(manifest.optional_permissions ?? [])]) {
    if (p === 'offscreen' || p === 'userScripts') {
      warn('permission ' + q(p), 'is accepted but grants nothing in Tarn (' + MANIFEST_RS + ')');
    }
  }
  if (Array.isArray(manifest.content_scripts)) {
    for (const script of manifest.content_scripts) {
      if (script?.world === 'MAIN') {
        warn('a content script with "world": "MAIN"', 'is kept but never run (' + MANIFEST_RS + ': main_world, docs/threat-model.md S18)');
      }
    }
  }
  if (isObject(manifest.commands)) {
    for (const [name, entry] of Object.entries(manifest.commands)) {
      if (entry?.global !== undefined) {
        warn(
          'command ' + q(name) + ' "global"',
          'is accepted but Tarn binds shortcuts only inside the browser (' + MANIFEST_RS + ': COMMAND_KEYS)',
        );
      }
    }
  }
  const icons = [manifest.icons, manifest.action?.default_icon].filter(isObject);
  for (const map of icons) {
    for (const [size, path] of Object.entries(map)) {
      const data = files.get(packagePath(path) ?? '');
      if (data && pngError(path, data) === null && data.readUInt32BE(16) !== Number(size)) {
        warn('icon ' + q(path), 'is ' + data.readUInt32BE(16) + 'px wide but is listed as size ' + size);
      }
    }
  }
  return warnings;
}

export function readPackage(dir) {
  const files = new Map();
  const walk = (current, prefix) => {
    for (const entry of readdirSync(current).sort()) {
      if (entry.startsWith('.')) continue;
      const full = join(current, entry);
      const stat = statSync(full);
      const name = prefix + entry;
      if (stat.isDirectory()) walk(full, name + '/');
      else if (stat.isFile()) files.set(name, readFileSync(full));
    }
  };
  walk(dir, '');
  return files;
}

export function checkDirectory(dir) {
  const files = readPackage(dir);
  const errors = checkPackage(files);
  const raw = files.get('manifest.json');
  let manifest = null;
  if (raw) {
    try {
      manifest = JSON.parse(raw.toString('utf8'));
    } catch {
      manifest = null;
    }
  }
  if (manifest !== null) errors.push(...checkManifest(manifest, { files }));
  const warnings = manifest !== null ? warnManifest(manifest, { files }) : [];
  return { errors: [...new Set(errors)], warnings };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const dir = resolve(process.argv[2] ?? 'src');
  const { errors, warnings } = checkDirectory(dir);
  for (const w of warnings) console.log('⚠ ' + w);
  for (const e of errors) console.log('✖ ' + e);
  if (errors.length > 0) process.exit(1);
  console.log('✔ manifest and package are valid for Tarn runtime ' + RUNTIME);
}
