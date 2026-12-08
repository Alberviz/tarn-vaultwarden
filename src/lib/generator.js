import { EFF_WORDS } from './eff-wordlist.js';

const AMBIGUOUS = new Set(['I', 'l', '1', 'O', '0']);

const SETS = Object.freeze({
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  digits: '0123456789',
  symbols: '!@#$%^&*',
});

export const PASS_SEPARATORS = Object.freeze(['-', ' ', '.', '_', '']);

export const GENERATOR_DEFAULTS = Object.freeze({
  mode: 'password',
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  avoidAmbiguous: false,
  minDigits: 1,
  minSymbols: 1,
  words: 5,
  separator: '-',
  capitalize: true,
  includeNumber: false,
});

function randomInt(max) {
  if (!Number.isInteger(max) || max <= 0) throw new RangeError('max must be a positive integer');
  if (max === 1) return 0;
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let value;
  do {
    globalThis.crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % max;
}

function pickChar(charset) {
  return charset[randomInt(charset.length)];
}

function shuffle(items) {
  for (let i = items.length - 1; i > 0; i -= 1) {
    const j = randomInt(i + 1);
    [items[i], items[j]] = [items[j], items[i]];
  }
  return items;
}

function clampInt(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

function cleanSet(chars, avoidAmbiguous) {
  if (!avoidAmbiguous) return chars;
  return [...chars].filter((c) => !AMBIGUOUS.has(c)).join('');
}

export function sanitizeGeneratorOptions(raw = {}) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const mode = src.mode === 'passphrase' ? 'passphrase' : 'password';
  const length = clampInt(src.length, 5, 128, GENERATOR_DEFAULTS.length);
  const uppercase = src.uppercase === undefined ? GENERATOR_DEFAULTS.uppercase : Boolean(src.uppercase);
  const lowercase = src.lowercase === undefined ? GENERATOR_DEFAULTS.lowercase : Boolean(src.lowercase);
  const digits = src.digits === undefined ? GENERATOR_DEFAULTS.digits : Boolean(src.digits);
  const symbols = src.symbols === undefined ? GENERATOR_DEFAULTS.symbols : Boolean(src.symbols);
  const hasAny = uppercase || lowercase || digits || symbols;
  const avoidAmbiguous = Boolean(src.avoidAmbiguous);
  const minDigits = digits ? clampInt(src.minDigits, 0, 9, GENERATOR_DEFAULTS.minDigits) : 0;
  const minSymbols = symbols ? clampInt(src.minSymbols, 0, 9, GENERATOR_DEFAULTS.minSymbols) : 0;
  const words = clampInt(src.words, 3, 10, GENERATOR_DEFAULTS.words);
  const separator = PASS_SEPARATORS.includes(src.separator) ? src.separator : GENERATOR_DEFAULTS.separator;
  const capitalize = src.capitalize === undefined ? GENERATOR_DEFAULTS.capitalize : Boolean(src.capitalize);
  const includeNumber = Boolean(src.includeNumber);
  return {
    mode,
    length,
    uppercase,
    lowercase: hasAny ? lowercase : true,
    digits,
    symbols,
    avoidAmbiguous,
    minDigits,
    minSymbols,
    words,
    separator,
    capitalize,
    includeNumber,
  };
}

function activeCharsets(options) {
  const active = [];
  if (options.uppercase) active.push({ key: 'uppercase', chars: cleanSet(SETS.uppercase, options.avoidAmbiguous), min: 1 });
  if (options.lowercase) active.push({ key: 'lowercase', chars: cleanSet(SETS.lowercase, options.avoidAmbiguous), min: 1 });
  if (options.digits) {
    active.push({ key: 'digits', chars: cleanSet(SETS.digits, options.avoidAmbiguous), min: Math.max(1, options.minDigits) });
  }
  if (options.symbols) {
    active.push({ key: 'symbols', chars: cleanSet(SETS.symbols, options.avoidAmbiguous), min: Math.max(1, options.minSymbols) });
  }
  return active;
}

export function generatePassword(rawOptions = {}) {
  const options = sanitizeGeneratorOptions(rawOptions);
  const active = activeCharsets(options);
  const required = [];
  for (const group of active) {
    if (required.length < options.length) {
      required.push(pickChar(group.chars));
    }
  }
  for (const group of active) {
    for (let i = 1; i < group.min && required.length < options.length; i += 1) {
      required.push(pickChar(group.chars));
    }
  }
  const pool = active.map((g) => g.chars).join('');
  while (required.length < options.length) required.push(pickChar(pool));
  return shuffle(required).join('');
}

export function generatePassphrase(rawOptions = {}) {
  const options = sanitizeGeneratorOptions({ ...rawOptions, mode: 'passphrase' });
  const chosen = [];
  for (let i = 0; i < options.words; i += 1) {
    let word = EFF_WORDS[randomInt(EFF_WORDS.length)];
    if (options.capitalize) word = word[0].toUpperCase() + word.slice(1);
    chosen.push(word);
  }
  if (options.includeNumber) {
    const idx = randomInt(chosen.length);
    chosen[idx] = `${chosen[idx]}${randomInt(10)}`;
  }
  return chosen.join(options.separator);
}

export function generateSecret(rawOptions = {}) {
  const options = sanitizeGeneratorOptions(rawOptions);
  return options.mode === 'passphrase' ? generatePassphrase(options) : generatePassword(options);
}

export function classifyChar(ch) {
  if (/[0-9]/.test(ch)) return 'digit';
  if (/[^A-Za-z0-9\s]/.test(ch)) return 'symbol';
  return 'letter';
}

export function estimateEntropy(rawOptions = {}) {
  const options = sanitizeGeneratorOptions(rawOptions);
  if (options.mode === 'passphrase') {
    const wordBits = options.words * Math.log2(EFF_WORDS.length);
    const numBits = options.includeNumber ? Math.log2(10 * options.words) : 0;
    return Math.round(wordBits + numBits);
  }
  const poolSize = activeCharsets(options).reduce((sum, g) => sum + g.chars.length, 0);
  return Math.round(options.length * Math.log2(Math.max(1, poolSize)));
}
