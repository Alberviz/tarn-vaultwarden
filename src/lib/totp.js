import { fromBase32 } from './encoding.js';

const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';
const ALGORITHMS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export class TotpError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TotpError';
  }
}

export function parseTotp(value) {
  const text = String(value ?? '').trim();
  if (!text) throw new TotpError('Empty TOTP secret');
  if (/^steam:\/\//i.test(text)) {
    return { secret: fromBase32(text.slice(8)), algorithm: 'SHA-1', digits: 5, period: 30, steam: true };
  }
  if (/^otpauth:\/\//i.test(text)) {
    let url;
    try {
      url = new URL(text);
    } catch {
      throw new TotpError('Invalid otpauth URI');
    }
    if (url.host.toLowerCase() !== 'totp' && !url.pathname.toLowerCase().startsWith('//totp')) {
      throw new TotpError('Only time-based codes are supported');
    }
    const params = url.searchParams;
    const secret = params.get('secret');
    if (!secret) throw new TotpError('The otpauth URI has no secret');
    const algorithmName = (params.get('algorithm') || 'SHA1').toUpperCase();
    const algorithm = ALGORITHMS[algorithmName];
    if (!algorithm) throw new TotpError(`Unsupported algorithm ${algorithmName}`);
    const digits = Number(params.get('digits') || 6);
    const period = Number(params.get('period') || 30);
    if (!Number.isInteger(digits) || digits < 1 || digits > 10) throw new TotpError('Invalid digit count');
    if (!Number.isInteger(period) || period < 1) throw new TotpError('Invalid period');
    const issuer = params.get('issuer') || null;
    return { secret: fromBase32(secret), algorithm, digits, period, steam: false, issuer };
  }
  return { secret: fromBase32(text), algorithm: 'SHA-1', digits: 6, period: 30, steam: false };
}

function counterBytes(counter) {
  const bytes = new Uint8Array(8);
  let value = counter;
  for (let i = 7; i >= 0; i--) {
    bytes[i] = value % 256;
    value = Math.floor(value / 256);
  }
  return bytes;
}

export async function hotp(secret, counter, { algorithm = 'SHA-1', digits = 6, steam = false } = {}) {
  const key = await globalThis.crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: algorithm }, false, ['sign']);
  const mac = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, counterBytes(counter)));
  const offset = mac[mac.length - 1] & 0x0f;
  const binary = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  if (steam) {
    let code = '';
    let value = binary;
    for (let i = 0; i < digits; i++) {
      code += STEAM_ALPHABET[value % STEAM_ALPHABET.length];
      value = Math.floor(value / STEAM_ALPHABET.length);
    }
    return code;
  }
  return String(binary % 10 ** digits).padStart(digits, '0');
}

export async function totp(value, now = Date.now()) {
  const config = typeof value === 'string' ? parseTotp(value) : value;
  const seconds = Math.floor(now / 1000);
  const counter = Math.floor(seconds / config.period);
  const code = await hotp(config.secret, counter, config);
  return { code, period: config.period, remaining: config.period - (seconds % config.period) };
}
