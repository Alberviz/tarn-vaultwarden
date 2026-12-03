import { concatBytes, fromBase64, fromUtf8, toBase64, utf8, wipe } from './encoding.js';

const subtle = globalThis.crypto.subtle;

export const EncType = Object.freeze({
  AesCbc256_B64: 0,
  AesCbc128_HmacSha256_B64: 1,
  AesCbc256_HmacSha256_B64: 2,
  Rsa2048_OaepSha256_B64: 3,
  Rsa2048_OaepSha1_B64: 4,
  Rsa2048_OaepSha256_HmacSha256_B64: 5,
  Rsa2048_OaepSha1_HmacSha256_B64: 6,
});

export const KdfType = Object.freeze({ PBKDF2_SHA256: 0, Argon2id: 1 });

export class CryptoError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}

export function randomBytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function parseEncString(value) {
  if (typeof value !== 'string' || value.length === 0) throw new CryptoError('Empty encrypted value', 'enc-empty');
  const dot = value.indexOf('.');
  let type;
  let body;
  if (dot > 0 && /^\d+$/.test(value.slice(0, dot))) {
    type = Number(value.slice(0, dot));
    body = value.slice(dot + 1);
  } else {
    body = value;
    type = body.split('|').length === 3 ? EncType.AesCbc128_HmacSha256_B64 : EncType.AesCbc256_B64;
  }
  const parts = body.split('|');
  switch (type) {
    case EncType.AesCbc256_B64:
      if (parts.length !== 2) break;
      return { type, iv: fromBase64(parts[0]), data: fromBase64(parts[1]), mac: null };
    case EncType.AesCbc128_HmacSha256_B64:
    case EncType.AesCbc256_HmacSha256_B64:
      if (parts.length !== 3) break;
      return { type, iv: fromBase64(parts[0]), data: fromBase64(parts[1]), mac: fromBase64(parts[2]) };
    case EncType.Rsa2048_OaepSha256_B64:
    case EncType.Rsa2048_OaepSha1_B64:
      if (parts.length !== 1) break;
      return { type, iv: null, data: fromBase64(parts[0]), mac: null };
    case EncType.Rsa2048_OaepSha256_HmacSha256_B64:
    case EncType.Rsa2048_OaepSha1_HmacSha256_B64:
      if (parts.length !== 2) break;
      return { type, iv: null, data: fromBase64(parts[0]), mac: fromBase64(parts[1]) };
    default:
      throw new CryptoError(`Unsupported encryption type ${type}`, 'enc-type');
  }
  throw new CryptoError('Malformed encrypted value', 'enc-malformed');
}

export class SymmetricKey {
  #encKey;
  #macKey;

  constructor(encKey, macKey) {
    this.#encKey = encKey;
    this.#macKey = macKey;
    Object.freeze(this);
  }

  static async fromBytes(bytes) {
    if (bytes.length !== 32 && bytes.length !== 64) {
      throw new CryptoError(`Invalid symmetric key length ${bytes.length}`, 'key-length');
    }
    const encKey = await subtle.importKey('raw', bytes.subarray(0, 32), { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']);
    const macKey =
      bytes.length === 64
        ? await subtle.importKey('raw', bytes.subarray(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
        : null;
    return new SymmetricKey(encKey, macKey);
  }

  get hasMac() {
    return this.#macKey !== null;
  }

  async decrypt(encString) {
    const parsed = typeof encString === 'string' ? parseEncString(encString) : encString;
    if (parsed.type === EncType.AesCbc256_HmacSha256_B64) {
      if (!this.#macKey) throw new CryptoError('Key has no MAC key', 'key-no-mac');
      const valid = await subtle.verify('HMAC', this.#macKey, parsed.mac, concatBytes(parsed.iv, parsed.data));
      if (!valid) throw new CryptoError('MAC verification failed', 'mac-invalid');
    } else if (parsed.type === EncType.AesCbc256_B64) {
      if (this.#macKey) throw new CryptoError('Refusing unauthenticated ciphertext for a MAC key', 'mac-missing');
    } else {
      throw new CryptoError(`Encryption type ${parsed.type} is not symmetric`, 'enc-type');
    }
    try {
      return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv: parsed.iv }, this.#encKey, parsed.data));
    } catch {
      throw new CryptoError('Decryption failed', 'decrypt-failed');
    }
  }

  async decryptToString(encString) {
    return fromUtf8(await this.decrypt(encString));
  }

  async encrypt(bytes) {
    if (!this.#macKey) throw new CryptoError('Encryption needs a key with a MAC key', 'key-no-mac');
    const iv = randomBytes(16);
    const data = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, this.#encKey, bytes));
    const mac = new Uint8Array(await subtle.sign('HMAC', this.#macKey, concatBytes(iv, data)));
    return `${EncType.AesCbc256_HmacSha256_B64}.${toBase64(iv)}|${toBase64(data)}|${toBase64(mac)}`;
  }

  async encryptString(text) {
    return this.encrypt(utf8(text));
  }
}

export class PrivateKey {
  #sha1;
  #sha256;

  constructor(sha1, sha256) {
    this.#sha1 = sha1;
    this.#sha256 = sha256;
    Object.freeze(this);
  }

  static async fromPkcs8(bytes) {
    try {
      const [sha1, sha256] = await Promise.all(
        ['SHA-1', 'SHA-256'].map((hash) => subtle.importKey('pkcs8', bytes, { name: 'RSA-OAEP', hash }, false, ['decrypt'])),
      );
      return new PrivateKey(sha1, sha256);
    } catch {
      throw new CryptoError('Invalid private key', 'private-key-invalid');
    }
  }

  async decrypt(encString) {
    const parsed = typeof encString === 'string' ? parseEncString(encString) : encString;
    let key;
    switch (parsed.type) {
      case EncType.Rsa2048_OaepSha1_B64:
      case EncType.Rsa2048_OaepSha1_HmacSha256_B64:
        key = this.#sha1;
        break;
      case EncType.Rsa2048_OaepSha256_B64:
      case EncType.Rsa2048_OaepSha256_HmacSha256_B64:
        key = this.#sha256;
        break;
      default:
        throw new CryptoError(`Encryption type ${parsed.type} is not asymmetric`, 'enc-type');
    }
    try {
      return new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, key, parsed.data));
    } catch {
      throw new CryptoError('Decryption failed', 'decrypt-failed');
    }
  }
}

export function normalizeEmail(email) {
  return String(email).trim().toLowerCase();
}

export function normalizeKdf(prelogin) {
  const pick = (...names) => {
    for (const name of names) if (prelogin?.[name] !== undefined && prelogin[name] !== null) return prelogin[name];
    return undefined;
  };
  const type = Number(pick('kdf', 'Kdf') ?? KdfType.PBKDF2_SHA256);
  const iterations = Number(pick('kdfIterations', 'KdfIterations') ?? 600000);
  const memory = pick('kdfMemory', 'KdfMemory');
  const parallelism = pick('kdfParallelism', 'KdfParallelism');
  return {
    type,
    iterations,
    memory: memory === undefined ? null : Number(memory),
    parallelism: parallelism === undefined ? null : Number(parallelism),
  };
}

export async function pbkdf2(password, salt, iterations, bits = 256) {
  const base = await subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, bits));
}

export async function deriveMasterKey(password, email, kdf, { argon2id } = {}) {
  const passwordBytes = utf8(password);
  try {
    if (kdf.type === KdfType.PBKDF2_SHA256) {
      if (!Number.isInteger(kdf.iterations) || kdf.iterations < 5000) {
        throw new CryptoError('PBKDF2 iteration count is too low', 'kdf-weak');
      }
      return await pbkdf2(passwordBytes, utf8(normalizeEmail(email)), kdf.iterations);
    }
    if (kdf.type === KdfType.Argon2id) {
      if (typeof argon2id !== 'function') throw new CryptoError('Argon2id is not supported', 'kdf-unsupported');
      if (kdf.iterations < 2 || kdf.memory < 16 || kdf.parallelism < 1) {
        throw new CryptoError('Argon2id parameters are too weak', 'kdf-weak');
      }
      const salt = new Uint8Array(await subtle.digest('SHA-256', utf8(normalizeEmail(email))));
      return await argon2id({
        password: passwordBytes,
        salt,
        iterations: kdf.iterations,
        memoryKiB: kdf.memory * 1024,
        parallelism: kdf.parallelism,
        hashLength: 32,
      });
    }
    throw new CryptoError(`Unknown KDF type ${kdf.type}`, 'kdf-unsupported');
  } finally {
    wipe(passwordBytes);
  }
}

export async function hashMasterPassword(masterKey, password) {
  const passwordBytes = utf8(password);
  try {
    return toBase64(await pbkdf2(masterKey, passwordBytes, 1));
  } finally {
    wipe(passwordBytes);
  }
}

async function hkdfExpand(prk, info, length) {
  const key = await subtle.importKey('raw', prk, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const infoBytes = utf8(info);
  const out = new Uint8Array(length);
  let previous = new Uint8Array(0);
  for (let offset = 0, counter = 1; offset < length; counter++) {
    previous = new Uint8Array(await subtle.sign('HMAC', key, concatBytes(previous, infoBytes, Uint8Array.of(counter))));
    out.set(previous.subarray(0, Math.min(previous.length, length - offset)), offset);
    offset += previous.length;
  }
  return out;
}

export async function stretchMasterKey(masterKey) {
  const [enc, mac] = await Promise.all([hkdfExpand(masterKey, 'enc', 32), hkdfExpand(masterKey, 'mac', 32)]);
  const stretched = concatBytes(enc, mac);
  wipe(enc);
  wipe(mac);
  return stretched;
}

export async function unlockUserKey(masterKey, encryptedUserKey) {
  const raw = await decryptUserKeyBytes(masterKey, encryptedUserKey);
  try {
    return await SymmetricKey.fromBytes(raw);
  } finally {
    wipe(raw);
  }
}

export async function decryptUserKeyBytes(masterKey, encryptedUserKey) {
  const parsed = parseEncString(encryptedUserKey);
  let wrapping;
  if (parsed.type === EncType.AesCbc256_B64) {
    wrapping = await SymmetricKey.fromBytes(masterKey);
  } else {
    const stretched = await stretchMasterKey(masterKey);
    wrapping = await SymmetricKey.fromBytes(stretched);
    wipe(stretched);
  }
  let raw;
  try {
    raw = await wrapping.decrypt(parsed);
  } catch (error) {
    if (error instanceof CryptoError && (error.code === 'mac-invalid' || error.code === 'decrypt-failed')) {
      throw new CryptoError('Invalid master password', 'wrong-password');
    }
    throw error;
  }
  if (raw.length !== 64) {
    wipe(raw);
    throw new CryptoError('Unexpected user key length', 'key-length');
  }
  return raw;
}

export async function unwrapSymmetricKey(wrappingKey, encString) {
  const raw = await wrappingKey.decrypt(encString);
  try {
    return await SymmetricKey.fromBytes(raw);
  } finally {
    wipe(raw);
  }
}

export async function unwrapPrivateKey(userKey, encString) {
  const pkcs8 = await userKey.decrypt(encString);
  try {
    return await PrivateKey.fromPkcs8(pkcs8);
  } finally {
    wipe(pkcs8);
  }
}

export async function unwrapOrganizationKey(privateKey, encString) {
  const raw = await privateKey.decrypt(encString);
  try {
    return await SymmetricKey.fromBytes(raw);
  } finally {
    wipe(raw);
  }
}
