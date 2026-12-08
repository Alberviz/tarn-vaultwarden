import { decryptUserKeyBytes, deriveMasterKey, hashMasterPassword, normalizeKdf, SymmetricKey } from './crypto.js';
import { fromBase64, toBase64, wipe } from './encoding.js';
import { ApiError } from './api.js';
import { field, Vault } from './vault.js';

export const SESSION_KEYS = Object.freeze({ meta: 'session', chunkPrefix: 'sync.' });
const CHUNK_BYTES = 256 * 1024;
const MAX_CACHED_BYTES = 3 * 1024 * 1024;
const REFRESH_MARGIN_MS = 60 * 1000;

const KEEP_CIPHER = [
  'id',
  'type',
  'organizationId',
  'folderId',
  'collectionIds',
  'favorite',
  'edit',
  'viewPassword',
  'reprompt',
  'key',
  'name',
  'notes',
  'login',
  'card',
  'identity',
  'secureNote',
  'sshKey',
  'fields',
  'revisionDate',
  'deletedDate',
];
const KEEP_LOGIN = ['username', 'password', 'totp', 'uris'];

function pick(source, names) {
  const out = {};
  for (const name of names) {
    const value = field(source, name);
    if (value !== undefined && value !== null) out[name] = value;
  }
  return out;
}

export function compactSync(sync) {
  const profile = field(sync, 'profile') ?? {};
  return {
    profile: {
      id: field(profile, 'id') ?? null,
      email: field(profile, 'email') ?? null,
      privateKey: field(profile, 'privateKey') ?? null,
      organizations: (field(profile, 'organizations') ?? []).map((o) => pick(o, ['id', 'name', 'key'])),
    },
    folders: (field(sync, 'folders') ?? []).map((f) => pick(f, ['id', 'name'])),
    collections: (field(sync, 'collections') ?? []).map((c) => pick(c, ['id', 'organizationId', 'name', 'readOnly', 'hidePasswords'])),
    ciphers: (field(sync, 'ciphers') ?? [])
      .filter((c) => !field(c, 'deletedDate'))
      .map((c) => {
        const cipher = pick(c, KEEP_CIPHER);
        const login = field(c, 'login');
        if (login) {
          cipher.login = pick(login, KEEP_LOGIN);
          if (cipher.login.uris) cipher.login.uris = cipher.login.uris.map((u) => pick(u, ['uri', 'match']));
        }
        if (cipher.fields) cipher.fields = cipher.fields.map((f) => pick(f, ['name', 'value', 'type']));
        return cipher;
      }),
  };
}

export async function logIn(client, { email, password, twoFactor = null, newDeviceOtp = null, argon2id, prepared = null }) {
  let masterKey = prepared?.masterKey ?? null;
  let passwordHash = prepared?.passwordHash ?? null;
  let kdf = prepared?.kdf ?? null;
  if (!masterKey) {
    kdf = normalizeKdf(await client.prelogin(email));
    masterKey = await deriveMasterKey(password, email, kdf, { argon2id });
    passwordHash = await hashMasterPassword(masterKey, password);
  }
  try {
    const token = await client.token({ email, passwordHash, twoFactor, newDeviceOtp });
    const encryptedUserKey = field(token, 'key');
    if (!encryptedUserKey) throw new ApiError('The server sent no account key', { code: 'token' });
    const userKeyBytes = await decryptUserKeyBytes(masterKey, encryptedUserKey);
    wipe(masterKey);
    return {
      userKeyBytes,
      encryptedUserKey,
      kdf,
      tokens: {
        accessToken: token.access_token,
        refreshToken: token.refresh_token ?? null,
        expiresAt: Date.now() + Number(token.expires_in ?? 3600) * 1000,
      },
      rememberToken: field(token, 'twoFactorToken') ?? null,
    };
  } catch (error) {
    if (error instanceof ApiError && ['two-factor-required', 'two-factor-invalid', 'new-device-otp'].includes(error.code)) {
      error.prepared = { masterKey, passwordHash, kdf };
    } else {
      wipe(masterKey);
    }
    throw error;
  }
}

export class SessionStore {
  #area;

  constructor(area) {
    this.#area = area;
  }

  async save({ serverUrl, email, userKeyBytes, encryptedUserKey = null, kdf = null, tokens, sync, unlockedAt = Date.now() }) {
    const json = sync ? JSON.stringify(compactSync(sync)) : null;
    const chunks = [];
    if (json && json.length <= MAX_CACHED_BYTES) {
      for (let i = 0; i < json.length; i += CHUNK_BYTES) chunks.push(json.slice(i, i + CHUNK_BYTES));
    }
    await this.clear();
    const items = {};
    chunks.forEach((chunk, i) => {
      items[`${SESSION_KEYS.chunkPrefix}${i}`] = chunk;
    });
    items[SESSION_KEYS.meta] = {
      serverUrl,
      email,
      userKey: toBase64(userKeyBytes),
      encryptedUserKey,
      kdf,
      tokens,
      chunks: chunks.length,
      syncedAt: chunks.length ? Date.now() : null,
      unlockedAt,
      lastUsedAt: Date.now(),
    };
    await this.#area.set(items);
  }

  async meta() {
    const { [SESSION_KEYS.meta]: meta } = await this.#area.get(SESSION_KEYS.meta);
    return meta ?? null;
  }

  async touch() {
    const meta = await this.meta();
    if (meta) await this.#area.set({ [SESSION_KEYS.meta]: { ...meta, lastUsedAt: Date.now() } });
  }

  async updateTokens(tokens) {
    const meta = await this.meta();
    if (meta) await this.#area.set({ [SESSION_KEYS.meta]: { ...meta, tokens } });
  }

  async cachedSync(meta) {
    if (!meta?.chunks) return null;
    const keys = Array.from({ length: meta.chunks }, (_, i) => `${SESSION_KEYS.chunkPrefix}${i}`);
    const stored = await this.#area.get(keys);
    if (keys.some((k) => typeof stored[k] !== 'string')) return null;
    try {
      return JSON.parse(keys.map((k) => stored[k]).join(''));
    } catch {
      return null;
    }
  }

  async clear() {
    const meta = await this.meta();
    const keys = [SESSION_KEYS.meta];
    for (let i = 0; i < (meta?.chunks ?? 0); i++) keys.push(`${SESSION_KEYS.chunkPrefix}${i}`);
    await this.#area.remove(keys);
  }
}

async function refreshAccessToken(client, store, meta) {
  const { tokens } = meta;
  if (!tokens?.refreshToken) throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
  let fresh;
  try {
    fresh = await client.refresh(tokens.refreshToken);
  } catch (error) {
    if (error instanceof ApiError && error.code !== 'network') {
      throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
    }
    throw error;
  }
  const next = {
    accessToken: fresh.access_token,
    refreshToken: fresh.refresh_token ?? tokens.refreshToken,
    expiresAt: Date.now() + Number(fresh.expires_in ?? 3600) * 1000,
  };
  await store.updateTokens(next);
  return next.accessToken;
}

export async function accessToken(client, store, meta) {
  const { tokens } = meta;
  if (tokens.expiresAt - REFRESH_MARGIN_MS > Date.now()) return tokens.accessToken;
  return refreshAccessToken(client, store, meta);
}

export async function withAuth(client, store, action) {
  const meta = await store.meta();
  if (!meta) throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
  const token = await accessToken(client, store, meta);
  try {
    return await action(token);
  } catch (error) {
    if (!(error instanceof ApiError) || (error.status !== 401 && error.code !== 'unauthorized')) throw error;
    const freshMeta = (await store.meta()) ?? meta;
    const nextToken = await refreshAccessToken(client, store, freshMeta);
    return action(nextToken);
  }
}

export async function verifyMasterPassword(meta, password, { argon2id } = {}) {
  if (!meta?.encryptedUserKey || !meta?.kdf) return false;
  const masterKey = await deriveMasterKey(password, meta.email, meta.kdf, { argon2id });
  try {
    wipe(await decryptUserKeyBytes(masterKey, meta.encryptedUserKey));
    return true;
  } catch {
    return false;
  } finally {
    wipe(masterKey);
  }
}

export async function openVault(meta, sync) {
  const raw = fromBase64(meta.userKey);
  try {
    const userKey = await SymmetricKey.fromBytes(raw);
    return await Vault.open(userKey, sync);
  } finally {
    wipe(raw);
  }
}
