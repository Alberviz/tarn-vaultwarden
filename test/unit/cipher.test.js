import test from 'node:test';
import assert from 'node:assert/strict';
import { buildNewCipher, buildUpdatedCipher, decryptCipherForEdit } from '../../src/lib/cipher.js';
import { randomBytes, SymmetricKey } from '../../src/lib/crypto.js';
import { ApiError, BitwardenClient } from '../../src/lib/api.js';
import { compactSync, SessionStore, withAuth } from '../../src/lib/session.js';
import { CipherType, Vault } from '../../src/lib/vault.js';
import { createAccount, rsaEncrypt } from '../helpers/account.js';

class MemoryArea {
  data = new Map();
  async get(keys) {
    const list = typeof keys === 'string' ? [keys] : keys;
    return Object.fromEntries(list.filter((k) => this.data.has(k)).map((k) => [k, structuredClone(this.data.get(k))]));
  }
  async set(items) {
    for (const [k, v] of Object.entries(items)) this.data.set(k, structuredClone(v));
  }
  async remove(keys) {
    for (const k of typeof keys === 'string' ? [keys] : keys) this.data.delete(k);
  }
}

async function makeFixtureVault() {
  const account = await createAccount({ email: 'alice@example.com', password: 'master-password' });
  const orgKeyBytes = randomBytes(64);
  const orgKey = await SymmetricKey.fromBytes(orgKeyBytes);
  const sync = {
    profile: {
      id: 'user-1',
      email: 'alice@example.com',
      privateKey: account.encryptedPrivateKey,
      organizations: [{ id: 'org-1', name: 'Acme', key: await rsaEncrypt(account.publicKey, orgKeyBytes) }],
    },
    folders: [{ id: 'folder-1', name: await account.userKey.encryptString('Work') }],
    collections: [
      { id: 'col-1', organizationId: 'org-1', name: await orgKey.encryptString('Engineering'), readOnly: false, hidePasswords: false },
      { id: 'col-2', organizationId: 'org-1', name: await orgKey.encryptString('ReadOnly'), readOnly: true, hidePasswords: true },
    ],
    ciphers: [],
  };
  const compacted = compactSync(sync);
  const vault = await Vault.open(account.userKey, compacted);
  return { account, orgKey, vault };
}

test('Vault.open decrypts folders, organizations and collections using orgKey', async () => {
  const { vault } = await makeFixtureVault();
  assert.equal(vault.profileId, 'user-1');
  assert.deepEqual(vault.folders(), [{ id: 'folder-1', name: 'Work' }]);
  assert.deepEqual(vault.organizations(), [{ id: 'org-1', name: 'Acme' }]);
  assert.deepEqual(
    vault.collections('org-1').map((c) => ({ id: c.id, name: c.name, readOnly: c.readOnly })),
    [
      { id: 'col-1', name: 'Engineering', readOnly: false },
      { id: 'col-2', name: 'ReadOnly', readOnly: true },
    ],
  );
});

test('buildNewCipher encrypts with a fresh itemKey and encodes empty optional fields as null', async () => {
  const { vault } = await makeFixtureVault();
  const { cipher, collectionIds } = await buildNewCipher(vault, {
    type: CipherType.Login,
    name: 'Example',
    notes: '',
    folderId: 'folder-1',
    favorite: true,
    reprompt: true,
    login: { username: 'alice', password: 'secret', totp: '', uris: [{ uri: 'https://example.com', match: null }] },
  });
  assert.deepEqual(collectionIds, []);
  assert.equal(cipher.encryptedFor, 'user-1');
  assert.equal(cipher.notes, null);
  assert.equal(cipher.login.totp, null);
  assert.equal(cipher.reprompt, 1);
  assert.ok(cipher.key && cipher.key.startsWith('2.'));

  const decrypted = await decryptCipherForEdit(vault, { id: 'c-1', ...cipher });
  assert.equal(decrypted.name, 'Example');
  assert.equal(decrypted.login.username, 'alice');
  assert.equal(decrypted.login.password, 'secret');
  assert.deepEqual(decrypted.login.uris, [{ uri: 'https://example.com', match: null }]);
});

test('buildUpdatedCipher preserves fido2Credentials, collectionIds, linkedId, passwordHistory and unedited identity fields', async () => {
  const { account, orgKey, vault } = await makeFixtureVault();
  const itemKeyBytes = randomBytes(64);
  const itemKey = await SymmetricKey.fromBytes(itemKeyBytes);
  const oldPasswordEnc = await itemKey.encryptString('old-pass');
  const existingLogin = {
    id: 'login-1',
    type: CipherType.Login,
    organizationId: 'org-1',
    collectionIds: ['col-1'],
    folderId: 'folder-1',
    key: await orgKey.encrypt(itemKeyBytes),
    name: await itemKey.encryptString('Portal'),
    notes: await itemKey.encryptString('Initial'),
    favorite: false,
    reprompt: 0,
    revisionDate: '2026-12-01T00:00:00Z',
    login: {
      username: await itemKey.encryptString('alice'),
      password: oldPasswordEnc,
      totp: null,
      uris: [{ uri: await itemKey.encryptString('https://portal.example.com'), match: 1 }],
      fido2Credentials: [{ credentialId: 'cred-123', rpId: 'portal.example.com' }],
      autofillOnPageLoad: true,
    },
    fields: [{ type: 3, name: await itemKey.encryptString('Linked'), value: null, linkedId: 100 }],
    passwordHistory: [{ password: await itemKey.encryptString('older-pass'), lastUsedDate: '2026-11-01T00:00:00Z' }],
  };

  const updatedLogin = await buildUpdatedCipher(vault, existingLogin, {
    name: 'Portal Renamed',
    login: { username: 'alice@example.com', password: 'new-pass', uris: [{ uri: 'https://portal.example.com', match: 1 }] },
  });
  assert.equal(updatedLogin.key, existingLogin.key);
  assert.deepEqual(updatedLogin.collectionIds, ['col-1']);
  assert.deepEqual(updatedLogin.login.fido2Credentials, [{ credentialId: 'cred-123', rpId: 'portal.example.com' }]);
  assert.equal(updatedLogin.login.autofillOnPageLoad, true);
  assert.deepEqual(updatedLogin.fields, existingLogin.fields);
  assert.equal(updatedLogin.passwordHistory.length, 2);
  assert.equal(updatedLogin.passwordHistory[0].password, oldPasswordEnc);

  const decryptedLogin = await decryptCipherForEdit(vault, { id: 'login-1', ...updatedLogin });
  assert.equal(decryptedLogin.name, 'Portal Renamed');
  assert.equal(decryptedLogin.login.password, 'new-pass');

  const existingIdentity = {
    id: 'id-1',
    type: CipherType.Identity,
    organizationId: null,
    key: null,
    name: await account.userKey.encryptString('Me'),
    identity: {
      firstName: await account.userKey.encryptString('Alice'),
      lastName: await account.userKey.encryptString('Example'),
      ssn: await account.userKey.encryptString('123-45-6789'),
      passportNumber: await account.userKey.encryptString('P999'),
      licenseNumber: await account.userKey.encryptString('L888'),
      address3: await account.userKey.encryptString('Floor 4'),
    },
  };
  const updatedIdentity = await buildUpdatedCipher(vault, existingIdentity, {
    name: 'Me Updated',
    identity: { firstName: 'Alicia', lastName: 'Example' },
  });
  assert.equal(updatedIdentity.identity.ssn, existingIdentity.identity.ssn);
  assert.equal(updatedIdentity.identity.passportNumber, existingIdentity.identity.passportNumber);
  assert.equal(updatedIdentity.identity.licenseNumber, existingIdentity.identity.licenseNumber);
  assert.equal(updatedIdentity.identity.address3, existingIdentity.identity.address3);
  const decryptedIdentity = await decryptCipherForEdit(vault, { id: 'id-1', ...updatedIdentity });
  assert.equal(decryptedIdentity.identity.firstName, 'Alicia');
  assert.equal(decryptedIdentity.identity.ssn, '123-45-6789');
});

test('withAuth refreshes the access token once on 401 and retries the action', async () => {
  const store = new SessionStore(new MemoryArea());
  await store.save({
    serverUrl: 'https://vault.example.com',
    email: 'alice@example.com',
    userKeyBytes: randomBytes(64),
    tokens: { accessToken: 'stale-token', refreshToken: 'refresh-1', expiresAt: Date.now() + 600_000 },
    sync: null,
  });

  let refreshCalls = 0;
  const client = new BitwardenClient({
    serverUrl: 'https://vault.example.com',
    device: { type: 2, identifier: 'dev-1', name: 'Tarn' },
    clientVersion: '0.1.0',
    fetch: async (url) => {
      if (String(url).endsWith('/connect/token')) {
        refreshCalls += 1;
        return new Response(JSON.stringify({ access_token: 'fresh-token', refresh_token: 'refresh-2', expires_in: 3600 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      throw new Error(`unexpected fetch ${url}`);
    },
  });

  const seenTokens = [];
  const result = await withAuth(client, store, async (token) => {
    seenTokens.push(token);
    if (token === 'stale-token') throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
    return 'ok';
  });

  assert.equal(result, 'ok');
  assert.equal(refreshCalls, 1);
  assert.deepEqual(seenTokens, ['stale-token', 'fresh-token']);
  const meta = await store.meta();
  assert.equal(meta.tokens.accessToken, 'fresh-token');
  assert.equal(meta.tokens.refreshToken, 'refresh-2');
});
