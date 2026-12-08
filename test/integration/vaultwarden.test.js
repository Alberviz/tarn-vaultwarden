import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { BitwardenClient } from '../../src/lib/api.js';
import { buildNewCipher, buildUpdatedCipher, decryptCipherForEdit } from '../../src/lib/cipher.js';
import { logIn, openVault, SessionStore, accessToken, verifyMasterPassword, withAuth } from '../../src/lib/session.js';
import { CipherType } from '../../src/lib/vault.js';
import { totp } from '../../src/lib/totp.js';
import { TestServer } from './server.js';

const SERVER = process.env.VAULTWARDEN_URL;
const skip = SERVER ? false : 'set VAULTWARDEN_URL (see scripts/test-integration.sh)';
const run = Date.now().toString(36);

const device = { type: 2, identifier: '6f1c1d4e-2a4b-4c5d-8e9f-0a1b2c3d4e5f', name: 'Tarn' };
const client = (fetch) => new BitwardenClient({ serverUrl: SERVER, device, clientVersion: '2026.1.0', ...(fetch && { fetch }) });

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

let server;
let account;

before(async () => {
  if (skip) return;
  server = new TestServer(SERVER);
  account = await server.register({ email: `user-${run}@example.com`, password: 'integration master password' });
  await server.seed(account);
});

test('logs in, syncs and decrypts personal, item-key and organisation entries', { skip }, async () => {
  const api = client();
  const session = await logIn(api, { email: account.email, password: account.password });
  const sync = await api.sync(session.tokens.accessToken);
  const store = new SessionStore(new MemoryArea());
  await store.save({ ...session, serverUrl: SERVER, email: account.email, sync });

  const meta = await store.meta();
  assert.equal(await verifyMasterPassword(meta, account.password), true);
  assert.equal(await verifyMasterPassword(meta, 'not it'), false);
  const vault = await openVault(meta, await store.cachedSync(meta));
  const names = vault.list().map((s) => s.name);
  assert.deepEqual(names, ['Example', 'Example admin', 'Item key entry', 'Other site', 'Shared streaming', 'Visa', 'Wifi']);

  const example = vault.list().find((s) => s.name === 'Example');
  assert.equal(example.username, 'alice@example.com');
  assert.equal(example.folder, 'Work');
  assert.ok(example.hasTotp);
  assert.equal(await vault.reveal(example.id, 'password'), 'hunter2');
  assert.equal(await vault.reveal(example.id, 'notes'), 'A note');
  const code = await totp(await vault.reveal(example.id, 'totp'));
  assert.match(code.code, /^\d{6}$/);

  const itemKey = vault.list().find((s) => s.name === 'Item key entry');
  assert.equal(await vault.reveal(itemKey.id, 'password'), 'item-key-pass');
  assert.deepEqual(await vault.customFields(itemKey.id), [{ name: 'PIN', value: '1234', type: 0 }]);

  const shared = vault.list().find((s) => s.name === 'Shared streaming');
  assert.equal(shared.organization, 'Family');
  assert.equal(await vault.reveal(shared.id, 'password'), 'popcorn');

  const card = vault.list().find((s) => s.type === CipherType.Card);
  assert.equal(card.subtitle, 'Visa •••• 1111');
  assert.equal(await vault.reveal(card.id, 'cardCode'), '123');

  assert.deepEqual(
    vault.matching('https://www.example.com/login').map((s) => s.name),
    ['Example'],
  );
  assert.deepEqual(
    vault
      .matching('https://admin.example.com:8443/')
      .map((s) => s.name)
      .sort(),
    ['Example', 'Example admin'],
  );
  assert.deepEqual(
    vault.matching('https://stream.example.net/').map((s) => s.name),
    ['Shared streaming'],
  );
  assert.deepEqual(
    vault.search('visa 1111').map((s) => s.name),
    ['Visa'],
  );
});

test('the cached session never stores the master password or decrypted secrets', { skip }, async () => {
  const api = client();
  const session = await logIn(api, { email: account.email, password: account.password });
  const area = new MemoryArea();
  await new SessionStore(area).save({
    serverUrl: SERVER,
    email: account.email,
    userKeyBytes: session.userKeyBytes,
    tokens: session.tokens,
    sync: await api.sync(session.tokens.accessToken),
  });
  const dump = JSON.stringify([...area.data.values()]);
  for (const secret of [account.password, 'hunter2', 'popcorn', 'item-key-pass', '4111111111111111', 'alice@example.com']) {
    assert.ok(!dump.includes(secret), `session storage leaked ${secret}`);
  }
});

test('a wrong master password is reported as such', { skip }, async () => {
  await assert.rejects(logIn(client(), { email: account.email, password: 'wrong password' }), { code: 'credentials' });
});

test('refreshes an expired access token', { skip }, async () => {
  const grants = [];
  const api = client(async (url, init) => {
    if (String(url).endsWith('/connect/token')) grants.push(new URLSearchParams(init.body).get('grant_type'));
    return fetch(url, init);
  });
  const session = await logIn(api, { email: account.email, password: account.password });
  const store = new SessionStore(new MemoryArea());
  await store.save({
    serverUrl: SERVER,
    email: account.email,
    userKeyBytes: session.userKeyBytes,
    tokens: { ...session.tokens, expiresAt: 0 },
    sync: null,
  });
  const token = await accessToken(api, store, await store.meta());
  assert.deepEqual(grants, ['password', 'refresh_token']);
  assert.ok((await store.meta()).tokens.expiresAt > Date.now());
  assert.ok(await api.sync(token));
});

test('two-step login with an authenticator app', { skip }, async () => {
  const twoFactorAccount = await server.register({ email: `totp-${run}@example.com`, password: 'second master password' });
  const secret = await server.enableAuthenticator(twoFactorAccount);
  const api = client();
  const challenge = await logIn(api, { email: twoFactorAccount.email, password: twoFactorAccount.password }).then(
    () => assert.fail('login should ask for a second step'),
    (error) => error,
  );
  assert.equal(challenge.code, 'two-factor-required');
  assert.deepEqual(challenge.details.providers, [0]);

  const wrong = await logIn(api, {
    email: twoFactorAccount.email,
    prepared: challenge.prepared,
    twoFactor: { provider: 0, token: '000000' },
  }).catch((e) => e);
  assert.equal(wrong.code, 'two-factor-invalid');

  const { code } = await totp(secret, Date.now() + 30000);
  const session = await logIn(api, {
    email: twoFactorAccount.email,
    prepared: challenge.prepared,
    twoFactor: { provider: 0, token: code, remember: true },
  });
  assert.equal(session.userKeyBytes.length, 64);
  assert.ok(session.rememberToken, 'a remember-me token is returned when asked for');
});

test('an Argon2id account logs in and passes the master password re-prompt', { skip }, async () => {
  const kdf = { type: 1, iterations: 3, memory: 64, parallelism: 4 };
  const argonAccount = await server.register({ email: `argon-${run}@example.com`, password: 'argon master password', kdf });
  const api = client();
  const session = await logIn(api, { email: argonAccount.email, password: argonAccount.password });
  assert.deepEqual(session.kdf, kdf);
  assert.deepEqual(Buffer.from(session.userKeyBytes), Buffer.from(argonAccount.userKeyBytes));
  const meta = { email: argonAccount.email, kdf: session.kdf, encryptedUserKey: session.encryptedUserKey };
  assert.equal(await verifyMasterPassword(meta, argonAccount.password), true);
  assert.equal(await verifyMasterPassword(meta, 'not the password'), false);
});

test('creates and edits personal and organisation items while preserving unedited fields and refreshing on 401', { skip }, async () => {
  const api = client();
  const session = await logIn(api, { email: account.email, password: account.password });
  const store = new SessionStore(new MemoryArea());
  const initialSync = await api.sync(session.tokens.accessToken);
  await store.save({ ...session, serverUrl: SERVER, email: account.email, sync: initialSync });

  let meta = await store.meta();
  let vault = await openVault(meta, await store.cachedSync(meta));
  const folder = vault.folders().find((f) => f.name === 'Work');
  const org = vault.organizations().find((o) => o.name === 'Family');
  const col = vault.collections(org.id).find((c) => c.name === 'Shared');
  assert.ok(folder && org && col);

  const personalDraft = await buildNewCipher(vault, {
    type: CipherType.Login,
    name: 'Created Login',
    folderId: folder.id,
    notes: 'First note',
    favorite: true,
    login: { username: 'newuser@example.com', password: 'initial-password', uris: [{ uri: 'https://created.example.com', match: null }] },
  });
  const createdPersonal = await withAuth(api, store, (t) => api.createCipher(t, personalDraft.cipher));
  assert.ok(createdPersonal.id);

  const orgDraft = await buildNewCipher(vault, {
    type: CipherType.Card,
    organizationId: org.id,
    collectionIds: [col.id],
    name: 'Family Card',
    card: { cardholderName: 'Family', brand: 'Mastercard', number: '5555444433332222', expMonth: '08', expYear: '2029', code: '456' },
  });
  const createdOrg = await withAuth(api, store, (t) => api.createOrgCipher(t, orgDraft.cipher, orgDraft.collectionIds));
  assert.ok(createdOrg.id);

  const identityDraft = await buildNewCipher(vault, {
    type: CipherType.Identity,
    name: 'Personal ID',
    identity: { firstName: 'Alice', lastName: 'Smith', ssn: '999-00-1111', passportNumber: 'AB123456' },
  });
  const createdId = await withAuth(api, store, (t) => api.createCipher(t, identityDraft.cipher));

  const refreshedSync = await withAuth(api, store, (t) => api.sync(t));
  await store.save({ ...meta, userKeyBytes: session.userKeyBytes, sync: refreshedSync });
  meta = await store.meta();
  vault = await openVault(meta, await store.cachedSync(meta));

  assert.equal(await vault.reveal(createdPersonal.id, 'password'), 'initial-password');
  assert.equal(vault.get(createdOrg.id).organization, 'Family');
  assert.deepEqual(vault.get(createdOrg.id).collectionIds, [col.id]);

  await store.updateTokens({ ...meta.tokens, accessToken: 'invalid-token', expiresAt: Date.now() + 600_000 });
  const rawLogin = await withAuth(api, store, (t) => api.getCipher(t, createdPersonal.id));
  const updatedLoginPayload = await buildUpdatedCipher(vault, rawLogin, {
    name: 'Created Login Updated',
    notes: 'Updated note',
    login: { username: 'newuser@example.com', password: 'rotated-password', uris: [{ uri: 'https://created.example.com', match: null }] },
  });
  await withAuth(api, store, (t) => api.updateCipher(t, createdPersonal.id, updatedLoginPayload));

  const rawIdentity = await withAuth(api, store, (t) => api.getCipher(t, createdId.id));
  const updatedIdPayload = await buildUpdatedCipher(vault, rawIdentity, {
    name: 'Personal ID',
    identity: { firstName: 'Alicia', lastName: 'Smith' },
  });
  await withAuth(api, store, (t) => api.updateCipher(t, createdId.id, updatedIdPayload));

  const verifyIdentity = await decryptCipherForEdit(vault, await withAuth(api, store, (t) => api.getCipher(t, createdId.id)));
  assert.equal(verifyIdentity.identity.firstName, 'Alicia');
  assert.equal(verifyIdentity.identity.ssn, '999-00-1111');
  assert.equal(verifyIdentity.identity.passportNumber, 'AB123456');

  const finalSync = await withAuth(api, store, (t) => api.sync(t));
  const finalVault = await openVault(await store.meta(), finalSync);
  assert.equal(finalVault.get(createdPersonal.id).name, 'Created Login Updated');
  assert.equal(await finalVault.reveal(createdPersonal.id, 'password'), 'rotated-password');
});
