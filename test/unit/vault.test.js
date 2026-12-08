import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, SymmetricKey } from '../../src/lib/crypto.js';
import { compactSync } from '../../src/lib/session.js';
import { CipherType, PERSONAL_VAULT, Vault } from '../../src/lib/vault.js';
import { createAccount, rsaEncrypt } from '../helpers/account.js';

async function makeVault() {
  const account = await createAccount({ email: 'alice@example.com', password: 'master-password' });
  const acmeKeyBytes = randomBytes(64);
  const betaKeyBytes = randomBytes(64);
  const acmeKey = await SymmetricKey.fromBytes(acmeKeyBytes);
  const betaKey = await SymmetricKey.fromBytes(betaKeyBytes);
  const sync = {
    profile: {
      id: 'user-1',
      email: 'alice@example.com',
      privateKey: account.encryptedPrivateKey,
      organizations: [
        { id: 'org-acme', name: 'Acme Corp', key: await rsaEncrypt(account.publicKey, acmeKeyBytes) },
        { id: 'org-beta', name: 'Beta Labs', key: await rsaEncrypt(account.publicKey, betaKeyBytes) },
      ],
    },
    folders: [
      { id: 'folder-work', name: await account.userKey.encryptString('Work') },
      { id: 'folder-home', name: await account.userKey.encryptString('Home') },
    ],
    collections: [
      { id: 'col-eng', organizationId: 'org-acme', name: await acmeKey.encryptString('Engineering') },
      { id: 'col-ops', organizationId: 'org-acme', name: await acmeKey.encryptString('Operations') },
      { id: 'col-fin', organizationId: 'org-beta', name: await betaKey.encryptString('Finance') },
    ],
    ciphers: [
      {
        id: 'p-login-work',
        type: CipherType.Login,
        folderId: 'folder-work',
        organizationId: null,
        collectionIds: [],
        name: await account.userKey.encryptString('Git Portal'),
        login: {
          username: await account.userKey.encryptString('alice'),
          password: await account.userKey.encryptString('pw-1'),
          uris: [{ uri: await account.userKey.encryptString('https://git.example.com'), match: null }],
        },
      },
      {
        id: 'p-login-nofolder',
        type: CipherType.Login,
        folderId: null,
        organizationId: null,
        collectionIds: [],
        name: await account.userKey.encryptString('Personal Mail'),
        login: {
          username: await account.userKey.encryptString('alice@example.com'),
          password: await account.userKey.encryptString('pw-2'),
          uris: [{ uri: await account.userKey.encryptString('https://mail.example.com'), match: null }],
        },
      },
      {
        id: 'p-card-home',
        type: CipherType.Card,
        folderId: 'folder-home',
        organizationId: null,
        collectionIds: [],
        name: await account.userKey.encryptString('Home Visa'),
        card: {
          brand: await account.userKey.encryptString('Visa'),
          number: await account.userKey.encryptString('4111111111114242'),
        },
      },
      {
        id: 'acme-login-eng',
        type: CipherType.Login,
        folderId: 'folder-work',
        organizationId: 'org-acme',
        collectionIds: ['col-eng'],
        name: await acmeKey.encryptString('Acme CI'),
        login: {
          username: await acmeKey.encryptString('ci-bot'),
          password: await acmeKey.encryptString('pw-3'),
          uris: [{ uri: await acmeKey.encryptString('https://ci.acme.example.com'), match: null }],
        },
      },
      {
        id: 'acme-note-ops',
        type: CipherType.SecureNote,
        folderId: null,
        organizationId: 'org-acme',
        collectionIds: ['col-ops', 'col-eng'],
        name: await acmeKey.encryptString('Runbook Alpha'),
        notes: await acmeKey.encryptString('secret instructions'),
      },
      {
        id: 'beta-card-fin',
        type: CipherType.Card,
        folderId: null,
        organizationId: 'org-beta',
        collectionIds: ['col-fin'],
        name: await betaKey.encryptString('Beta Corporate Card'),
        card: {
          brand: await betaKey.encryptString('Mastercard'),
          number: await betaKey.encryptString('5500000000009999'),
        },
      },
      {
        id: 'p-id-nofolder',
        type: CipherType.Identity,
        folderId: null,
        organizationId: null,
        collectionIds: [],
        name: await account.userKey.encryptString('Main Identity'),
        identity: {
          firstName: await account.userKey.encryptString('Alice'),
          lastName: await account.userKey.encryptString('Example'),
        },
      },
    ],
  };
  return Vault.open(account.userKey, compactSync(sync));
}

const ids = (items) => items.map((i) => i.id).sort();

test('vault.filter with no active criteria returns every item', async () => {
  const vault = await makeVault();
  assert.equal(vault.filter().length, 7);
  assert.equal(vault.filter({ query: '   ', type: null, folderId: undefined, organizationId: null, collectionId: null }).length, 7);
});

test('vault.filter filters by type, folderId (including explicit null for no folder) and query', async () => {
  const vault = await makeVault();
  assert.deepEqual(ids(vault.filter({ type: CipherType.Card })), ['beta-card-fin', 'p-card-home']);
  assert.deepEqual(ids(vault.filter({ folderId: 'folder-work' })), ['acme-login-eng', 'p-login-work']);
  assert.deepEqual(ids(vault.filter({ folderId: null })), ['acme-note-ops', 'beta-card-fin', 'p-id-nofolder', 'p-login-nofolder']);
  assert.deepEqual(ids(vault.filter({ type: CipherType.Login, folderId: null })), ['p-login-nofolder']);
  assert.deepEqual(ids(vault.filter({ query: 'example.com', type: CipherType.Login })), [
    'acme-login-eng',
    'p-login-nofolder',
    'p-login-work',
  ]);
  assert.deepEqual(ids(vault.search('ci.acme')), ['acme-login-eng']);
});

test('vault.filter filters by personal vault, organizationId and collectionId', async () => {
  const vault = await makeVault();
  assert.deepEqual(ids(vault.filter({ organizationId: PERSONAL_VAULT })), [
    'p-card-home',
    'p-id-nofolder',
    'p-login-nofolder',
    'p-login-work',
  ]);
  assert.deepEqual(ids(vault.filter({ organizationId: 'org-acme' })), ['acme-login-eng', 'acme-note-ops']);
  assert.deepEqual(ids(vault.filter({ collectionId: 'col-eng' })), ['acme-login-eng', 'acme-note-ops']);
  assert.deepEqual(ids(vault.filter({ collectionId: 'col-ops' })), ['acme-note-ops']);
  assert.deepEqual(ids(vault.filter({ organizationId: 'org-acme', collectionId: 'col-eng' })), ['acme-login-eng', 'acme-note-ops']);
});

test('vault.filter combines query, type, folderId, organizationId and collectionId with AND', async () => {
  const vault = await makeVault();
  assert.deepEqual(
    ids(
      vault.filter({
        query: 'acme',
        type: CipherType.Login,
        folderId: 'folder-work',
        organizationId: 'org-acme',
        collectionId: 'col-eng',
      }),
    ),
    ['acme-login-eng'],
  );
  assert.deepEqual(
    ids(
      vault.filter({
        query: 'alpha',
        type: CipherType.SecureNote,
        folderId: null,
        organizationId: 'org-acme',
        collectionId: 'col-ops',
      }),
    ),
    ['acme-note-ops'],
  );
  assert.deepEqual(
    ids(
      vault.filter({
        query: 'mail',
        type: CipherType.Login,
        folderId: null,
        organizationId: PERSONAL_VAULT,
      }),
    ),
    ['p-login-nofolder'],
  );
  assert.deepEqual(vault.filter({ organizationId: PERSONAL_VAULT, collectionId: 'col-eng' }), []);
  assert.deepEqual(vault.filter({ organizationId: 'org-beta', collectionId: 'col-eng' }), []);
});
