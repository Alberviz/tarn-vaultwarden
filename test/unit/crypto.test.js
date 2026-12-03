import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHmac, pbkdf2Sync, randomBytes as nodeRandom } from 'node:crypto';
import {
  CryptoError,
  deriveMasterKey,
  EncType,
  hashMasterPassword,
  KdfType,
  normalizeKdf,
  parseEncString,
  PrivateKey,
  stretchMasterKey,
  SymmetricKey,
  unlockUserKey,
  unwrapOrganizationKey,
  unwrapPrivateKey,
} from '../../src/lib/crypto.js';
import { fromBase64, toBase64 } from '../../src/lib/encoding.js';
import { createAccount, rsaEncrypt, rsaKeyPair } from '../helpers/account.js';

const email = '  Someone@Example.COM ';
const password = 'correct horse battery staple';
const kdf = { type: KdfType.PBKDF2_SHA256, iterations: 5000, memory: null, parallelism: null };

function oracleEncrypt(keyBytes, plaintext) {
  const iv = nodeRandom(16);
  const cipher = createCipheriv('aes-256-cbc', keyBytes.subarray(0, 32), iv);
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const mac = createHmac('sha256', keyBytes.subarray(32, 64))
    .update(Buffer.concat([iv, data]))
    .digest();
  return `2.${iv.toString('base64')}|${data.toString('base64')}|${mac.toString('base64')}`;
}

test('master key is PBKDF2-SHA256 over the normalised email', async () => {
  const key = await deriveMasterKey(password, email, kdf);
  const expected = pbkdf2Sync(password, 'someone@example.com', 5000, 32, 'sha256');
  assert.equal(toBase64(key), expected.toString('base64'));
});

test('master password hash is one PBKDF2 round keyed by the master key', async () => {
  const key = await deriveMasterKey(password, email, kdf);
  const expected = pbkdf2Sync(Buffer.from(key), password, 1, 32, 'sha256').toString('base64');
  assert.equal(await hashMasterPassword(key, password), expected);
});

test('stretched key is HKDF-Expand with info enc and mac', async () => {
  const key = await deriveMasterKey(password, email, kdf);
  const stretched = await stretchMasterKey(key);
  const expand = (info) =>
    createHmac('sha256', Buffer.from(key))
      .update(Buffer.concat([Buffer.from(info), Buffer.of(1)]))
      .digest();
  assert.equal(toBase64(stretched), Buffer.concat([expand('enc'), expand('mac')]).toString('base64'));
});

test('weak or unknown KDF settings are refused', async () => {
  await assert.rejects(deriveMasterKey(password, email, { ...kdf, iterations: 1000 }), { code: 'kdf-weak' });
  await assert.rejects(deriveMasterKey(password, email, { ...kdf, type: 1, memory: 64, parallelism: 4, iterations: 1 }), {
    code: 'kdf-weak',
  });
  await assert.rejects(deriveMasterKey(password, email, { ...kdf, type: 1, memory: 8, parallelism: 4, iterations: 3 }), {
    code: 'kdf-weak',
  });
  await assert.rejects(deriveMasterKey(password, email, { ...kdf, type: 9 }), { code: 'kdf-unsupported' });
});

test('Argon2id derivation hands normalised parameters to the provided implementation', async () => {
  let seen;
  const argon2id = async (params) => {
    seen = params;
    return new Uint8Array(32).fill(7);
  };
  const key = await deriveMasterKey(password, email, { type: 1, iterations: 3, memory: 64, parallelism: 4 }, { argon2id });
  assert.equal(key[0], 7);
  assert.equal(seen.memoryKiB, 65536);
  assert.equal(seen.parallelism, 4);
  assert.equal(seen.iterations, 3);
  assert.equal(
    toBase64(seen.salt),
    Buffer.from(await crypto.subtle.digest('SHA-256', Buffer.from('someone@example.com'))).toString('base64'),
  );
});

test('normalizeKdf reads camelCase and PascalCase prelogin answers', () => {
  assert.deepEqual(normalizeKdf({ kdf: 0, kdfIterations: 600000 }), { type: 0, iterations: 600000, memory: null, parallelism: null });
  assert.deepEqual(normalizeKdf({ Kdf: 1, KdfIterations: 3, KdfMemory: 64, KdfParallelism: 4 }), {
    type: 1,
    iterations: 3,
    memory: 64,
    parallelism: 4,
  });
});

test('decrypts AES-256-CBC + HMAC values produced by an independent implementation', async () => {
  const keyBytes = nodeRandom(64);
  const key = await SymmetricKey.fromBytes(new Uint8Array(keyBytes));
  for (const text of ['', 'a', 'pässwörd 🔐', 'x'.repeat(1000)]) {
    assert.equal(await key.decryptToString(oracleEncrypt(keyBytes, Buffer.from(text))), text);
  }
});

test('encrypt output is readable by an independent implementation', async () => {
  const keyBytes = nodeRandom(64);
  const key = await SymmetricKey.fromBytes(new Uint8Array(keyBytes));
  const { iv, data, mac } = parseEncString(await key.encryptString('hello'));
  const expectedMac = createHmac('sha256', keyBytes.subarray(32))
    .update(Buffer.concat([iv, data]))
    .digest();
  assert.deepEqual(Buffer.from(mac), expectedMac);
});

test('tampered ciphertext, IV or MAC is rejected before decryption', async () => {
  const key = await SymmetricKey.fromBytes(new Uint8Array(nodeRandom(64)));
  const value = await key.encryptString('secret');
  const [head, rest] = value.split('.');
  const parts = rest.split('|');
  for (let i = 0; i < 3; i++) {
    const bytes = fromBase64(parts[i]);
    bytes[0] ^= 1;
    const tampered = parts.map((p, j) => (j === i ? toBase64(bytes) : p));
    await assert.rejects(key.decrypt(`${head}.${tampered.join('|')}`), { code: 'mac-invalid' });
  }
});

test('a MAC key never accepts unauthenticated type 0 values', async () => {
  const key = await SymmetricKey.fromBytes(new Uint8Array(nodeRandom(64)));
  await assert.rejects(key.decrypt(`0.${toBase64(new Uint8Array(16))}|${toBase64(new Uint8Array(16))}`), { code: 'mac-missing' });
});

test('parseEncString reads every documented shape and rejects malformed input', () => {
  const b = toBase64(new Uint8Array(16));
  assert.equal(parseEncString(`${b}|${b}`).type, EncType.AesCbc256_B64);
  assert.equal(parseEncString(`2.${b}|${b}|${b}`).type, EncType.AesCbc256_HmacSha256_B64);
  assert.equal(parseEncString(`4.${b}`).type, EncType.Rsa2048_OaepSha1_B64);
  assert.equal(parseEncString(`6.${b}|${b}`).type, EncType.Rsa2048_OaepSha1_HmacSha256_B64);
  assert.throws(() => parseEncString(''), CryptoError);
  assert.throws(() => parseEncString(`2.${b}|${b}`), { code: 'enc-malformed' });
  assert.throws(() => parseEncString(`9.${b}`), { code: 'enc-type' });
});

test('unlockUserKey opens the account key and reports a wrong password clearly', async () => {
  const account = await createAccount({ email, password });
  const userKey = await unlockUserKey(account.masterKey, account.encryptedUserKey);
  assert.equal(await userKey.decryptToString(await account.userKey.encryptString('ok')), 'ok');
  const wrongKey = await deriveMasterKey('wrong', email, kdf);
  await assert.rejects(unlockUserKey(wrongKey, account.encryptedUserKey), { code: 'wrong-password' });
});

test('legacy accounts wrap the user key with the raw master key (type 0)', async () => {
  const masterKey = await deriveMasterKey(password, email, kdf);
  const userKeyBytes = nodeRandom(64);
  const iv = nodeRandom(16);
  const cipher = createCipheriv('aes-256-cbc', Buffer.from(masterKey), iv);
  const data = Buffer.concat([cipher.update(userKeyBytes), cipher.final()]);
  const userKey = await unlockUserKey(masterKey, `0.${iv.toString('base64')}|${data.toString('base64')}`);
  assert.equal(await userKey.decryptToString(oracleEncrypt(userKeyBytes, Buffer.from('legacy'))), 'legacy');
});

test('organisation keys are unwrapped with RSA-OAEP (SHA-1 and SHA-256)', async () => {
  const account = await createAccount({ email, password });
  const privateKey = await unwrapPrivateKey(account.userKey, account.encryptedPrivateKey);
  for (const hash of ['SHA-1', 'SHA-256']) {
    const orgBytes = new Uint8Array(nodeRandom(64));
    const orgKey = await unwrapOrganizationKey(privateKey, await rsaEncrypt(account.publicKey, orgBytes, hash));
    const original = await SymmetricKey.fromBytes(orgBytes);
    assert.equal(await orgKey.decryptToString(await original.encryptString('org')), 'org');
  }
});

test('a private key refuses symmetric values and foreign ciphertext', async () => {
  const { pkcs8 } = await rsaKeyPair();
  const other = await rsaKeyPair();
  const key = await PrivateKey.fromPkcs8(pkcs8);
  await assert.rejects(key.decrypt(await rsaEncrypt(other.spki, new Uint8Array(64))), { code: 'decrypt-failed' });
  const b = toBase64(new Uint8Array(16));
  await assert.rejects(key.decrypt(`2.${b}|${b}|${b}`), { code: 'enc-type' });
});
