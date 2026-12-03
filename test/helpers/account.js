import crypto from 'node:crypto';
import { webcrypto } from 'node:crypto';
import { deriveMasterKey, hashMasterPassword, KdfType, randomBytes, stretchMasterKey, SymmetricKey } from '../../src/lib/crypto.js';
import { toBase64 } from '../../src/lib/encoding.js';

const subtle = webcrypto.subtle;

export async function rsaKeyPair() {
  const pair = await subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const spki = new Uint8Array(await subtle.exportKey('spki', pair.publicKey));
  const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey));
  return { spki, pkcs8 };
}

export async function rsaEncrypt(spki, bytes, hash = 'SHA-1') {
  const key = await subtle.importKey('spki', spki, { name: 'RSA-OAEP', hash }, false, ['encrypt']);
  const data = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, key, bytes));
  return `${hash === 'SHA-1' ? 4 : 3}.${toBase64(data)}`;
}

function argon2idOracle(password, email, { iterations, memory, parallelism }) {
  const salt = crypto.createHash('sha256').update(email.trim().toLowerCase()).digest();
  const key = crypto.argon2Sync('argon2id', {
    message: Buffer.from(password),
    nonce: salt,
    passes: iterations,
    memory: memory * 1024,
    parallelism,
    tagLength: 32,
  });
  return new Uint8Array(key);
}

export async function createAccount({
  email,
  password,
  kdf = { type: KdfType.PBKDF2_SHA256, iterations: 5000, memory: null, parallelism: null },
}) {
  const masterKey = kdf.type === KdfType.Argon2id ? argon2idOracle(password, email, kdf) : await deriveMasterKey(password, email, kdf);
  const passwordHash = await hashMasterPassword(masterKey, password);
  const wrapping = await SymmetricKey.fromBytes(await stretchMasterKey(masterKey));
  const userKeyBytes = randomBytes(64);
  const userKey = await SymmetricKey.fromBytes(userKeyBytes);
  const encryptedUserKey = await wrapping.encrypt(userKeyBytes);
  const { spki, pkcs8 } = await rsaKeyPair();
  const encryptedPrivateKey = await userKey.encrypt(pkcs8);
  return { email, password, kdf, masterKey, passwordHash, userKey, userKeyBytes, encryptedUserKey, publicKey: spki, encryptedPrivateKey };
}
