import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { argon2id, blake2b } from '../../src/lib/argon2.js';
import { deriveMasterKey, KdfType } from '../../src/lib/crypto.js';

const bytes = (length) => new Uint8Array(crypto.randomBytes(length));

test('BLAKE2b matches node:crypto across block boundaries', () => {
  for (const length of [0, 1, 127, 128, 129, 255, 256, 1000]) {
    const input = bytes(length);
    assert.deepEqual(Buffer.from(blake2b(input, 64)), crypto.createHash('blake2b512').update(input).digest(), String(length));
  }
});

test('Argon2id matches node:crypto for varied parameters', () => {
  const cases = [
    { iterations: 1, memoryKiB: 8, parallelism: 1, hashLength: 32 },
    { iterations: 2, memoryKiB: 64, parallelism: 2, hashLength: 4 },
    { iterations: 3, memoryKiB: 256, parallelism: 4, hashLength: 32 },
    { iterations: 2, memoryKiB: 1000, parallelism: 3, hashLength: 80 },
    { iterations: 4, memoryKiB: 4096, parallelism: 1, hashLength: 64 },
  ];
  for (const { iterations, memoryKiB, parallelism, hashLength } of cases) {
    const password = bytes(19);
    const salt = bytes(32);
    const expected = crypto.argon2Sync('argon2id', {
      message: password,
      nonce: salt,
      passes: iterations,
      memory: memoryKiB,
      parallelism,
      tagLength: hashLength,
    });
    assert.deepEqual(
      Buffer.from(argon2id({ password, salt, iterations, memoryKiB, parallelism, hashLength })),
      expected,
      JSON.stringify({ iterations, memoryKiB, parallelism }),
    );
  }
});

test('Argon2id refuses parameters outside what Bitwarden allows', () => {
  const base = { password: bytes(8), salt: bytes(16), iterations: 2, memoryKiB: 64, parallelism: 1 };
  assert.throws(() => argon2id({ ...base, parallelism: 17 }), RangeError);
  assert.throws(() => argon2id({ ...base, iterations: 0 }), RangeError);
  assert.throws(() => argon2id({ ...base, memoryKiB: 4 }), RangeError);
});

test('an Argon2id master key is salted with the SHA-256 of the normalised email', async () => {
  const kdf = { type: KdfType.Argon2id, iterations: 2, memory: 16, parallelism: 2 };
  const masterKey = await deriveMasterKey('correct horse', ' Alice@Example.com ', kdf);
  const expected = crypto.argon2Sync('argon2id', {
    message: Buffer.from('correct horse'),
    nonce: crypto.createHash('sha256').update('alice@example.com').digest(),
    passes: 2,
    memory: 16 * 1024,
    parallelism: 2,
    tagLength: 32,
  });
  assert.deepEqual(Buffer.from(masterKey), expected);
});
