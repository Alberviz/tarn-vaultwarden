import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseTotp, totp, TotpError } from '../../src/lib/totp.js';
import { toBase32 } from '../../src/lib/encoding.js';

const seed = (text) => toBase32(Buffer.from(text));
const SHA1 = seed('12345678901234567890');
const SHA256 = seed('12345678901234567890123456789012');
const SHA512 = seed('1234567890123456789012345678901234567890123456789012345678901234');

const RFC6238 = [
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'],
  [2000000000, '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];

test('matches every RFC 6238 test vector for SHA-1, SHA-256 and SHA-512', async () => {
  for (const [time, sha1, sha256, sha512] of RFC6238) {
    const at = time * 1000;
    assert.equal((await totp(`otpauth://totp/x?secret=${SHA1}&digits=8`, at)).code, sha1);
    assert.equal((await totp(`otpauth://totp/x?secret=${SHA256}&digits=8&algorithm=SHA256`, at)).code, sha256);
    assert.equal((await totp(`otpauth://totp/x?secret=${SHA512}&digits=8&algorithm=SHA512`, at)).code, sha512);
  }
});

test('a bare base32 secret means SHA-1, 6 digits, 30 seconds', async () => {
  const result = await totp(
    SHA1.toLowerCase()
      .match(/.{1,4}/g)
      .join(' '),
    59000,
  );
  assert.deepEqual(result, { code: '287082', period: 30, remaining: 1 });
});

test('honours custom periods and reports the seconds left', async () => {
  const result = await totp(`otpauth://totp/x?secret=${SHA1}&period=60`, 59000);
  assert.equal(result.period, 60);
  assert.equal(result.remaining, 1);
});

test('steam:// secrets produce five-character Steam codes', async () => {
  const { code } = await totp(`steam://${SHA1}`, 59000);
  assert.match(code, /^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);
});

test('rejects HOTP, missing secrets and unsupported parameters', () => {
  assert.throws(() => parseTotp(''), TotpError);
  assert.throws(() => parseTotp('otpauth://hotp/x?secret=ABCD&counter=1'), TotpError);
  assert.throws(() => parseTotp('otpauth://totp/x'), TotpError);
  assert.throws(() => parseTotp(`otpauth://totp/x?secret=${SHA1}&algorithm=MD5`), TotpError);
  assert.throws(() => parseTotp(`otpauth://totp/x?secret=${SHA1}&digits=0`), TotpError);
});
