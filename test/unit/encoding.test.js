import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fromBase32, fromBase64, toBase32, toBase64, toBase64Url, constantTimeEqual } from '../../src/lib/encoding.js';

test('base64 round-trips every length against Buffer', () => {
  for (let length = 0; length < 70; length++) {
    const bytes = Uint8Array.from({ length }, (_, i) => (i * 37 + length) & 0xff);
    const expected = Buffer.from(bytes).toString('base64');
    assert.equal(toBase64(bytes), expected);
    assert.deepEqual(fromBase64(expected), bytes);
  }
});

test('base64url drops padding and maps the alphabet', () => {
  const bytes = Uint8Array.of(0xfb, 0xff, 0xfe);
  assert.equal(toBase64Url(bytes), Buffer.from(bytes).toString('base64url'));
  assert.deepEqual(fromBase64('-__-'), fromBase64('+//+'));
});

test('base64 rejects invalid characters', () => {
  assert.throws(() => fromBase64('ab$d'), TypeError);
  assert.throws(() => fromBase64('a'), TypeError);
});

test('base32 decodes RFC 4648 vectors, ignoring case, spaces and padding', () => {
  const vectors = { '': '', f: 'MY', fo: 'MZXQ', foo: 'MZXW6', foob: 'MZXW6YQ', fooba: 'MZXW6YTB', foobar: 'MZXW6YTBOI' };
  for (const [plain, encoded] of Object.entries(vectors)) {
    assert.equal(Buffer.from(fromBase32(encoded)).toString(), plain);
    assert.equal(Buffer.from(fromBase32(encoded.toLowerCase() + '====')).toString(), plain);
    assert.equal(toBase32(Buffer.from(plain)), encoded);
  }
  assert.equal(Buffer.from(fromBase32('mzxw 6ytb oi')).toString(), 'foobar');
  assert.throws(() => fromBase32('MZXW1'), TypeError);
});

test('constantTimeEqual compares content and length', () => {
  assert.ok(constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2)));
  assert.ok(!constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 3)));
  assert.ok(!constantTimeEqual(Uint8Array.of(1), Uint8Array.of(1, 2)));
});
