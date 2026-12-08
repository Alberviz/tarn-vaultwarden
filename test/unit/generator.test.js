import test from 'node:test';
import assert from 'node:assert/strict';
import { EFF_WORDS } from '../../src/lib/eff-wordlist.js';
import {
  classifyChar,
  estimateEntropy,
  generatePassphrase,
  generatePassword,
  generateSecret,
  sanitizeGeneratorOptions,
} from '../../src/lib/generator.js';

test('EFF wordlist has 7776 lowercase unique words', () => {
  assert.equal(EFF_WORDS.length, 7776);
  assert.equal(new Set(EFF_WORDS).size, 7776);
});

test('generatePassword respects length, enabled charsets and minimum counts', () => {
  for (let i = 0; i < 30; i += 1) {
    const pw = generatePassword({
      length: 16,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      minDigits: 3,
      minSymbols: 2,
    });
    assert.equal(pw.length, 16);
    assert.match(pw, /[A-Z]/);
    assert.match(pw, /[a-z]/);
    assert.ok((pw.match(/[0-9]/g) ?? []).length >= 3);
    assert.ok((pw.match(/[!@#$%^&*]/g) ?? []).length >= 2);
  }
});

test('generatePassword excludes ambiguous characters when requested', () => {
  for (let i = 0; i < 40; i += 1) {
    const pw = generatePassword({
      length: 32,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: false,
      avoidAmbiguous: true,
    });
    assert.equal(/[Il1O0]/.test(pw), false);
  }
});

test('generatePassword falls back to lowercase when every charset is disabled', () => {
  const pw = generatePassword({ length: 12, uppercase: false, lowercase: false, digits: false, symbols: false });
  assert.equal(pw.length, 12);
  assert.match(pw, /^[a-z]{12}$/);
});

test('generatePassphrase honours word count, separator, capitalisation and number inclusion', () => {
  const phrase = generatePassphrase({ words: 6, separator: '_', capitalize: true, includeNumber: true });
  const parts = phrase.split('_');
  assert.equal(parts.length, 6);
  for (const part of parts) assert.match(part, /^[A-Z][a-z-]+[0-9]?$/);
  assert.equal(parts.filter((p) => /[0-9]$/.test(p)).length, 1);
});

test('generateSecret dispatches by mode and estimateEntropy scales monotonically', () => {
  const pw = generateSecret({ mode: 'password', length: 24 });
  assert.equal(pw.length, 24);
  const ph = generateSecret({ mode: 'passphrase', words: 4, separator: '-', capitalize: false, includeNumber: false });
  assert.equal(ph.split('-').length, 4);
  assert.ok(estimateEntropy({ mode: 'password', length: 24 }) > estimateEntropy({ mode: 'password', length: 12 }));
  assert.ok(estimateEntropy({ mode: 'passphrase', words: 6 }) > estimateEntropy({ mode: 'passphrase', words: 3 }));
});

test('classifyChar identifies digits, symbols and letters', () => {
  assert.equal(classifyChar('a'), 'letter');
  assert.equal(classifyChar('7'), 'digit');
  assert.equal(classifyChar('#'), 'symbol');
});

test('sanitizeGeneratorOptions clamps out-of-range values', () => {
  const clean = sanitizeGeneratorOptions({ mode: 'unknown', length: 999, words: 1, separator: 'bad', minDigits: 99 });
  assert.equal(clean.mode, 'password');
  assert.equal(clean.length, 128);
  assert.equal(clean.words, 3);
  assert.equal(clean.separator, '-');
  assert.equal(clean.minDigits, 9);
});
