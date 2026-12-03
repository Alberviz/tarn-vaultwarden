import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isInsecureFill, parseUri, registrableDomain, UriMatch, uriMatches } from '../../src/lib/domain.js';

test('registrable domain follows the public suffix list', () => {
  const cases = {
    'example.com': 'example.com',
    'a.b.example.com': 'example.com',
    'www.bbc.co.uk': 'bbc.co.uk',
    'foo.github.io': 'foo.github.io',
    'x.city.kobe.jp': 'city.kobe.jp',
    'EXAMPLE.com.': 'example.com',
    'co.uk': null,
    localhost: 'localhost',
    '192.0.2.10': '192.0.2.10',
  };
  for (const [host, expected] of Object.entries(cases)) assert.equal(registrableDomain(host), expected, host);
});

test('default (base domain) matching', () => {
  assert.ok(uriMatches('https://accounts.example.com', 'https://www.example.com/login'));
  assert.ok(uriMatches('example.com', 'https://example.com/'));
  assert.ok(uriMatches('example.com:8443', 'https://example.com/'));
  assert.ok(!uriMatches('https://example.com', 'https://example.com.evil.net/'));
  assert.ok(!uriMatches('https://alice.github.io', 'https://mallory.github.io/'));
  assert.ok(!uriMatches('https://bbc.co.uk', 'https://other.co.uk/'));
  assert.ok(!uriMatches('androidapp://com.example', 'https://example.com/'));
});

test('only http and https pages can match', () => {
  assert.ok(!uriMatches('example.com', 'file:///example.com'));
  assert.ok(!uriMatches('example.com', 'javascript:alert(1)'));
});

test('host, starts-with, exact, regex and never strategies', () => {
  const page = 'https://app.example.com:8443/login?next=1';
  assert.ok(uriMatches('https://app.example.com:8443', page, { match: UriMatch.Host }));
  assert.ok(!uriMatches('https://app.example.com', page, { match: UriMatch.Host }));
  assert.ok(uriMatches('https://app.example.com:8443/log', page, { match: UriMatch.StartsWith }));
  assert.ok(!uriMatches('https://app.example.com:8443/admin', page, { match: UriMatch.StartsWith }));
  assert.ok(uriMatches(page, page, { match: UriMatch.Exact }));
  assert.ok(!uriMatches('https://app.example.com:8443/login', page, { match: UriMatch.Exact }));
  assert.ok(uriMatches('^https://app\\.example\\.com', page, { match: UriMatch.RegularExpression }));
  assert.ok(!uriMatches('(', page, { match: UriMatch.RegularExpression }));
  assert.ok(!uriMatches(page, page, { match: UriMatch.Never }));
});

test('the user default applies when an entry has no strategy', () => {
  const page = 'https://www.example.com/';
  assert.ok(!uriMatches('https://login.example.com', page, { defaultMatch: UriMatch.Host }));
  assert.ok(uriMatches('https://login.example.com', page, { defaultMatch: UriMatch.Domain }));
});

test('flags an https entry filled into an http page', () => {
  assert.ok(isInsecureFill('https://example.com', 'http://example.com/'));
  assert.ok(!isInsecureFill('https://example.com', 'https://example.com/'));
});

test('parseUri accepts bare hosts, hosts with ports and full URLs', () => {
  assert.equal(parseUri('example.com').hostname, 'example.com');
  assert.equal(parseUri('example.com:8080/path').port, '8080');
  assert.equal(parseUri('https://example.com').protocol, 'https:');
  assert.equal(parseUri(''), null);
});
