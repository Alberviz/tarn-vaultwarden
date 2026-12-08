import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ApiError, serverOrigins } from '../../src/lib/api.js';
import { ensureServerAccess } from '../../src/lib/runtime.js';

const withPermissions = async (permissions, run) => {
  globalThis.chrome = { permissions };
  try {
    return await run();
  } finally {
    delete globalThis.chrome;
  }
};

test('a self-hosted server needs one origin, with its port', () => {
  assert.deepEqual(serverOrigins('vault.example.com'), ['https://vault.example.com/*']);
  assert.deepEqual(serverOrigins('https://vault.example.com:8443/vault/'), ['https://vault.example.com:8443/*']);
  assert.deepEqual(serverOrigins('http://192.168.1.20:8080'), ['http://192.168.1.20:8080/*']);
});

test('Bitwarden cloud needs its api and identity origins', () => {
  assert.deepEqual(serverOrigins('https://vault.bitwarden.com'), ['https://api.bitwarden.com/*', 'https://identity.bitwarden.com/*']);
  assert.deepEqual(serverOrigins('https://vault.bitwarden.eu'), ['https://api.bitwarden.eu/*', 'https://identity.bitwarden.eu/*']);
});

test('a server already allowed is not asked again', async () => {
  const calls = [];
  await withPermissions(
    {
      contains: async (query) => (calls.push(['contains', query]), true),
      request: async () => assert.fail('request must not run'),
    },
    () => ensureServerAccess('https://vault.example.com'),
  );
  assert.deepEqual(calls, [['contains', { origins: ['https://vault.example.com/*'] }]]);
});

test('a server not yet allowed is requested', async () => {
  const asked = [];
  await withPermissions(
    {
      contains: async () => false,
      request: async (query) => (asked.push(query), true),
    },
    () => ensureServerAccess('https://vault.example.com:8443'),
  );
  assert.deepEqual(asked, [{ origins: ['https://vault.example.com:8443/*'] }]);
});

test('a refused request fails with server-access', async () => {
  await withPermissions({ contains: async () => false, request: async () => false }, async () => {
    await assert.rejects(
      () => ensureServerAccess('https://vault.example.com'),
      (error) => error instanceof ApiError && error.code === 'server-access',
    );
  });
});

test('a Tarn without chrome.permissions goes on without asking', async () => {
  await withPermissions(undefined, () => ensureServerAccess('https://vault.example.com'));
});
