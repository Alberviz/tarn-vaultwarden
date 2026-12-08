import test from 'node:test';
import assert from 'node:assert/strict';
import { BitwardenClient, ApiError, DEVICE_TYPE_CHROME_EXTENSION } from '../../src/lib/api.js';

const DEVICE = { type: DEVICE_TYPE_CHROME_EXTENSION, identifier: 'test-device', name: 'Test' };

function makeClient(fetchImpl) {
  return new BitwardenClient({ serverUrl: 'https://vault.example.com', device: DEVICE, clientVersion: '0.1.0', fetch: fetchImpl });
}

test('retries once on a network error in prelogin so the first fetch after granting a server succeeds', async () => {
  let calls = 0;
  const client = makeClient(async () => {
    calls += 1;
    if (calls === 1) throw new TypeError('Load failed');
    return new Response(JSON.stringify({ kdf: 0, kdfIterations: 600000 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  });

  const body = await client.prelogin('user@example.com');
  assert.equal(calls, 2);
  assert.equal(body.kdf, 0);
});

test('retries once on a network error in alive and sync', async () => {
  let aliveCalls = 0;
  const aliveClient = makeClient(async () => {
    aliveCalls += 1;
    if (aliveCalls === 1) throw new TypeError('Load failed');
    return new Response('', { status: 200 });
  });
  assert.equal(await aliveClient.alive(), true);
  assert.equal(aliveCalls, 2);

  let syncCalls = 0;
  const syncClient = makeClient(async () => {
    syncCalls += 1;
    if (syncCalls === 1) throw new TypeError('Load failed');
    return new Response(JSON.stringify({ ciphers: [], folders: [] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  });
  const syncBody = await syncClient.sync('access-token');
  assert.equal(syncCalls, 2);
  assert.deepEqual(syncBody, { ciphers: [], folders: [] });
});

test('stops after one retry when the network stays unreachable', async () => {
  let calls = 0;
  const client = makeClient(async () => {
    calls += 1;
    throw new TypeError('NetworkError when attempting to fetch resource');
  });

  await assert.rejects(
    () => client.prelogin('user@example.com'),
    (error) => error instanceof ApiError && error.code === 'network',
  );
  assert.equal(calls, 2);
});

test('does not retry on AbortError even in prelogin', async () => {
  let calls = 0;
  const client = makeClient(async () => {
    calls += 1;
    throw Object.assign(new Error('Aborted'), { name: 'AbortError' });
  });

  await assert.rejects(
    () => client.prelogin('user@example.com'),
    (error) => error instanceof ApiError && error.code === 'network',
  );
  assert.equal(calls, 1);
});

test('does not retry non-idempotent POST endpoints (token, refresh, sendEmailCode)', async () => {
  for (const call of [
    (c) => c.token({ email: 'user@example.com', passwordHash: 'hash' }),
    (c) => c.refresh('refresh-token'),
    (c) => c.sendEmailCode({ email: 'user@example.com', passwordHash: 'hash' }),
  ]) {
    let calls = 0;
    const client = makeClient(async () => {
      calls += 1;
      throw new TypeError('NetworkError when attempting to fetch resource');
    });
    await assert.rejects(
      () => call(client),
      (error) => error instanceof ApiError && error.code === 'network',
    );
    assert.equal(calls, 1);
  }
});

test('does not retry when the server answers with an HTTP error', async () => {
  let calls = 0;
  const client = makeClient(async () => {
    calls += 1;
    return new Response(JSON.stringify({ message: 'Server error' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  });

  await assert.rejects(
    () => client.prelogin('user@example.com'),
    (error) => error instanceof ApiError && error.code === 'prelogin' && error.status === 500,
  );
  assert.equal(calls, 1);
});
