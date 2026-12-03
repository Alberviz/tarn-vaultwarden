import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { chromium } from 'playwright';

const fixture = await readFile(new URL('./fixtures/login.html', import.meta.url));
const content = await readFile(new URL('../../src/content.js', import.meta.url), 'utf8');
let server;
let browser;
let origin;

before(async () => {
  server = http.createServer((_, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(fixture);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  server?.close();
});

async function run(scenario, { expectedOrigin } = {}) {
  const page = await browser.newPage();
  await page.goto(`${origin}/#${scenario}`);
  const result = await page.evaluate(
    async ({ content, expectedOrigin }) => {
      let listener;
      window.chrome = { runtime: { id: 'extension', onMessage: { addListener: (f) => (listener = f) } } };
      (0, eval)(content);
      const send = (message) => new Promise((resolve) => listener(message, { id: 'extension' }, resolve));
      const probe = await send({ type: 'tvw:probe' });
      const fill = await send({
        type: 'tvw:fill',
        expectedOrigin: expectedOrigin ?? location.origin,
        username: 'alice@example.com',
        password: 'hunter2',
        totp: '123456',
      });
      const inputs = [...document.querySelectorAll('input')];
      const host = document.querySelector('login-box');
      if (host) inputs.push(...host.shadowRoot.querySelectorAll('input'));
      return {
        probe,
        fill,
        values: Object.fromEntries(inputs.map((el) => [el.name, el.value])),
        events: window.events,
        reactState: window.reactState ?? null,
      };
    },
    { content, expectedOrigin },
  );
  await page.close();
  return result;
}

test('fills the login of a plain form and leaves search and new-password fields alone', async () => {
  const { fill, values, events } = await run('plain');
  assert.deepEqual(fill, { ok: true, filled: { username: true, password: true, totp: false } });
  assert.deepEqual(values, { search: '', email: 'alice@example.com', pass: 'hunter2', newpass: '' });
  assert.deepEqual(events, ['input:email', 'change:email', 'input:pass', 'change:pass']);
});

test('controlled inputs (React, Vue) see the new values through their input events', async () => {
  const { reactState } = await run('react');
  assert.deepEqual(reactState, { login: 'alice@example.com', password: 'hunter2' });
});

test('the first step of a multi-step login gets the username only', async () => {
  const { probe, values } = await run('step1');
  assert.deepEqual(probe, { hasUsername: true, hasPassword: false, hasTotp: false });
  assert.deepEqual(values, { identifier: 'alice@example.com' });
});

test('a one-time-code page gets the current code', async () => {
  const { fill, values } = await run('otp');
  assert.equal(fill.filled.totp, true);
  assert.deepEqual(values, { code: '123456' });
});

test('fields inside open shadow roots are found', async () => {
  const { values } = await run('shadow');
  assert.deepEqual(values, { user: 'alice@example.com', pw: 'hunter2' });
});

test('hidden and invisible fields are never filled', async () => {
  const { fill, values } = await run('hidden');
  assert.equal(fill.ok, false);
  assert.deepEqual(values, { trap: '', user: '' });
});

test('nothing is filled when the page is no longer on the origin the popup saw', async () => {
  const { fill, values } = await run('plain', { expectedOrigin: 'https://elsewhere.example' });
  assert.deepEqual(fill, { ok: false, reason: 'navigated' });
  assert.equal(values.pass, '');
});
