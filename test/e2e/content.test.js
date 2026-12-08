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
  server = http.createServer((req, res) => {
    const headers = { 'Content-Type': 'text/html' };
    if (req.url?.includes('csp=strict')) headers['Content-Security-Policy'] = "style-src 'none'";
    res.writeHead(200, headers);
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

test('fills card inputs, selects and MM/YY expiry while ignoring off-screen decoy fields', async () => {
  const page = await browser.newPage();
  await page.goto(`${origin}/#card`);
  const result = await page.evaluate(
    async ({ content }) => {
      let listener;
      window.chrome = { runtime: { id: 'extension', onMessage: { addListener: (f) => (listener = f) } } };
      (0, eval)(content);
      const fill = await new Promise((resolve) =>
        listener(
          {
            type: 'tvw:fill',
            expectedOrigin: location.origin,
            card: { cardholderName: 'Alice Example', number: '4111111111111111', expMonth: '4', expYear: '2029', code: '321' },
          },
          { id: 'extension' },
          resolve,
        ),
      );
      const fields = [...document.querySelectorAll('input, select')];
      return { fill, values: Object.fromEntries(fields.map((el) => [el.name, el.value])) };
    },
    { content },
  );
  await page.close();
  assert.equal(result.fill.ok, true);
  assert.equal(result.values.holder, 'Alice Example');
  assert.equal(result.values.num, '4111111111111111');
  assert.equal(result.values.month, '04');
  assert.equal(result.values.year, '29');
  assert.equal(result.values.exp, '04/29');
  assert.equal(result.values.cvc, '321');
  assert.equal(result.values.offscreen, '');
});

test('fills identity inputs, textarea and country select', async () => {
  const page = await browser.newPage();
  await page.goto(`${origin}/#identity`);
  const result = await page.evaluate(
    async ({ content }) => {
      let listener;
      window.chrome = { runtime: { id: 'extension', onMessage: { addListener: (f) => (listener = f) } } };
      (0, eval)(content);
      const fill = await new Promise((resolve) =>
        listener(
          {
            type: 'tvw:fill',
            expectedOrigin: location.origin,
            identity: {
              firstName: 'Alice',
              lastName: 'Example',
              email: 'alice@example.com',
              phone: '+34600111222',
              address1: 'Calle Mayor 1',
              postalCode: '28001',
              country: 'Spain',
            },
          },
          { id: 'extension' },
          resolve,
        ),
      );
      const fields = [...document.querySelectorAll('input, select, textarea')];
      return { fill, values: Object.fromEntries(fields.map((el) => [el.name, el.value])) };
    },
    { content },
  );
  await page.close();
  assert.equal(result.fill.ok, true);
  assert.deepEqual(result.values, {
    fname: 'Alice',
    lname: 'Example',
    mail: 'alice@example.com',
    tel: '+34600111222',
    addr: 'Calle Mayor 1',
    zip: '28001',
    country: 'ES',
  });
});

test('inline menu uses closed shadow DOM, rejects synthetic events, works under strict CSP and scopes card fill to its form', async () => {
  const page = await browser.newPage();
  await page.goto(`${origin}/?csp=strict#card`);
  await page.evaluate(
    ({ content }) => {
      window.sentMessages = [];
      window.chrome = {
        runtime: {
          id: 'extension',
          onMessage: { addListener: () => {} },
          sendMessage: async (msg) => {
            window.sentMessages.push(msg);
            if (msg.type === 'tvw:inline-query') {
              return { locked: false, items: [{ id: 'card-1', type: 3, name: 'Personal Visa', subtitle: 'Visa •••• 1111' }] };
            }
            if (msg.type === 'tvw:inline-fill') {
              return {
                ok: true,
                kind: 'card',
                data: { cardholderName: 'Alice', number: '4111111111111111', expMonth: '12', expYear: '2030', code: '999' },
              };
            }
            return null;
          },
        },
      };
      (0, eval)(content);
      document.querySelector('input[name="num"]').dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
    },
    { content },
  );

  const afterSynthetic = await page.evaluate(() => ({
    messages: window.sentMessages.length,
    host: Boolean(document.querySelector('[data-tvw-inline]')),
  }));
  assert.deepEqual(afterSynthetic, { messages: 0, host: false });

  await page.click('input[name="num"]');
  await page.waitForSelector('[data-tvw-inline]', { state: 'attached' });
  const closedCheck = await page.evaluate(() => document.querySelector('[data-tvw-inline]').shadowRoot);
  assert.equal(closedCheck, null);

  const numBox = await page.locator('input[name="num"]').boundingBox();
  await page.mouse.click(numBox.x + numBox.width - 14, numBox.y + numBox.height / 2);
  await page.mouse.click(numBox.x + 60, numBox.y + numBox.height + 24);
  await page.waitForFunction(() => document.querySelector('input[name="num"]').value === '4111111111111111');

  const values = await page.evaluate(() => ({
    holder: document.querySelector('input[name="holder"]').value,
    num: document.querySelector('input[name="num"]').value,
    otherNum: document.querySelector('input[name="other_num"]').value,
    offscreen: document.querySelector('input[name="offscreen"]').value,
  }));
  await page.close();
  assert.deepEqual(values, { holder: 'Alice', num: '4111111111111111', otherNum: '', offscreen: '' });
});
