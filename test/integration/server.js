import { SymmetricKey, randomBytes } from '../../src/lib/crypto.js';
import { toBase64 } from '../../src/lib/encoding.js';
import { createAccount, rsaEncrypt } from '../helpers/account.js';

export class TestServer {
  constructor(baseUrl) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
  }

  async request(path, { method = 'GET', token, json, form } = {}) {
    const headers = { Accept: 'application/json' };
    let body;
    if (token) headers.Authorization = `Bearer ${token}`;
    if (json !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(json);
    }
    if (form) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(form).toString();
    }
    const response = await fetch(`${this.baseUrl}${path}`, { method, headers, body });
    const text = await response.text();
    if (!response.ok) throw new Error(`${method} ${path} -> ${response.status}: ${text.slice(0, 300)}`);
    return text ? JSON.parse(text) : null;
  }

  async register({ email, password, kdf = { type: 0, iterations: 600000, memory: null, parallelism: null } }) {
    const account = await createAccount({ email, password, kdf });
    const emailVerificationToken = await this.request('/identity/accounts/register/send-verification-email', {
      method: 'POST',
      json: { email, name: 'Test', receiveMarketingEmails: false },
    });
    await this.request('/identity/accounts/register/finish', {
      method: 'POST',
      json: {
        email,
        emailVerificationToken,
        masterPasswordHash: account.passwordHash,
        masterPasswordHint: null,
        userSymmetricKey: account.encryptedUserKey,
        userAsymmetricKeys: { publicKey: toBase64(account.publicKey), encryptedPrivateKey: account.encryptedPrivateKey },
        kdf: kdf.type,
        kdfIterations: kdf.iterations,
        kdfMemory: kdf.memory,
        kdfParallelism: kdf.parallelism,
      },
    });
    return account;
  }

  async token(account, extra = {}) {
    return this.request('/identity/connect/token', {
      method: 'POST',
      form: {
        grant_type: 'password',
        username: account.email,
        password: account.passwordHash,
        scope: 'api offline_access',
        client_id: 'web',
        deviceType: '9',
        deviceIdentifier: '00000000-0000-4000-8000-000000000001',
        deviceName: 'fixture',
        ...extra,
      },
    });
  }

  async seed(account) {
    const { access_token: token } = await this.token(account);
    const { id: userId } = await this.request('/api/accounts/profile', { token });
    const key = account.userKey;
    const enc = (text) => key.encryptString(text);

    const folder = await this.request('/api/folders', { method: 'POST', token, json: { name: await enc('Work') } });

    const login = async (name, username, password, uris, extra = {}) =>
      this.request('/api/ciphers', {
        method: 'POST',
        token,
        json: {
          encryptedFor: userId,
          type: 1,
          name: await enc(name),
          notes: null,
          favorite: false,
          folderId: null,
          organizationId: null,
          reprompt: 0,
          login: {
            username: username && (await enc(username)),
            password: password && (await enc(password)),
            totp: extra.totp ? await enc(extra.totp) : null,
            uris: await Promise.all(uris.map(async ([uri, match]) => ({ uri: await enc(uri), match }))),
          },
          fields: [],
          ...extra.cipher,
        },
      });

    await login('Example', 'alice@example.com', 'hunter2', [['https://example.com', null]], {
      totp: 'otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example',
      cipher: { folderId: folder.id, notes: await enc('A note') },
    });
    await login('Example admin', 'root', 'correct horse', [['https://admin.example.com:8443', 1]]);
    await login('Other site', 'bob', 's3cret', [['https://other.test', null]]);

    const itemKeyBytes = randomBytes(64);
    const itemKey = await SymmetricKey.fromBytes(itemKeyBytes);
    await this.request('/api/ciphers', {
      method: 'POST',
      token,
      json: {
        encryptedFor: userId,
        type: 1,
        key: await key.encrypt(itemKeyBytes),
        name: await itemKey.encryptString('Item key entry'),
        login: { username: await itemKey.encryptString('carol'), password: await itemKey.encryptString('item-key-pass'), uris: [] },
        fields: [{ type: 0, name: await itemKey.encryptString('PIN'), value: await itemKey.encryptString('1234') }],
        reprompt: 0,
      },
    });

    await this.request('/api/ciphers', {
      method: 'POST',
      token,
      json: {
        encryptedFor: userId,
        type: 3,
        name: await enc('Visa'),
        card: {
          cardholderName: await enc('Alice'),
          brand: await enc('Visa'),
          number: await enc('4111111111111111'),
          expMonth: await enc('12'),
          expYear: await enc('2030'),
          code: await enc('123'),
        },
        reprompt: 0,
      },
    });

    await this.request('/api/ciphers', {
      method: 'POST',
      token,
      json: {
        encryptedFor: userId,
        type: 2,
        name: await enc('Wifi'),
        notes: await enc('Network password'),
        secureNote: { type: 0 },
        reprompt: 0,
      },
    });

    const orgKeyBytes = randomBytes(64);
    const orgKey = await SymmetricKey.fromBytes(orgKeyBytes);
    const org = await this.request('/api/organizations', {
      method: 'POST',
      token,
      json: {
        name: 'Family',
        billingEmail: account.email,
        planType: 0,
        key: await rsaEncrypt(account.publicKey, orgKeyBytes),
        collectionName: await orgKey.encryptString('Shared'),
        keys: { publicKey: toBase64(account.publicKey), encryptedPrivateKey: account.encryptedPrivateKey },
      },
    });
    const collections = await this.request(`/api/organizations/${org.id}/collections`, { token });
    const collectionId = (collections.data ?? collections.Data)[0].id;
    await this.request('/api/ciphers/create', {
      method: 'POST',
      token,
      json: {
        cipher: {
          encryptedFor: userId,
          type: 1,
          organizationId: org.id,
          name: await orgKey.encryptString('Shared streaming'),
          login: {
            username: await orgKey.encryptString('family'),
            password: await orgKey.encryptString('popcorn'),
            uris: [{ uri: await orgKey.encryptString('https://stream.example.net'), match: null }],
          },
          reprompt: 0,
        },
        collectionIds: [collectionId],
      },
    });

    const deleted = await login('Deleted', 'gone', 'gone', []);
    await this.request(`/api/ciphers/${deleted.id}/delete`, { method: 'PUT', token });
  }

  async enableAuthenticator(account) {
    const { access_token: token } = await this.token(account);
    const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    const { totp } = await import('../../src/lib/totp.js');
    const { code } = await totp(secret);
    await this.request('/api/two-factor/authenticator', {
      method: 'POST',
      token,
      json: { key: secret, token: code, masterPasswordHash: account.passwordHash },
    });
    return secret;
  }
}
