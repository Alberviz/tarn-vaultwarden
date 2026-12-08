import { field } from './vault.js';

export const CLIENT_NAME = 'browser';
export const DEVICE_TYPE_CHROME_EXTENSION = 2;

export const TwoFactorProvider = Object.freeze({
  Authenticator: 0,
  Email: 1,
  Duo: 2,
  YubiKey: 3,
  U2f: 4,
  Remember: 5,
  OrganizationDuo: 6,
  WebAuthn: 7,
});

export class ApiError extends Error {
  constructor(message, { code, status = 0, details = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.details = details;
  }
}

const CLOUD = new Map([
  ['vault.bitwarden.com', { api: 'https://api.bitwarden.com', identity: 'https://identity.bitwarden.com' }],
  ['vault.bitwarden.eu', { api: 'https://api.bitwarden.eu', identity: 'https://identity.bitwarden.eu' }],
]);

export function normalizeServerUrl(input) {
  let text = String(input ?? '').trim();
  if (!text) throw new ApiError('Enter the address of your server', { code: 'server-missing' });
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `https://${text}`;
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new ApiError('The server address is not a valid URL', { code: 'server-invalid' });
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new ApiError('The server address must start with https://', { code: 'server-invalid' });
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new ApiError('The server address must not contain credentials, a query or a fragment', { code: 'server-invalid' });
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
}

export function endpoints(serverUrl) {
  const base = normalizeServerUrl(serverUrl);
  const cloud = CLOUD.get(new URL(base).host);
  if (cloud) return { base, ...cloud };
  return { base, api: `${base}/api`, identity: `${base}/identity` };
}

export function serverOrigins(serverUrl) {
  const { api, identity } = endpoints(serverUrl);
  return [...new Set([api, identity].map((address) => `${new URL(address).origin}/*`))];
}

function errorMessage(body) {
  if (!body || typeof body !== 'object') return null;
  const model = field(body, 'errorModel');
  return (
    field(model, 'message') ||
    field(body, 'message') ||
    field(body, 'error_description') ||
    (typeof body.error === 'string' ? body.error : null)
  );
}

export class BitwardenClient {
  #endpoints;
  #fetch;
  #clientVersion;
  #device;

  constructor({ serverUrl, device, clientVersion, fetch = globalThis.fetch.bind(globalThis) }) {
    this.#endpoints = endpoints(serverUrl);
    this.#fetch = fetch;
    this.#clientVersion = clientVersion;
    this.#device = device;
  }

  get endpoints() {
    return this.#endpoints;
  }

  #headers(extra = {}) {
    return {
      Accept: 'application/json',
      'Bitwarden-Client-Name': CLIENT_NAME,
      'Bitwarden-Client-Version': this.#clientVersion,
      'Device-Type': String(this.#device.type),
      ...extra,
    };
  }

  async #fetchOnce(url, init) {
    return this.#fetch(url, { ...init, credentials: 'omit', cache: 'no-store', redirect: 'error' });
  }

  async #request(url, init, { retry = false } = {}) {
    let response;
    try {
      response = await this.#fetchOnce(url, init);
    } catch (firstError) {
      if (!retry || firstError?.name === 'AbortError') {
        throw new ApiError('The server could not be reached', {
          code: 'network',
          details: String(firstError?.message || firstError),
        });
      }
      try {
        response = await this.#fetchOnce(url, init);
      } catch (error) {
        throw new ApiError('The server could not be reached', {
          code: 'network',
          details: String(error?.message || firstError?.message || error),
        });
      }
    }
    const text = await response.text();
    let body = null;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
    }
    return { response, body };
  }

  async alive() {
    const { response } = await this.#request(`${this.#endpoints.api}/alive`, { method: 'GET', headers: this.#headers() }, { retry: true });
    return response.ok;
  }

  async prelogin(email) {
    const { response, body } = await this.#request(
      `${this.#endpoints.identity}/accounts/prelogin`,
      {
        method: 'POST',
        headers: this.#headers({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ email }),
      },
      { retry: true },
    );
    if (!response.ok || !body) {
      throw new ApiError(errorMessage(body) || 'The server refused the login request', { code: 'prelogin', status: response.status });
    }
    return body;
  }

  async token({ email, passwordHash, twoFactor = null, newDeviceOtp = null }) {
    const form = new URLSearchParams({
      grant_type: 'password',
      username: email,
      password: passwordHash,
      scope: 'api offline_access',
      client_id: CLIENT_NAME,
      deviceType: String(this.#device.type),
      deviceIdentifier: this.#device.identifier,
      deviceName: this.#device.name,
    });
    if (twoFactor) {
      form.set('twoFactorToken', String(twoFactor.token));
      form.set('twoFactorProvider', String(twoFactor.provider));
      form.set('twoFactorRemember', twoFactor.remember ? '1' : '0');
    }
    if (newDeviceOtp) form.set('newDeviceOtp', String(newDeviceOtp));
    return this.#tokenRequest(form);
  }

  async refresh(refreshToken) {
    return this.#tokenRequest(new URLSearchParams({ grant_type: 'refresh_token', client_id: CLIENT_NAME, refresh_token: refreshToken }));
  }

  async #tokenRequest(form) {
    const { response, body } = await this.#request(`${this.#endpoints.identity}/connect/token`, {
      method: 'POST',
      headers: this.#headers({ 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' }),
      body: form.toString(),
    });
    if (response.ok && body && body.access_token) return body;
    const providers = field(body, 'twoFactorProviders2') ?? field(body, 'twoFactorProviders');
    if (providers) {
      const list = Array.isArray(providers) ? providers : Object.keys(providers);
      throw new ApiError('Two-step login is required', {
        code: 'two-factor-required',
        status: response.status,
        details: { providers: list.map(Number), info: Array.isArray(providers) ? {} : providers },
      });
    }
    const message = errorMessage(body) || `The server answered ${response.status}`;
    if (/new device verification/i.test(message)) {
      throw new ApiError('Enter the verification code sent to your email', { code: 'new-device-otp', status: response.status });
    }
    if (form.has('twoFactorToken') && /totp|two.?factor|two.?step|code/i.test(message)) {
      throw new ApiError('The two-step login code is not valid', { code: 'two-factor-invalid', status: response.status });
    }
    if (response.status === 400 && /username or password|invalid_grant/i.test(message)) {
      throw new ApiError('Email or master password is incorrect', { code: 'credentials', status: response.status });
    }
    throw new ApiError(message, { code: 'token', status: response.status });
  }

  async sendEmailCode({ email, passwordHash }) {
    const { response, body } = await this.#request(`${this.#endpoints.api}/two-factor/send-email-login`, {
      method: 'POST',
      headers: this.#headers({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ email, masterPasswordHash: passwordHash, deviceIdentifier: this.#device.identifier }),
    });
    if (!response.ok) {
      throw new ApiError(errorMessage(body) || 'The code could not be sent', { code: 'email-code', status: response.status });
    }
  }

  async sync(accessToken) {
    const { response, body } = await this.#request(
      `${this.#endpoints.api}/sync?excludeDomains=true`,
      {
        method: 'GET',
        headers: this.#headers({ Authorization: `Bearer ${accessToken}` }),
      },
      { retry: true },
    );
    if (response.status === 401) throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
    if (!response.ok || !body) {
      throw new ApiError(errorMessage(body) || 'The vault could not be downloaded', { code: 'sync', status: response.status });
    }
    return body;
  }

  async getCipher(accessToken, id) {
    const { response, body } = await this.#request(
      `${this.#endpoints.api}/ciphers/${encodeURIComponent(id)}`,
      {
        method: 'GET',
        headers: this.#headers({ Authorization: `Bearer ${accessToken}` }),
      },
      { retry: true },
    );
    if (response.status === 401) throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
    if (!response.ok || !body) {
      throw new ApiError(errorMessage(body) || 'The item could not be loaded', { code: 'cipher', status: response.status });
    }
    return body;
  }

  async createCipher(accessToken, cipher) {
    const { response, body } = await this.#request(`${this.#endpoints.api}/ciphers`, {
      method: 'POST',
      headers: this.#headers({ Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' }),
      body: JSON.stringify(cipher),
    });
    if (response.status === 401) throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
    if (!response.ok || !body) {
      throw new ApiError(errorMessage(body) || 'The item could not be saved', { code: 'cipher', status: response.status });
    }
    return body;
  }

  async createOrgCipher(accessToken, cipher, collectionIds) {
    const { response, body } = await this.#request(`${this.#endpoints.api}/ciphers/create`, {
      method: 'POST',
      headers: this.#headers({ Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' }),
      body: JSON.stringify({ cipher, collectionIds }),
    });
    if (response.status === 401) throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
    if (!response.ok || !body) {
      throw new ApiError(errorMessage(body) || 'The item could not be saved', { code: 'cipher', status: response.status });
    }
    return body;
  }

  async updateCipher(accessToken, id, cipher) {
    const { response, body } = await this.#request(`${this.#endpoints.api}/ciphers/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: this.#headers({ Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' }),
      body: JSON.stringify(cipher),
    });
    if (response.status === 401) throw new ApiError('The session expired', { code: 'unauthorized', status: 401 });
    if (!response.ok || !body) {
      throw new ApiError(errorMessage(body) || 'The item could not be updated', { code: 'cipher', status: response.status });
    }
    return body;
  }
}
