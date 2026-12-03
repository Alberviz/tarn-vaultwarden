import { unwrapOrganizationKey, unwrapPrivateKey, unwrapSymmetricKey } from './crypto.js';
import { displayHost, uriMatches } from './domain.js';

export const CipherType = Object.freeze({ Login: 1, SecureNote: 2, Card: 3, Identity: 4, SshKey: 5 });

export function field(source, name) {
  if (!source || typeof source !== 'object') return undefined;
  if (name in source) return source[name];
  const pascal = name[0].toUpperCase() + name.slice(1);
  return source[pascal];
}

const SECRET_FIELDS = Object.freeze({
  password: ['login', 'password'],
  totp: ['login', 'totp'],
  notes: [null, 'notes'],
  cardNumber: ['card', 'number'],
  cardCode: ['card', 'code'],
});

async function decryptOptional(key, value) {
  if (value === null || value === undefined || value === '') return null;
  return key.decryptToString(value);
}

function last4(number) {
  const digits = String(number || '').replace(/\D/g, '');
  return digits.length >= 4 ? digits.slice(-4) : null;
}

export class Vault {
  #userKey;
  #orgKeys;
  #records;
  #summaries;

  constructor(userKey, orgKeys, records, summaries) {
    this.#userKey = userKey;
    this.#orgKeys = orgKeys;
    this.#records = records;
    this.#summaries = summaries;
  }

  static async open(userKey, sync) {
    const profile = field(sync, 'profile') ?? {};
    const orgKeys = new Map();
    const orgNames = new Map();
    const organizations = field(profile, 'organizations') ?? [];
    const encryptedPrivateKey = field(profile, 'privateKey');
    if (organizations.length && encryptedPrivateKey) {
      const privateKey = await unwrapPrivateKey(userKey, encryptedPrivateKey);
      await Promise.all(
        organizations.map(async (org) => {
          const id = field(org, 'id');
          const key = field(org, 'key');
          orgNames.set(id, field(org, 'name') ?? '');
          if (!key) return;
          try {
            orgKeys.set(id, await unwrapOrganizationKey(privateKey, key));
          } catch {
            orgKeys.delete(id);
          }
        }),
      );
    }

    const folderNames = new Map();
    await Promise.all(
      (field(sync, 'folders') ?? []).map(async (folder) => {
        try {
          folderNames.set(field(folder, 'id'), await userKey.decryptToString(field(folder, 'name')));
        } catch {
          folderNames.set(field(folder, 'id'), null);
        }
      }),
    );

    const vault = new Vault(userKey, orgKeys, new Map(), []);
    const results = await Promise.all((field(sync, 'ciphers') ?? []).map((cipher) => vault.#load(cipher, folderNames, orgNames)));
    vault.#summaries = results.filter(Boolean).sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
    return vault;
  }

  async #keyFor(cipher) {
    const orgId = field(cipher, 'organizationId');
    const base = orgId ? this.#orgKeys.get(orgId) : this.#userKey;
    if (!base) return null;
    const itemKey = field(cipher, 'key');
    return itemKey ? unwrapSymmetricKey(base, itemKey) : base;
  }

  async #load(cipher, folderNames, orgNames) {
    if (field(cipher, 'deletedDate')) return null;
    const id = field(cipher, 'id');
    const type = field(cipher, 'type');
    let key;
    try {
      key = await this.#keyFor(cipher);
    } catch {
      key = null;
    }
    if (!key) return null;
    try {
      const summary = {
        id,
        type,
        name: (await decryptOptional(key, field(cipher, 'name'))) ?? '',
        subtitle: null,
        username: null,
        uris: [],
        hosts: [],
        favorite: Boolean(field(cipher, 'favorite')),
        reprompt: Number(field(cipher, 'reprompt') ?? 0) === 1,
        folder: folderNames.get(field(cipher, 'folderId')) ?? null,
        organization: orgNames.get(field(cipher, 'organizationId')) ?? null,
        hasPassword: false,
        hasTotp: false,
        hasNotes: Boolean(field(cipher, 'notes')),
        revisionDate: field(cipher, 'revisionDate') ?? null,
      };
      if (type === CipherType.Login) {
        const login = field(cipher, 'login') ?? {};
        summary.username = await decryptOptional(key, field(login, 'username'));
        summary.subtitle = summary.username;
        summary.hasPassword = Boolean(field(login, 'password'));
        summary.hasTotp = Boolean(field(login, 'totp'));
        for (const entry of field(login, 'uris') ?? []) {
          const uri = await decryptOptional(key, field(entry, 'uri'));
          if (!uri) continue;
          const match = field(entry, 'match');
          summary.uris.push({ uri, match: match === undefined || match === null ? null : Number(match) });
        }
        summary.hosts = [...new Set(summary.uris.map((u) => displayHost(u.uri)).filter(Boolean))];
      } else if (type === CipherType.Card) {
        const card = field(cipher, 'card') ?? {};
        const brand = await decryptOptional(key, field(card, 'brand'));
        const digits = last4(await decryptOptional(key, field(card, 'number')));
        summary.subtitle = [brand, digits && `•••• ${digits}`].filter(Boolean).join(' ') || null;
      } else if (type === CipherType.Identity) {
        const identity = field(cipher, 'identity') ?? {};
        const first = await decryptOptional(key, field(identity, 'firstName'));
        const last = await decryptOptional(key, field(identity, 'lastName'));
        summary.subtitle = [first, last].filter(Boolean).join(' ') || null;
      }
      this.#records.set(id, cipher);
      return Object.freeze(summary);
    } catch {
      return null;
    }
  }

  get size() {
    return this.#summaries.length;
  }

  list() {
    return this.#summaries;
  }

  get(id) {
    return this.#summaries.find((s) => s.id === id) ?? null;
  }

  matching(pageUrl, { defaultMatch } = {}) {
    return this.#summaries.filter(
      (s) => s.type === CipherType.Login && s.uris.some((u) => uriMatches(u.uri, pageUrl, { match: u.match, defaultMatch })),
    );
  }

  search(query) {
    const terms = String(query || '')
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (!terms.length) return this.#summaries;
    return this.#summaries.filter((s) => {
      const haystack = [s.name, s.subtitle, s.folder, s.organization, ...s.hosts].filter(Boolean).join(' ').toLowerCase();
      return terms.every((t) => haystack.includes(t));
    });
  }

  async reveal(id, name) {
    const path = SECRET_FIELDS[name];
    const cipher = this.#records.get(id);
    if (!path || !cipher) return null;
    const key = await this.#keyFor(cipher);
    const container = path[0] ? field(cipher, path[0]) : cipher;
    return decryptOptional(key, field(container, path[1]));
  }

  async detail(id) {
    const cipher = this.#records.get(id);
    const summary = this.get(id);
    if (!cipher || !summary) return null;
    const key = await this.#keyFor(cipher);
    const read = (container, name) => decryptOptional(key, field(container, name));
    const out = { ...summary, notes: await read(cipher, 'notes'), fields: await this.customFields(id) };
    if (summary.type === CipherType.Login) {
      const login = field(cipher, 'login') ?? {};
      out.login = {
        username: summary.username,
        password: await read(login, 'password'),
        totp: await read(login, 'totp'),
        uris: summary.uris,
      };
    } else if (summary.type === CipherType.Card) {
      const card = field(cipher, 'card') ?? {};
      out.card = {};
      for (const name of ['cardholderName', 'brand', 'number', 'expMonth', 'expYear', 'code']) out.card[name] = await read(card, name);
    } else if (summary.type === CipherType.Identity) {
      const identity = field(cipher, 'identity') ?? {};
      out.identity = {};
      for (const name of [
        'title',
        'firstName',
        'middleName',
        'lastName',
        'email',
        'phone',
        'company',
        'username',
        'address1',
        'address2',
        'city',
        'state',
        'postalCode',
        'country',
      ]) {
        out.identity[name] = await read(identity, name);
      }
    } else if (summary.type === CipherType.SshKey) {
      const ssh = field(cipher, 'sshKey') ?? {};
      out.sshKey = {
        publicKey: await read(ssh, 'publicKey'),
        fingerprint: await read(ssh, 'keyFingerprint'),
        privateKey: await read(ssh, 'privateKey'),
      };
    }
    return out;
  }

  async customFields(id) {
    const cipher = this.#records.get(id);
    if (!cipher) return [];
    const key = await this.#keyFor(cipher);
    const out = [];
    for (const f of field(cipher, 'fields') ?? []) {
      out.push({
        name: await decryptOptional(key, field(f, 'name')),
        value: await decryptOptional(key, field(f, 'value')),
        type: Number(field(f, 'type') ?? 0),
      });
    }
    return out;
  }
}
