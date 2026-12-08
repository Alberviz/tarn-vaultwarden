import { unwrapOrganizationKey, unwrapPrivateKey, unwrapSymmetricKey } from './crypto.js';
import { displayHost, uriMatches } from './domain.js';

export const CipherType = Object.freeze({ Login: 1, SecureNote: 2, Card: 3, Identity: 4, SshKey: 5 });
export const PERSONAL_VAULT = 'personal';

function parseTerms(query) {
  return String(query || '')
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
}

function matchesQuery(summary, terms) {
  if (!terms.length) return true;
  const haystack = [summary.name, summary.subtitle, summary.folder, summary.organization, ...summary.hosts]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  return terms.every((t) => haystack.includes(t));
}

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
  #profileId;
  #userKey;
  #orgKeys;
  #folders;
  #organizations;
  #collections;
  #records;
  #summaries;

  constructor({ profileId, userKey, orgKeys, folders, organizations, collections, records, summaries }) {
    this.#profileId = profileId;
    this.#userKey = userKey;
    this.#orgKeys = orgKeys;
    this.#folders = folders;
    this.#organizations = organizations;
    this.#collections = collections;
    this.#records = records;
    this.#summaries = summaries;
  }

  static async open(userKey, sync) {
    const profile = field(sync, 'profile') ?? {};
    const profileId = field(profile, 'id') ?? null;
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
    const folders = [];
    await Promise.all(
      (field(sync, 'folders') ?? []).map(async (folder) => {
        const id = field(folder, 'id');
        try {
          const name = await userKey.decryptToString(field(folder, 'name'));
          folderNames.set(id, name);
          folders.push(Object.freeze({ id, name }));
        } catch {
          folderNames.set(id, null);
        }
      }),
    );
    folders.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));

    const collections = [];
    await Promise.all(
      (field(sync, 'collections') ?? []).map(async (collection) => {
        const id = field(collection, 'id');
        const organizationId = field(collection, 'organizationId');
        const orgKey = orgKeys.get(organizationId);
        if (!orgKey) return;
        try {
          const name = await orgKey.decryptToString(field(collection, 'name'));
          collections.push(
            Object.freeze({
              id,
              organizationId,
              name,
              readOnly: Boolean(field(collection, 'readOnly')),
              hidePasswords: Boolean(field(collection, 'hidePasswords')),
            }),
          );
        } catch {
          return;
        }
      }),
    );
    collections.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));

    const orgList = [...orgNames.entries()]
      .filter(([id]) => orgKeys.has(id))
      .map(([id, name]) => Object.freeze({ id, name }))
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));

    const vault = new Vault({
      profileId,
      userKey,
      orgKeys,
      folders: Object.freeze(folders),
      organizations: Object.freeze(orgList),
      collections: Object.freeze(collections),
      records: new Map(),
      summaries: [],
    });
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
      const folderId = field(cipher, 'folderId') ?? null;
      const organizationId = field(cipher, 'organizationId') ?? null;
      const rawCollections = field(cipher, 'collectionIds');
      const summary = {
        id,
        type,
        name: (await decryptOptional(key, field(cipher, 'name'))) ?? '',
        subtitle: null,
        username: null,
        uris: [],
        hosts: [],
        favorite: Boolean(field(cipher, 'favorite')),
        edit: field(cipher, 'edit') !== false,
        viewPassword: field(cipher, 'viewPassword') !== false,
        reprompt: Number(field(cipher, 'reprompt') ?? 0) === 1,
        folderId,
        folder: folderNames.get(folderId) ?? null,
        organizationId,
        organization: orgNames.get(organizationId) ?? null,
        collectionIds: Array.isArray(rawCollections) ? [...rawCollections] : [],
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

  get profileId() {
    return this.#profileId;
  }

  folders() {
    return this.#folders;
  }

  organizations() {
    return this.#organizations;
  }

  collections(organizationId = null) {
    if (!organizationId) return this.#collections;
    return this.#collections.filter((c) => c.organizationId === organizationId);
  }

  encryptionKey(organizationId = null) {
    return organizationId ? (this.#orgKeys.get(organizationId) ?? null) : this.#userKey;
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
    return this.filter({ query });
  }

  filter({ query = '', type = null, folderId = undefined, organizationId = null, collectionId = null } = {}) {
    const terms = parseTerms(query);
    const hasType = type !== null && type !== undefined;
    const hasFolder = folderId !== undefined;
    const hasOrg = organizationId !== null && organizationId !== undefined && organizationId !== '';
    const hasCollection = Boolean(collectionId);
    if (!terms.length && !hasType && !hasFolder && !hasOrg && !hasCollection) return this.#summaries;
    return this.#summaries.filter((s) => {
      if (hasType && s.type !== type) return false;
      if (hasFolder && s.folderId !== folderId) return false;
      if (hasOrg) {
        if (organizationId === PERSONAL_VAULT) {
          if (s.organizationId !== null) return false;
        } else if (s.organizationId !== organizationId) {
          return false;
        }
      }
      if (hasCollection && !s.collectionIds.includes(collectionId)) return false;
      return matchesQuery(s, terms);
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
