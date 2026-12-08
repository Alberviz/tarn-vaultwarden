import { CryptoError, randomBytes, SymmetricKey, unwrapSymmetricKey } from './crypto.js';
import { wipe } from './encoding.js';
import { CipherType, field } from './vault.js';

const CARD_FIELDS = Object.freeze(['cardholderName', 'brand', 'number', 'expMonth', 'expYear', 'code']);
const IDENTITY_FIELDS = Object.freeze([
  'title',
  'firstName',
  'middleName',
  'lastName',
  'address1',
  'address2',
  'address3',
  'city',
  'state',
  'postalCode',
  'country',
  'company',
  'email',
  'phone',
  'ssn',
  'username',
  'passportNumber',
  'licenseNumber',
]);
const MAX_PASSWORD_HISTORY = 5;

async function encryptOptional(key, value) {
  if (value === null || value === undefined || value === '') return null;
  return key.encryptString(String(value));
}

async function decryptOptional(key, value) {
  if (value === null || value === undefined || value === '') return null;
  return key.decryptToString(value);
}

async function encryptFields(key, fields) {
  if (!Array.isArray(fields) || fields.length === 0) return [];
  const out = [];
  for (const item of fields) {
    const type = Number(item.type ?? 0);
    const linkedId = item.linkedId ?? null;
    if (type !== 3 && !item.name && !item.value) continue;
    out.push({
      type,
      name: await encryptOptional(key, item.name),
      value: type === 3 ? null : await encryptOptional(key, item.value),
      linkedId,
    });
  }
  return out;
}

async function encryptUris(key, uris) {
  if (!Array.isArray(uris)) return [];
  const out = [];
  for (const entry of uris) {
    const text = typeof entry === 'string' ? entry.trim() : String(entry?.uri ?? '').trim();
    if (!text) continue;
    const match =
      typeof entry === 'object' && entry !== null && entry.match !== undefined && entry.match !== null ? Number(entry.match) : null;
    out.push({ uri: await key.encryptString(text), match });
  }
  return out;
}

async function encryptCard(key, draftCard, existingCard = null) {
  const out = existingCard ? { ...existingCard } : {};
  for (const name of CARD_FIELDS) {
    if (draftCard && name in draftCard) out[name] = await encryptOptional(key, draftCard[name]);
    else if (!(name in out)) out[name] = field(existingCard, name) ?? null;
  }
  return out;
}

async function encryptIdentity(key, draftIdentity, existingIdentity = null) {
  const out = existingIdentity ? { ...existingIdentity } : {};
  for (const name of IDENTITY_FIELDS) {
    if (draftIdentity && name in draftIdentity) out[name] = await encryptOptional(key, draftIdentity[name]);
    else if (!(name in out)) out[name] = field(existingIdentity, name) ?? null;
  }
  return out;
}

async function resolveCipherKey(vault, raw) {
  const organizationId = field(raw, 'organizationId') ?? null;
  const baseKey = vault.encryptionKey(organizationId);
  if (!baseKey) throw new CryptoError('Missing encryption key for this vault', 'key-missing');
  const wrapped = field(raw, 'key') ?? null;
  const key = wrapped ? await unwrapSymmetricKey(baseKey, wrapped) : baseKey;
  return { key, wrapped, organizationId };
}

export async function decryptCipherForEdit(vault, raw) {
  const { key, organizationId } = await resolveCipherKey(vault, raw);
  const read = (container, name) => decryptOptional(key, field(container, name));
  const type = Number(field(raw, 'type'));
  const rawCollections = field(raw, 'collectionIds');
  const out = {
    id: field(raw, 'id'),
    type,
    organizationId,
    folderId: field(raw, 'folderId') ?? null,
    collectionIds: Array.isArray(rawCollections) ? [...rawCollections] : [],
    favorite: Boolean(field(raw, 'favorite')),
    reprompt: Number(field(raw, 'reprompt') ?? 0) === 1,
    edit: field(raw, 'edit') !== false,
    viewPassword: field(raw, 'viewPassword') !== false,
    name: (await read(raw, 'name')) ?? '',
    notes: (await read(raw, 'notes')) ?? '',
    fields: [],
  };
  for (const item of field(raw, 'fields') ?? []) {
    const itemType = Number(field(item, 'type') ?? 0);
    out.fields.push({
      type: itemType,
      name: (await decryptOptional(key, field(item, 'name'))) ?? '',
      value: itemType === 3 ? null : ((await decryptOptional(key, field(item, 'value'))) ?? ''),
      linkedId: field(item, 'linkedId') ?? null,
    });
  }
  if (type === CipherType.Login) {
    const login = field(raw, 'login') ?? {};
    const uris = [];
    for (const entry of field(login, 'uris') ?? []) {
      const uri = await decryptOptional(key, field(entry, 'uri'));
      if (!uri) continue;
      const match = field(entry, 'match');
      uris.push({ uri, match: match === undefined || match === null ? null : Number(match) });
    }
    out.login = {
      username: (await read(login, 'username')) ?? '',
      password: (await read(login, 'password')) ?? '',
      totp: (await read(login, 'totp')) ?? '',
      uris,
    };
  } else if (type === CipherType.Card) {
    const card = field(raw, 'card') ?? {};
    out.card = {};
    for (const name of CARD_FIELDS) out.card[name] = (await read(card, name)) ?? '';
  } else if (type === CipherType.Identity) {
    const identity = field(raw, 'identity') ?? {};
    out.identity = {};
    for (const name of IDENTITY_FIELDS) out.identity[name] = (await read(identity, name)) ?? '';
  } else if (type === CipherType.SecureNote) {
    out.secureNote = { type: Number(field(field(raw, 'secureNote'), 'type') ?? 0) };
  }
  return out;
}

export async function buildNewCipher(vault, draft) {
  const organizationId = draft.organizationId || null;
  const baseKey = vault.encryptionKey(organizationId);
  if (!baseKey) throw new CryptoError('Missing encryption key for this vault', 'key-missing');

  const itemKeyBytes = randomBytes(64);
  let itemKey;
  let wrappedKey;
  try {
    itemKey = await SymmetricKey.fromBytes(itemKeyBytes);
    wrappedKey = await baseKey.encrypt(itemKeyBytes);
  } finally {
    wipe(itemKeyBytes);
  }

  const type = Number(draft.type);
  const cipher = {
    encryptedFor: vault.profileId,
    type,
    organizationId,
    folderId: draft.folderId || null,
    name: await encryptOptional(itemKey, draft.name),
    notes: await encryptOptional(itemKey, draft.notes),
    favorite: Boolean(draft.favorite),
    reprompt: draft.reprompt ? 1 : 0,
    key: wrappedKey,
    fields: await encryptFields(itemKey, draft.fields),
    login: null,
    card: null,
    identity: null,
    secureNote: null,
  };

  if (type === CipherType.Login) {
    const login = draft.login ?? {};
    cipher.login = {
      username: await encryptOptional(itemKey, login.username),
      password: await encryptOptional(itemKey, login.password),
      totp: await encryptOptional(itemKey, login.totp),
      uris: await encryptUris(itemKey, login.uris),
      autofillOnPageLoad: null,
      fido2Credentials: null,
      passwordRevisionDate: null,
    };
  } else if (type === CipherType.SecureNote) {
    cipher.secureNote = { type: 0 };
  } else if (type === CipherType.Card) {
    cipher.card = await encryptCard(itemKey, draft.card ?? {});
  } else if (type === CipherType.Identity) {
    cipher.identity = await encryptIdentity(itemKey, draft.identity ?? {});
  } else {
    throw new CryptoError(`Unsupported item type ${type}`, 'cipher-type');
  }

  const collectionIds = organizationId && Array.isArray(draft.collectionIds) ? [...draft.collectionIds] : [];
  return { cipher, collectionIds };
}

export async function buildUpdatedCipher(vault, existing, draft) {
  const { key, wrapped, organizationId } = await resolveCipherKey(vault, existing);
  const type = Number(field(existing, 'type'));
  const rawCollections = field(existing, 'collectionIds');
  const existingHistory = field(existing, 'passwordHistory');
  let passwordHistory = Array.isArray(existingHistory) ? existingHistory.map((h) => ({ ...h })) : null;

  const cipher = {
    encryptedFor: vault.profileId,
    type,
    organizationId,
    folderId: 'folderId' in draft ? draft.folderId || null : (field(existing, 'folderId') ?? null),
    name: await encryptOptional(key, draft.name),
    notes: 'notes' in draft ? await encryptOptional(key, draft.notes) : (field(existing, 'notes') ?? null),
    favorite: 'favorite' in draft ? Boolean(draft.favorite) : Boolean(field(existing, 'favorite')),
    reprompt: 'reprompt' in draft ? (draft.reprompt ? 1 : 0) : Number(field(existing, 'reprompt') ?? 0),
    key: wrapped,
    fields: 'fields' in draft ? await encryptFields(key, draft.fields) : (field(existing, 'fields') ?? []),
    login: field(existing, 'login') ?? null,
    card: field(existing, 'card') ?? null,
    identity: field(existing, 'identity') ?? null,
    secureNote: field(existing, 'secureNote') ?? null,
    sshKey: field(existing, 'sshKey') ?? null,
    lastKnownRevisionDate: field(existing, 'revisionDate') ?? null,
  };

  if (Array.isArray(rawCollections)) cipher.collectionIds = [...rawCollections];

  if (type === CipherType.Login && draft.login) {
    const existingLogin = field(existing, 'login') ?? {};
    const prevEncPassword = field(existingLogin, 'password') ?? null;
    const prevPlainPassword = prevEncPassword ? await decryptOptional(key, prevEncPassword) : null;
    const nextPassword = draft.login.password ?? '';
    const passwordChanged = (prevPlainPassword ?? '') !== nextPassword;
    if (passwordChanged && prevEncPassword) {
      const entry = { password: prevEncPassword, lastUsedDate: new Date().toISOString() };
      passwordHistory = [entry, ...(passwordHistory ?? [])].slice(0, MAX_PASSWORD_HISTORY);
    }
    const preserved = { ...existingLogin };
    delete preserved.Username;
    delete preserved.Password;
    delete preserved.Totp;
    delete preserved.Uris;
    delete preserved.Fido2Credentials;
    delete preserved.AutofillOnPageLoad;
    delete preserved.PasswordRevisionDate;
    cipher.login = {
      ...preserved,
      username: 'username' in draft.login ? await encryptOptional(key, draft.login.username) : (field(existingLogin, 'username') ?? null),
      password: 'password' in draft.login ? await encryptOptional(key, draft.login.password) : prevEncPassword,
      totp: 'totp' in draft.login ? await encryptOptional(key, draft.login.totp) : (field(existingLogin, 'totp') ?? null),
      uris: 'uris' in draft.login ? await encryptUris(key, draft.login.uris) : (field(existingLogin, 'uris') ?? []),
      fido2Credentials: field(existingLogin, 'fido2Credentials') ?? null,
      autofillOnPageLoad: field(existingLogin, 'autofillOnPageLoad') ?? null,
      passwordRevisionDate: passwordChanged ? new Date().toISOString() : (field(existingLogin, 'passwordRevisionDate') ?? null),
    };
  } else if (type === CipherType.Card && draft.card) {
    cipher.card = await encryptCard(key, draft.card, field(existing, 'card'));
  } else if (type === CipherType.Identity && draft.identity) {
    cipher.identity = await encryptIdentity(key, draft.identity, field(existing, 'identity'));
  } else if (type === CipherType.SecureNote) {
    cipher.secureNote = field(existing, 'secureNote') ?? { type: 0 };
  }

  if (passwordHistory !== null) cipher.passwordHistory = passwordHistory;
  return cipher;
}
