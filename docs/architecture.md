# Architecture

Vaultwarden for Tarn is plain JavaScript loaded by Tarn exactly as it sits in `src/`: ES modules, no bundler, no dependencies. This document explains how the pieces divide the work and why, given the constraints of Tarn's extension runtime.

## Constraints that shape the design

These were read from Tarn's source (`crates/browser-core/src/tarn_ext/`, `crates/engine/src/tarn_ext_shim.js`, `linux/src/webview/ext.rs`) and checked against a WebKitGTK reproduction of its extension scheme.

| Constraint                                                                                                                    | Consequence                                                                                                                                                                                                                                                                                               |
| ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The background "service worker" is a hidden WebKitGTK page that Tarn stops after 30 seconds without events.                   | Nothing that must outlive a popup can live in background memory. The unlocked session lives in `chrome.storage.session`.                                                                                                                                                                                  |
| `chrome.storage.session` is kept by the shell in memory, is readable only by extension pages, and is cleared when Tarn quits. | It is the place for the unlocked account key and tokens, never `storage.local`.                                                                                                                                                                                                                           |
| Extension pages are served from `tarn-extension://<id>/` with `script-src 'self'`.                                            | No inline scripts, no `eval`, no WebAssembly: Argon2id is pure JavaScript and runs in a module worker.                                                                                                                                                                                                    |
| Extension pages are subject to CORS, and `host_permissions` do not lift it.                                                   | The server must send `Access-Control-Allow-Origin` (see [troubleshooting](troubleshooting.md#tarn-could-not-reach-your-server)). Until `Quavon-dev/tarn-browser#203` lands `permissions.request` waiting for the new rules, `BitwardenClient` retries safe read/prelogin requests once on network errors. |
| On Linux only the top frame of a tab can message the extension.                                                               | Content scripts run in the top frame only (`all_frames: false`); iframe login forms are not filled yet.                                                                                                                                                                                                   |
| `clipboardWrite`, `idle` and `webRequest` are refused at install.                                                             | Copy uses `navigator.clipboard` from a click in the popup; auto-lock uses `chrome.alarms`.                                                                                                                                                                                                                |
| The popup is a fixed 360 × 480 card. Tarn opens `options_ui` inside that same card on Linux.                                  | Both the popup and the settings page (`<= 520 px`) are designed to fit 360 × 480 without horizontal overflow.                                                                                                                                                                                             |
| An update keeps the same release asset name.                                                                                  | Releases always ship `vaultwarden-for-tarn.zip`, never a versioned file name.                                                                                                                                                                                                                             |

## Components

```
src/
├── manifest.json
├── background.js        alarms (auto-lock), keyboard shortcuts, inline-menu queries/fill with session-invalidated vault cache
├── content.js           fills login, card and identity fields and renders the closed Shadow DOM inline menu on trusted focus
├── popup/               log in, unlock, two-step login, vault, item detail
├── options/             settings page
├── ui/                  design tokens, DOM helpers, icons, i18n
├── lib/
│   ├── encoding.js      base64, base32, UTF-8, constant-time compare
│   ├── crypto.js        KDF, key stretching, EncString, AES-CBC + HMAC, RSA-OAEP
│   ├── argon2.js        Argon2id and BLAKE2b in pure JavaScript
│   ├── argon2-worker.js runs Argon2id off the popup's main thread
│   ├── api.js           the Bitwarden HTTP API client
│   ├── cipher.js        local encryption and field-preserving serialisation for create/edit
│   ├── session.js       login flow, session storage, token refresh (withAuth), re-prompt check
│   ├── vault.js         decrypted view of the vault, collections, lazy secrets, search, matching
│   ├── domain.js        URI parsing, public suffix list, Bitwarden match strategies
│   ├── totp.js          RFC 6238 and Steam Guard codes
│   ├── settings.js      persistent, validated settings
│   └── runtime.js       glue between the pages and the chrome.* APIs
├── _locales/            English and Spanish
└── icons/
```

`lib/` has no dependency on `chrome.*` except `runtime.js` and `settings.js`, so everything else is tested directly with `node --test`.

## Unlocking

The popup runs the whole login, because it stays alive while the user types a password or a two-step code; the background page might not.

1. `POST /identity/accounts/prelogin` returns the KDF settings.
2. The master key is derived from the master password and the normalised email: PBKDF2-SHA256 through WebCrypto, or Argon2id in a worker (`runtime.argon2idInWorker`), which keeps the popup responsive for the two seconds it takes. The master password hash is one more PBKDF2 round keyed by the master key.
3. `POST /identity/connect/token` with the hash, a stable random device identifier and, when needed, a two-step token. A two-step challenge comes back as an error carrying the providers; the derived keys are kept in the popup's memory for the retry, so the KDF does not run twice.
4. The account key in the token response is decrypted with the stretched master key (HKDF-Expand, `enc` and `mac`).
5. `GET /api/sync` downloads the vault.
6. The session is written to `chrome.storage.session` and the master key is wiped.

## The session

`SessionStore` keeps, in `chrome.storage.session`:

- `session`: server, email, the account key (64 bytes, base64), the account key as the server sent it (encrypted) and the KDF settings for re-prompts, the access and refresh tokens, and timestamps.
- `sync.0`, `sync.1` …: the vault exactly as the server sent it, still encrypted, trimmed to the fields the extension reads and split into 256 KiB chunks because Tarn's messages are limited to 1 MiB. A vault larger than 3 MiB is not cached and is downloaded again when the popup opens.

Any page (popup, options, background) can rebuild the vault from that: `openVault` imports the account key, unwraps the private key and organisation keys, and decrypts names, usernames and websites for the list. Passwords, codes, notes and card numbers stay encrypted until `Vault.reveal` or `Vault.detail` is called for one item.

## Filling

1. The popup reads the active tab (granted by `activeTab` when the toolbar button is clicked) and lists the items whose websites match it.
2. On Fill it decrypts the password (and the current one-time code), then sends `{ type: 'tvw:fill', expectedOrigin, username, password, totp }` to frame 0 of the tab.
3. The content script refuses if it is not the top frame or if `location.origin` is no longer `expectedOrigin`, finds visible fields (also inside open shadow roots), sets each value through the native setter and dispatches `input` and `change`, so frameworks see the change.

The shortcut (`fill-login`) does the same from the background page with the newest matching login, unless that item asks for the master password again.

## Locking

- **Inactivity**: unlocking schedules a one-minute `auto-lock` alarm. Each run compares `lastUsedAt` with the chosen timeout and clears the session when it has passed. Opening the popup, copying and filling refresh `lastUsedAt`.
- **Quitting Tarn**: `storage.session` does not survive, so the next start is locked.
- **By hand**: the lock button or the `lock-vault` command.

## Matching

`domain.js` implements Bitwarden's strategies: base domain (default), host, starts with, exact, regular expression and never. Base domain uses the public suffix list in `lib/public-suffix-list.js` (ICANN and private sections), so `alice.github.io` and `bob.github.io` never match each other. `npm run psl` refreshes the list.

## Tests

| Suite              | What it proves                                                                                                                                                                      |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test/unit`        | Crypto against `node:crypto` as an independent oracle, RFC 6238 vectors, the public suffix list, the manifest against Tarn's rules, and that every message exists in every language |
| `test/integration` | Registration, items with their own key, organisations, two-step login and token refresh against a real Vaultwarden in Docker                                                        |
| `test/e2e`         | The content script on login fixtures in Chromium: plain forms, controlled inputs, multi-step logins, one-time codes, shadow roots, decoy fields, navigation                         |
