# Handoff: building Vaultwarden for Tarn

Everything here was found by reading Tarn's source and docs on 2026-12-03. Nothing has been loaded into a running Tarn yet, so every "unverified" item below must be tested first.

## Goal

A dependency-free Manifest V3 extension for [Tarn](https://github.com/Quavon-dev/tarn-browser) on Linux that:

1. logs in to a Vaultwarden (or Bitwarden) server and unlocks the vault with the master password;
2. decrypts the vault locally;
3. fills usernames and passwords on matching sites;
4. shows and fills TOTP codes;
5. searches and copies entries from the toolbar popup.

The user is migrating from Zen Browser, where the official Bitwarden extension was installed. That extension cannot run in Tarn, so this replaces it. Tarn has no built-in password manager and imports no passwords.

## How Tarn runs extensions

- Packages are Manifest V3 with `"browser_specific_settings": { "tarn": { "runtime": 1 } }`. On Linux this is the only way: the "classic" engine path is macOS only.
- The parser is strict: any manifest key, permission or value outside its subset refuses the whole package and names the offender. Source: `crates/browser-core/src/tarn_ext/manifest.rs` in Quavon-dev/tarn-browser.
- Allowed top-level keys: manifest_version, name, version, browser_specific_settings, content_scripts, host_permissions, permissions, optional_permissions, declarative_net_request, action, options_ui, options_page, background, description, author, homepage_url, short_name, icons, default_locale, optional_host_permissions, update_url, key, minimum_chrome_version, offline_enabled, version_name, incognito, commands, side_panel, content_security_policy, web_accessible_resources, storage.
- Supported permissions: storage, unlimitedStorage, tabs, activeTab, alarms, scripting, contextMenus, fontSettings, declarativeNetRequest(+WithHostAccess), and the switched APIs webNavigation, notifications, sidePanel, cookies, downloads, identity. Anything else (for example clipboardWrite, permissions, nativeMessaging) is refused.
- Content scripts: keys matches, exclude_matches, js, css, run_at, all_frames, world (ISOLATED or MAIN), match_about_blank, match_origin_as_fallback.
- background must be a `service_worker` with a plain path ("scripts" alone is refused). action allows default_popup, default_icon, default_title. options_ui allows page and open_in_tab.
- Runtime API shim: `crates/engine/src/tarn_ext_shim.js` and `crates/browser-core/src/tarn_ext/router/`. It exposes chrome.storage (local, sync, managed, onChanged), chrome.tabs, chrome.action, chrome.commands, chrome.contextMenus, chrome.scripting (including executeScript), chrome.alarms, plus runtime messaging (onMessage, onConnect, onInstalled, onStartup, ports). There is no chrome.storage.session in the shim, so do not rely on it.
- Tarn asks the user per site before an extension runs there, and shows a consent sheet with the manifest's permissions at install time.
- Limits: at most 32 installed extensions per profile.

## How to install and ship

- Official catalog: not applicable here (it needs a pull request to Quavon-dev/tarn-extensions and a signature).
- From GitHub: a release asset `.zip` of this repo. In Tarn: Settings › Extensions, install from a GitHub repository, then pick the asset. Tarn downloads it only when the user presses Install. Such installs are marked unverified. Updates follow the newest release of the repository.
- `./build.sh` produces `dist/vaultwarden-for-tarn-<version>.zip`. Release tag convention: `v<version>`, with the zip attached.
- Local testing: Tarn exposes an MCP server (`tarn --mcp`, 17 tools: tabs_list, tab_open, navigate, snapshot, read_text, screenshot, click, type, select, press_key, scroll, wait_for, upload_file, ask_user…). It drives pages in agent tabs only, not the browser chrome, so installing the extension itself is a manual or GUI step. Typing into password fields is refused by Tarn, so a login test needs `ask_user` or a throwaway local test page.

## Unverified assumptions (test these first)

1. A service worker or popup can `fetch` an arbitrary server URL given `host_permissions` (the manifest currently asks for `<all_urls>`, needed anyway for autofill).
2. `crypto.subtle` exists in the service worker, popup and content script (PBKDF2, HKDF, AES-CBC, HMAC, RSA-OAEP).
3. The service worker stays alive long enough to hold the unlocked key in memory, or survives restarts in a way that does not force an unlock on every popup open. Keep the key out of persistent storage regardless.
4. `navigator.clipboard.writeText` works from the popup after a click, since the clipboardWrite permission is not available.
5. Content scripts can fill fields in a way that React and Vue forms notice (native value setter plus input and change events).

## Bitwarden protocol outline

To be checked against the Vaultwarden source and Bitwarden's public docs while implementing; do not trust this list blindly.

1. `POST /identity/accounts/prelogin` with the email returns the KDF type (0 PBKDF2-SHA256, 1 Argon2id) and parameters.
2. Master key = KDF(master password, salt = lower-cased trimmed email). PBKDF2 is in WebCrypto; Argon2id is not, and would need a small bundled WASM.
3. Login hash = PBKDF2-SHA256(master key, master password, 1 iteration), base64. Send it to `POST /identity/connect/token` (form encoded, grant_type password, scope `api offline_access`, client_id, device identifiers, two-factor fields when required).
4. `GET /api/sync` returns the encrypted profile key and ciphers.
5. Stretch the master key with HKDF-Expand into an encryption key and a MAC key, then decrypt the profile key. EncStrings of type 2 are AES-256-CBC with an HMAC-SHA256 over iv and ciphertext; verify the MAC before decrypting.
6. Every cipher field (name, username, password, URIs, TOTP secret) is an EncString under that key. Organisation items need the RSA private key and org keys (type 4, RSA-OAEP); treat as a later phase.
7. Two-factor: Vaultwarden may answer with a provider list (authenticator, email). Support authenticator code first.
8. TOTP codes are generated locally from the stored `otpauth://` secret (RFC 6238, HMAC-SHA1, 30 s, 6 digits by default).

## Security rules for this project

- The master password and the decrypted key live only in memory. Never write them, the vault or the token to `chrome.storage`. Only the server URL, email and non-secret settings may persist.
- Auto-lock with `chrome.alarms` and on browser restart.
- Fill only on an exact registrable-domain match of the entry's URIs, never in cross-origin iframes, and only after a user action (popup click or shortcut) at first; consider an opt-in for automatic fill later.
- Content scripts stay in the ISOLATED world. Never expose secrets to page scripts or to the MAIN world.
- No third-party dependencies and no remote code. Keep the permission list minimal; every extra permission appears in Tarn's consent sheet.
- No telemetry.

## Conventions

- Plain JavaScript, no build step beyond zipping. No code comments: keep the knowledge in this documentation.
- Keep the repo free of personal data: no server URLs, emails or vault contents in code, tests or fixtures. Use `example.com` and generated test vaults.
- Tests: pure functions (KDF, EncString decrypt, TOTP) should be testable with `node --test` against fixed vectors, including one vault generated by a throwaway Vaultwarden container.
