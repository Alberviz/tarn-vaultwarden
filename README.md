<div align="center">

<img src="docs/media/icon-512.png" width="112" height="112" alt="">

# Vaultwarden for Tarn

**Unlock your Vaultwarden or Bitwarden vault and fill logins and one-time codes in the [Tarn browser](https://github.com/Quavon-dev/tarn-browser).**
Zero dependencies, no telemetry, and your master password never leaves the device.

[![CI](https://github.com/Alberviz/tarn-vaultwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/Alberviz/tarn-vaultwarden/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Alberviz/tarn-vaultwarden?display_name=tag&sort=semver)](https://github.com/Alberviz/tarn-vaultwarden/releases/latest)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Alberviz/tarn-vaultwarden/badge)](https://scorecard.dev/viewer/?uri=github.com/Alberviz/tarn-vaultwarden)
[![License: MIT](https://img.shields.io/badge/license-MIT-0a84ff)](LICENSE)

[Install](#install) · [Server setup](#server-setup) · [Security](#security) · [Documentation](#documentation) · [Contributing](CONTRIBUTING.md)

<img src="docs/media/hero.webp" alt="The extension's popup: the locked vault, the vault list with a login for the current site, and an item with its live one-time code" width="840">

</div>

> [!NOTE]
> Version 0.1 reads your vault: it does not create or edit items yet. Until Tarn lets extension pages reach a server without CORS headers ([details](docs/troubleshooting.md#tarn-could-not-reach-your-server)), your server needs one line of reverse-proxy configuration.

## Why

Tarn runs extensions in its own Manifest V3 runtime, and Bitwarden's official extension is not one of them. This project is a small, auditable replacement written for that runtime: plain JavaScript you can read in an afternoon, no build step, no third-party code, and a test suite that runs against a real Vaultwarden server.

## Features

- **Unlock** with your master password, including two-step login with an authenticator app, an email code or a YubiKey OTP, and Bitwarden's new-device verification.
- **Fill** the username and password of the current site from the popup, or with <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>L</kbd>. Controlled inputs (React, Vue), multi-step logins, one-time-code fields and open shadow roots are handled too; hidden decoy fields never are.
- **One-time codes (TOTP)** generated locally, with a live countdown, for SHA-1, SHA-256, SHA-512 and Steam Guard.
- **Search** across names, usernames, websites, folders and organisations, with keyboard navigation (<kbd>/</kbd> to search, arrows, <kbd>Enter</kbd>).
- **Every item type**: logins, cards, identities, secure notes and SSH keys, personal or shared through organisations, including items with their own encryption key.
- **Master password re-prompt** for items that ask for it, checked locally.
- **Matching that follows Bitwarden's rules**: base domain (with the full public suffix list), host, starts with, exact and regular expression, per item or as your default.
- **Auto-lock** after inactivity, and always when Tarn quits. Copied secrets are cleared from the clipboard after the time you choose, while the popup stays open.
- **Light and dark** appearance, English and Spanish.

## Install

1. In Tarn, open **Settings › Extensions** and install from a GitHub repository: `Alberviz/tarn-vaultwarden`.
2. Pick `vaultwarden-for-tarn.zip` from the newest release and confirm the permissions.
3. Click the toolbar button, enter your server address, email and master password.

Tarn marks extensions installed from GitHub as unverified and asks before the extension runs on each site. Allow it on the sites where you want to fill logins. Updates follow the newest release of this repository.

Every release is built by GitHub Actions from the tagged commit, is reproducible byte for byte, and carries a build provenance attestation. To check a download:

```sh
sha256sum --check SHA256SUMS
gh attestation verify vaultwarden-for-tarn.zip --repo Alberviz/tarn-vaultwarden
```

## Server setup

Vaultwarden is the primary target; every change is tested against Vaultwarden 1.37 in CI. Bitwarden's own servers (bitwarden.com, bitwarden.eu) speak the same protocol, but they cannot work until Tarn fixes the problem below, because you cannot put a proxy in front of them.

Tarn loads extension pages from a `tarn-extension://` origin and, unlike Chrome and Firefox, does not exempt them from CORS. Vaultwarden only sends CORS headers for its own web vault, so the browser blocks the extension's requests. Until Tarn changes this, add one header in the reverse proxy in front of your server. With Caddy:

```caddy
vault.example.com {
	@tarn header_regexp tarn Origin ^tarn-extension://[0-9a-f]{32}$
	header @tarn Access-Control-Allow-Origin {re.tarn.0}
	header @tarn Vary Origin
	reverse_proxy localhost:8080
}
```

nginx, Traefik and the reasoning behind the rule are in [docs/troubleshooting.md](docs/troubleshooting.md#tarn-could-not-reach-your-server). The rule only answers Tarn extension origins, so it opens nothing to websites.

## Security

- The master password is used to derive keys in memory and is never stored. Only a PBKDF2 hash of it is sent, exactly as Bitwarden's own clients do.
- The vault is decrypted locally with WebCrypto. Every value is authenticated (HMAC-SHA256) before it is decrypted.
- While unlocked, the account key, tokens and the still-encrypted vault live in `chrome.storage.session`: memory only, readable by the extension's own pages, gone when Tarn quits. Secrets are decrypted on demand, not kept in plain text.
- Logins are filled only into the top frame of a page whose address matches the item, after the extension checks that the page did not navigate in between. Filling an `https` login into an `http` page needs a second confirmation.
- No analytics, no remote code, no website icons fetched, no requests to anyone but your server. See [PRIVACY.md](PRIVACY.md).

The design, threat model and known limits are in [docs/security.md](docs/security.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

### Permissions

| Permission          | Why                                                                                          |
| ------------------- | -------------------------------------------------------------------------------------------- |
| `storage`           | Your server address, email and settings; the unlocked session in memory-only session storage |
| `activeTab`         | Read the address of the tab you open the popup on, to show matching logins                   |
| `alarms`            | Lock the vault after the inactivity time you choose                                          |
| Access to all sites | Fill login forms on the sites you allow, and reach your server                               |

## Keyboard shortcuts

| Shortcut                                      | Action                                      |
| --------------------------------------------- | ------------------------------------------- |
| <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>Y</kbd> | Open the vault                              |
| <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>L</kbd> | Fill the newest matching login on this page |
| <kbd>/</kbd>                                  | Search (in the popup)                       |
| <kbd>Esc</kbd>                                | Clear the search, or go back                |

Tarn skips a suggested shortcut that another one already uses.

## Documentation

- [Architecture](docs/architecture.md): how the popup, background page and content script divide the work, and how the vault survives Tarn stopping idle background pages.
- [Security](docs/security.md): cryptography, storage, autofill rules and the threat model.
- [Troubleshooting](docs/troubleshooting.md): CORS, sites where filling does nothing, shortcuts, Argon2id.
- [Changelog](CHANGELOG.md)

## Roadmap

- Argon2id accounts (needs a pure JavaScript implementation: Tarn's extension pages cannot run WebAssembly).
- Saving new logins and editing items.
- Filling forms inside iframes, once Tarn delivers messages from subframes on Linux.
- Passkeys, once Tarn exposes WebAuthn to extensions.

## Development

```sh
npm ci
npm run verify             # lint, format, manifest check, unit tests, reproducible build
npm run test:integration   # the protocol against a real Vaultwarden in Docker
npm run test:e2e           # the content script against login forms in Chromium
```

The extension is `src/` as Tarn loads it. [CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the checks and the project rules.

## Licence

[MIT](LICENSE). The bundled public suffix list is under the MPL 2.0; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Vaultwarden for Tarn is not affiliated with Bitwarden Inc. or the Vaultwarden project. Bitwarden is a trademark of Bitwarden Inc.
