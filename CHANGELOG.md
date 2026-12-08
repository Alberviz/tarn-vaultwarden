# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Autofill cards and identities from the popup (including `<select>` expiry/country fields and `<textarea>` addresses) with confirmation on plain `http://` pages for cards and off-screen decoy rejection.
- Inline autofill menu in a closed Shadow DOM (`mode: 'closed'`) for top-frame login, card and identity fields, requiring trusted user gestures, validating sender tab origin and auto-lock in the background, and never sending secrets before selection.
- Combinable vault filters (vault/organisation, collection, folder including "No folder", and item type) in a collapsible 2×2 grid alongside search, plus a subtle organisation icon on shared items.
- Create and edit logins, cards, identities and secure notes (personal or in organisations) with local encryption, full preservation of unedited fields and automatic token refresh on 401.
- Password and EFF passphrase generator in the popup, with configurable length, character classes, minimum digit/symbol counts, ambiguous-character exclusion, syntax-coloured output and entropy estimate.
- Bottom navigation bar in the unlocked popup to switch between Vault, Generator and Settings.

### Fixed

- Retry safe read and prelogin requests once when a network error interrupts them, so logging in to a new server succeeds on the first try right after allowing it in Tarn.
- Adapt the settings page to narrow 360 px popups (including a back link to the vault) so controls and long server addresses never overflow horizontally.

## [0.1.0] - 2026-12-03

The first release: a read-only Vaultwarden and Bitwarden client for Tarn's extension runtime.

### Added

- Log in to a Vaultwarden or Bitwarden server with the master password, for accounts that use PBKDF2-SHA256 (WebCrypto) or Argon2id (pure JavaScript in a worker thread, since Tarn's extension pages cannot run WebAssembly). The master password is never stored or sent.
- Two-step login with an authenticator app, an email code or a YubiKey OTP, an optional "remember this device", and Bitwarden's new-device verification code.
- Local decryption of logins, cards, identities, secure notes and SSH keys, personal or shared through organisations, including items encrypted with their own key. Every value is authenticated before it is decrypted.
- A popup to search the vault, see the logins for the current site, copy usernames, passwords and one-time codes, and open an item with its live one-time code.
- Filling of usernames, passwords and one-time codes into the top frame of the current page, from the popup or with Ctrl+Shift+L, including controlled inputs, multi-step logins and open shadow roots. Hidden decoy fields and pages that navigated away are never filled.
- Bitwarden's matching strategies (base domain with the public suffix list, host, starts with, exact, regular expression, never) per item, with a default you choose.
- Master password re-prompt for items that ask for it.
- Auto-lock after a chosen period of inactivity and whenever Tarn quits, a lock button and a lock shortcut.
- Clearing of copied secrets from the clipboard after a chosen time while the popup is open.
- A settings page with a connection test that explains how to fix a server Tarn cannot reach.
- English and Spanish, light and dark appearance, reduced motion support.
- Reproducible release builds with SHA-256 sums and build provenance attestations.

[Unreleased]: https://github.com/Alberviz/tarn-vaultwarden/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Alberviz/tarn-vaultwarden/releases/tag/v0.1.0
