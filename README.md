# Vaultwarden for Tarn

A password-manager extension for the [Tarn browser](https://github.com/Quavon-dev/tarn-browser) that works with
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) and Bitwarden servers.

Tarn runs Manifest V3 packages inside its own runtime (`browser_specific_settings.tarn.runtime: 1`), and Bitwarden's
official extension is not part of it. This project is a small, dependency-free replacement.

**Status: work in progress.** Nothing is functional yet. Research, constraints and the build plan are in [docs/HANDOFF.md](docs/HANDOFF.md).

## Plan

1. Log in to the server and unlock the vault with the master password (kept in memory only).
2. Decrypt ciphers with WebCrypto.
3. Detect login forms and fill the entry matching the site.
4. Show one-time codes (TOTP).
5. Search and copy from the toolbar popup.

## Install in Tarn

Settings › Extensions › install from a GitHub repository, then pick the `.zip` asset of the newest release.

## Build

```sh
./build.sh
```

writes `dist/vaultwarden-for-tarn-<version>.zip`.

## Licence

MIT
