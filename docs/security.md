# Security

This document describes what Vaultwarden for Tarn protects, how, and where its limits are. Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).

## Assets

1. The master password.
2. The account key, which decrypts everything in the vault.
3. Decrypted secrets: passwords, one-time-code seeds, notes, card numbers, SSH keys.
4. The access and refresh tokens.

## Cryptography

All primitives come from WebCrypto; nothing is implemented by hand except encodings and HKDF-Expand (a single HMAC).

| Step              | Algorithm                                                                                                                                                                                                                |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Master key        | PBKDF2-SHA256 with the trimmed lower-case email as salt (at least 5 000 iterations accepted, 600 000 by default), or Argon2id with the SHA-256 of that email as salt and the server's memory, iterations and parallelism |
| Login hash        | PBKDF2-SHA256(master key, master password, 1 iteration)                                                                                                                                                                  |
| Key stretching    | HKDF-Expand(master key, `enc` / `mac`, 32 bytes each)                                                                                                                                                                    |
| Vault values      | AES-256-CBC with HMAC-SHA256 over IV ‖ ciphertext; the MAC is verified before decryption                                                                                                                                 |
| Organisation keys | RSA-OAEP (SHA-1 or SHA-256) with the account's private key                                                                                                                                                               |
| Item keys         | AES-256-CBC + HMAC under the account or organisation key                                                                                                                                                                 |
| One-time codes    | HMAC-SHA1/256/512 (RFC 6238)                                                                                                                                                                                             |

A value without a MAC is refused when the key has one, so a server cannot downgrade an item to unauthenticated encryption. Keys are imported as non-extractable `CryptoKey` objects; raw key bytes are wiped after import where the code holds them.

Argon2id is implemented in pure JavaScript in `lib/argon2.js` (BLAKE2b and the Argon2 version 1.3 compression), because Tarn's extension pages cannot run WebAssembly. Its output is tested against `node:crypto` for a range of parameters and against a real Vaultwarden account. It runs in a worker so the popup stays responsive, and its memory is zeroed when it finishes.

## What is stored where

| Place                    | Content                                                                                                        | Lifetime                                                                              |
| ------------------------ | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `chrome.storage.local`   | Server address, email, a random device identifier, settings; the two-step remember token if you turned that on | Until you sign out or remove the extension                                            |
| `chrome.storage.session` | Account key, tokens, the encrypted vault, timestamps                                                           | Until you lock, the auto-lock fires, or Tarn quits                                    |
| Popup memory             | Decrypted names, usernames and websites; a secret only while it is shown or copied                             | Until the popup closes                                                                |
| Clipboard                | A secret you copied                                                                                            | Until it is cleared after the time you chose (while the popup is open) or overwritten |

The master password is never stored. `chrome.storage.session` is kept by Tarn's shell in memory and only extension pages can read it; content scripts cannot.

## Autofill rules

- Filling happens only after a user action: a click in the popup, the fill shortcut, or two trusted gestures (`event.isTrusted === true`) in the closed Shadow DOM inline menu.
- The inline menu queries the background only on a trusted field focus, receives only item names and subtitles (never passwords, TOTP seeds, card numbers or security codes), and validates `sender.id`, `sender.frameId === 0`, `sender.tab.url` and auto-lock state on every request before decrypting a chosen item.
- Only the top frame is filled. On Linux, Tarn does not deliver messages from subframes, and filling cross-origin frames is how password managers are usually phished.
- The page's origin must still be the one the popup matched; a navigation in between cancels the fill.
- Only visible, enabled fields are filled; decoy fields hidden with `display: none`, `visibility: hidden`, zero opacity, `clip`/`clip-path` or off-screen coordinates are skipped.
- Card and identity fills from the inline menu are scoped to the active `<form>` (or nearest container); cards are never offered inline on plain `http://` pages and require a second confirmation from the popup.
- Fields marked `autocomplete="new-password"` are never filled with an existing password.
- An `https` item on an `http` page asks for a second confirmation from the popup and is omitted from the inline menu.
- Items with "master password re-prompt" need the master password, checked locally against the encrypted account key, before any secret is shown, copied or filled; the shortcut and the inline menu skip them.
- Base-domain matching uses the full public suffix list, so sites on shared hosting suffixes never match each other.

## Threat model

| Threat                                                          | Mitigation                                                                                                                                                                                  |
| --------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A malicious website reads secrets                               | The content script runs in Tarn's isolated world, never in the page's, and receives a secret only for a fill the user asked for on that origin.                                             |
| A malicious website tricks the extension into filling elsewhere | Origin check at fill time, top frame only, visible fields only.                                                                                                                             |
| Another extension reads the vault                               | Tarn keeps `storage.session` per extension.                                                                                                                                                 |
| Someone with access to the unlocked computer                    | Auto-lock after inactivity and on quit; re-prompt for sensitive items.                                                                                                                      |
| Someone with the disk                                           | `storage.local` holds no secrets except the optional remember token, which only skips the second step and is useless without the master password.                                           |
| A compromised or hostile server                                 | It never sees the master password or the account key. It could serve tampered ciphertext; HMAC verification rejects it. It can withhold or replay old data, as with every Bitwarden client. |
| A network attacker                                              | Use `https`. Tarn refuses invalid certificates for extension requests.                                                                                                                      |
| Supply chain                                                    | No runtime dependencies, no remote code, reproducible builds with build provenance attestations, GitHub Actions pinned by commit.                                                           |

## Known limits

- The session key sits in browser memory while unlocked, as in every browser password manager.
- The clipboard is cleared only while the popup is open. Clipboard writes need a user action in a visible page, so the hidden background page cannot clear it later.
- `chrome.storage.local` is a table in Tarn's profile database, which Tarn does not document as encrypted; nothing secret is kept there.
- JavaScript strings cannot be wiped; the master password is cleared from the input as soon as it has been used.
