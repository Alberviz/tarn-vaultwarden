# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: [Report a vulnerability](https://github.com/Alberviz/tarn-vaultwarden/security/advisories/new). Please do not open a public issue, pull request or discussion for a security problem.

Include the extension version, the Tarn version and operating system, the server (Vaultwarden version or bitwarden.com, without its address), the steps to reproduce and the impact you expect. Never include a real vault, master password or token.

## Scope

In scope:

- cryptography: key derivation, encryption and decryption, and handling of the master key;
- secret handling: how the master password, account key, tokens and decrypted items are held, shown and cleared;
- autofill origin checks: filling a credential into a page or frame it does not belong to;
- storage: what is written to `chrome.storage.local` and `chrome.storage.session`, and who can read it.

Out of scope:

- the Vaultwarden or Bitwarden server: report it to that project;
- Tarn itself, including its extension runtime: report it at [Quavon-dev/tarn-browser](https://github.com/Quavon-dev/tarn-browser/security);
- attacks that need a device already compromised by malware or physical access while the vault is unlocked.

## What to expect

- Acknowledgement within 3 working days.
- An assessment of whether we can reproduce it and how severe it is within 10 working days.
- For a high-severity issue, a fix target of 30 days from confirmation.
- Coordinated disclosure: please keep the report private until a fix is released, or for up to 90 days after your report, whichever comes first. We will agree on a later date with you if a fix needs longer.
- Credit in the release notes, unless you ask not to be named.

Fixes are published in a release whose notes list them under "Security", together with a GitHub security advisory.

## Supported versions

Only the latest release is supported. Security fixes are not backported.
