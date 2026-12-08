# Contributing

Contributions are welcome, small ones included. Everyone taking part follows the
[Code of Conduct](CODE_OF_CONDUCT.md).

- A fix or a small improvement goes straight to a pull request; no issue needed.
- For a feature or a large change, open an issue first so you learn whether it is wanted before you spend the work.
- Search the open issues and pull requests before you start. Testing or reviewing an existing pull request helps more than opening a second one for the same problem.
- Security problems are not reported in public: see [SECURITY.md](SECURITY.md).

## Setup

You need Node 24.7 or later (see `.nvmrc`; the tests use its built-in Argon2 as a reference) and, for the integration tests, Docker.

```sh
git clone https://github.com/Alberviz/tarn-vaultwarden.git
cd tarn-vaultwarden
npm ci
```

The extension itself is the plain JavaScript in `src/`. There is no bundler and no transpiler: what you read is what Tarn loads.

## Checks

| Command                    | What it does                                                                                                                                                      |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run lint`             | ESLint, including the rule that forbids comments in `src/`                                                                                                        |
| `npm run format:check`     | Prettier in check mode; `npm run format` rewrites files                                                                                                           |
| `npm run check`            | Validates `src/manifest.json` and the contents of the package                                                                                                     |
| `npm test`                 | Unit tests with `node --test`                                                                                                                                     |
| `npm run test:integration` | Runs the extension's protocol code against a real Vaultwarden server in Docker                                                                                    |
| `npm run test:e2e`         | Fills the login fixtures in `test/e2e/` with the content script in Chromium, and drives the popup; `POPUP_SCREENSHOTS=<dir>` also saves screenshots of every view |
| `npm run build`            | Writes the reproducible `dist/vaultwarden-for-tarn.zip` and `dist/SHA256SUMS`; files are stored uncompressed, so the hash does not depend on the Node version     |
| `npm run verify`           | Lint, format check, manifest check, unit tests and build in one go; what CI runs                                                                                  |

Run `npm run verify` before you open a pull request. The integration tests start a Vaultwarden container, so Docker must be running; CI runs them for you if you cannot.

Two helper scripts exist for maintainers: `npm run icons` re-renders the icon set and `npm run psl` refreshes the public suffix list. Neither is part of a normal change.

## Project rules

These protect the people who store passwords here.

- **No runtime dependencies.** `package.json` lists development tools only. Anything the extension needs is written in `src/`.
- **No remote code.** Nothing is fetched and executed, and nothing is loaded from a CDN. The only network traffic is to the server the user configured (see [PRIVACY.md](PRIVACY.md)).
- **No code comments.** Comments go stale. Name things so the code explains itself, and put architecture knowledge, protocol notes and the reasons behind decisions in `docs/`.
- **No personal data** in code, tests, fixtures, screenshots or commit messages: no real emails, passwords, tokens, vault exports or server addresses. Use obviously fake values.
- **Fix the cause, not the symptom.** A guard or a retry that hides a bug is a worse change than a longer fix at the source.
- **Every user-visible change gets a line** in `CHANGELOG.md` under `[Unreleased]`, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/): `fix: ...`, `feat: ...`, `docs: ...`, `chore: ...`, `test: ...`.
- A DCO sign-off (`git commit -s`) is welcome and optional.
- Fill in the pull request template. "Tests pass" alone is not evidence: say what you ran, against which server, and what you saw.

## Releases

Releases are cut by the maintainer, and CI does the rest.

1. Set the new version in both `src/manifest.json` and `package.json`.
2. In `CHANGELOG.md`, move the `[Unreleased]` entries under a heading such as `## [0.2.0] - 2026-12-03`.
3. Merge, then tag the commit `v0.2.0` and push the tag.

The release workflow refuses a tag that does not match the manifest, `package.json` and the changelog heading. It builds the package, publishes a build provenance attestation and creates the GitHub release with the changelog section as its notes. The asset is always named `vaultwarden-for-tarn.zip`, without a version, because Tarn's updater looks for the same name on every release.
