# Agent guide

Read [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/architecture.md](docs/architecture.md) before changing code. This file holds what an automated contributor needs on top of them.

## Ground rules

- `src/` is the extension exactly as Tarn loads it. No bundler, no transpiler, no runtime dependencies, no remote code.
- No code comments anywhere in `src/`, `scripts/` or `test/`; ESLint enforces it for `src/`. Put knowledge in `docs/`.
- No personal data in code, tests, fixtures, screenshots or commits. Use `example.com` addresses and generated accounts.
- Every user-visible change adds a line under `[Unreleased]` in `CHANGELOG.md`.
- Fix causes, not symptoms: no retries, timers or swallowed errors that hide a bug.

## Tarn's runtime in one screen

- The background page is stopped after 30 s idle: keep state in `chrome.storage.session`, never in module variables.
- Pages run under `script-src 'self'`: no inline scripts, `eval` or WebAssembly.
- Extension requests are subject to CORS ([docs/troubleshooting.md](docs/troubleshooting.md)).
- Only the top frame can message the extension on Linux.
- `npm run check` validates the manifest against Tarn's parser rules; a key or permission Tarn refuses fails CI.
- Tarn's source is the reference: `crates/browser-core/src/tarn_ext/` and `crates/engine/src/tarn_ext_shim.js` in Quavon-dev/tarn-browser.

## Before you hand back work

```sh
npm run verify
npm run test:e2e
npm run test:integration
```

For interface changes, look at the result: the popup is a fixed 392 × 580 card, and the same app runs fluid in the side panel and in the options window. Check light and dark appearance, English and Spanish; `POPUP_SCREENSHOTS=<dir> npm run test:e2e` writes every view to `<dir>`.
