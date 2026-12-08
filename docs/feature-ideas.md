# Feature ideas

What to build next, measured against Bitwarden's official browser extension on Chromium (release notes up to 2026.8) and against what Tarn's runtime allows. Each idea names the user problem, the work, and the constraint that shapes it. Effort is given at agent pace: S is under an hour, M a session, L several sessions.

## Where we stand

Already on par with the official extension: master-password unlock (PBKDF2, Argon2id), two-step login (authenticator, email, YubiKey OTP, new-device code), logins, cards, identities, notes and SSH keys, organisations and collections, create and edit, inline menu, card and identity fill, password and passphrase generator, live one-time codes, clipboard clearing, auto-lock, side panel and pop-out window.

## Not possible in Tarn today

| Official feature                                             | Why it is out                                                                                                                                     |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| Passkeys: store, sign in, unlock the vault with one          | Tarn exposes no WebAuthn to extensions.                                                                                                           |
| Login forms inside iframes (payment pages, embedded logins)  | On Linux only the top frame can message the extension.                                                                                            |
| Biometric unlock                                             | Needs native messaging to the desktop app; Tarn has no `nativeMessaging`.                                                                         |
| FIDO2 / WebAuthn and Duo two-step login                      | WebAuthn is missing; Duo needs a redirect back into the extension that Tarn's `tabs.create` (http/https only) cannot provide.                     |
| "Make Bitwarden the default password manager" prompt         | Relies on Chrome's `privacy` API, which Tarn does not implement.                                                                                  |
| Website icons, forwarded email aliases, exposed-password API | Possible technically, but each sends data to a third party; the privacy promise is "no requests to anyone but your server". Opt-in only, if ever. |

## Worth bringing over

Ordered by value for a daily user.

1. **Save and update prompts (M–L).** The biggest gap. Today a new account or a changed password never reaches the vault unless the user opens the editor. The content script already sees forms; on a trusted submit, keep the username, password and origin in `chrome.storage.session` (never `local`), and offer "Save login" / "Update password" in a closed Shadow DOM bar like the inline menu. Needs a never-save list per site (S) and must skip fields already filled from the vault with the same value.
2. **Context menu (S–M).** `contextMenus` is allowed by Tarn. Right-click on a field: fill a matching login, copy username, password or code, generate a password into the field. Lets people who never open the popup use the vault.
3. **Trash, favourite and clone (M).** Delete and restore items, toggle the star from the detail, clone an item. All plain API calls Vaultwarden supports; the editor already preserves unknown fields.
4. **Password history (S).** The editor already writes `passwordHistory` when a password changes; show it in the detail (masked, copy on click) so an overwritten password can be recovered.
5. **Copy the one-time code after filling (S).** Optional setting, as in Bitwarden: after a fill on a login with a code, put the code on the clipboard with the usual countdown, so the next 2FA step is a paste.
6. **Equivalent domains (S).** Sync asks for `excludeDomains=true`, so `google.com` and `youtube.com` logins never match each other. Fetch the domains once, keep them in the cached sync, and feed them to matching.
7. **Username generator without third parties (S).** Random word, plus-addressing (`name+site@example.com`) and catch-all (`site@example.com`): all local. Skip the alias forwarders (see above).
8. **PIN unlock for the session (M).** Wrap the account key with a PIN-derived key in `storage.session`; Tarn wipes it on quit, so the master password is still required after a restart, which is the safe Bitwarden behaviour. Lock after five wrong PINs.
9. **Text Sends (M).** Create, list and delete text Sends with an expiry, encrypted locally; Vaultwarden supports them. File Sends wait until uploads are worth the extra surface.
10. **Several accounts (L).** Switch between, say, a personal and a work server. The session model holds one account today; this is a storage and lock-semantics change, not only UI.

## Ours, not Bitwarden's

1. **Local password health, free and offline (M).** Bitwarden runs weak, reused and exposed checks on paid plans, partly through its servers. We can do the first two entirely on the device, at unlock time and only in memory: strength from the same estimator the generator uses, reuse by comparing salted hashes of passwords, age from the password's revision date. Show a quiet mark on affected items, a "Needs attention" filter beside the existing ones, and in the detail say _why_ (Bitwarden's own users complain its warning does not). From the detail, open the site's change-password page (`/.well-known/change-password`) and the generator. Nothing leaves the device; an exposed-password check stays a separate opt-in.
2. **Search that forgives typos and learns (S–M).** Search today is exact substring matching with AND. Rank instead: current-site matches first, then prefix and initials ("gh" → GitHub), then fuzzy matches within one or two edits ("githbu"), then by how often the user fills each item, counted locally in `storage.local` as item id and count only. Pure functions in `lib/vault.js`, so fully unit-tested.
3. **Never lose a generated password (M).** When the generator fills or copies a password on a page, keep it in session storage with the origin. If the user leaves without saving, the next popup on that site offers "You generated a password here 2 min ago: save it?". Pairs with the save prompt above, but works even when the form is unusual and submit detection fails. Bitwarden keeps a generator history, but does not tie it to a site or bring it back.
4. **Generator that respects the site's rules (S).** Read `minlength`, `maxlength`, `pattern` and Apple's `passwordrules` attribute from the focused field and generate a password that the site will accept on the first try. Shown as "Adjusted to this site's rules" in the generator.

## Suggested order

Search ranking (quick win, visible every day) → save and update prompts with the generated-password memory → local password health → context menu → the small ones (history, TOTP copy, equivalent domains, trash). Every item ships with its CHANGELOG line, unit tests for the `lib/` part and an e2e case for the interface.
