# Privacy

Vaultwarden for Tarn keeps your data between you and your own server.

- **No telemetry and no analytics.** The extension does not report usage, errors or crashes anywhere.
- **No third-party requests.** The only network traffic goes to the server you configure, to sign in and to download your vault. Nothing is sent to the author, to Tarn or to any other host.
- **No website icons are fetched.** Items are shown without favicons, so the sites you visit are never revealed to an icon service.
- **No remote code.** The extension runs only the code in its package.

## What is stored, and where

| Where                    | What                                                                                         | How long                                                   |
| ------------------------ | -------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `chrome.storage.local`   | Server URL, email, device id, settings, and optionally the two-step login remember token     | Until you log out or remove the extension                  |
| `chrome.storage.session` | Account key, access and refresh tokens, and the encrypted vault, while the vault is unlocked | Memory only; cleared when you lock the vault or Tarn quits |

`chrome.storage.session` is held in memory, never written to disk, and readable only by the extension's own pages. Content scripts running in web pages cannot read it.

The master password is never stored, in any storage area. It is used to derive keys while you unlock and then discarded.

## Your server

Your server holds your encrypted vault and sees the requests the extension makes. Its operator, and the network between you and it, are outside this extension's control. Use HTTPS, and see your server's own privacy policy.
