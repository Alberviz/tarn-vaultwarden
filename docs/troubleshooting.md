# Troubleshooting

## Tarn could not reach your server

The popup says _Tarn could not reach vault.example.com_, or **Test connection** in the account menu (the initials at the top right) fails, while the web vault opens fine in a tab.

**Allow the server.** Extension pages in Tarn reach only the servers you allow. The extension asks the first time you log in and when you press **Test connection**; if you refused, the popup says _Tarn needs your permission to reach vault.example.com_. Wait a minute (Tarn ignores repeated requests for 60 seconds after a refusal) and try again, or add the server yourself in Tarn under Settings › Extensions. The grant does not apply in a private space, at Lockdown or for a site set to Lockdown, and at Strict an `http://` server is upgraded to HTTPS. A request sent in the very moment you allow a server can fail once: try again.

Bitwarden cloud keeps its API and its login service on two hosts (`api.bitwarden.com` and `identity.bitwarden.com`, or the `.eu` pair); the extension asks for both in one prompt.

**Check your Tarn version.** The prompt needs a release that includes Quavon-dev/tarn-browser#210. Earlier releases have no `chrome.permissions` for extension pages: the extension skips the request and the server must allow the extension's origin itself.

### Older Tarn versions: add a CORS header

Chrome and Firefox let an extension with host permissions call any server; older Tarn treats those calls as ordinary cross-origin requests, so the server must send an `Access-Control-Allow-Origin` header for the extension's origin. Vaultwarden only sends that header for its own web vault and for Bitwarden's desktop and Safari apps, so WebKit blocks the response.

The rules below answer only origins of the form `tarn-extension://` followed by 32 hexadecimal digits, so they open nothing to websites. Every Tarn profile has its own extension origin, which is why the rule matches the pattern rather than one value. Each snippet was tested in front of Vaultwarden 1.37 with a WebKitGTK page on a `tarn-extension://` origin.

### Caddy

```caddy
vault.example.com {
	@tarn header_regexp tarn Origin ^tarn-extension://[0-9a-f]{32}$
	header @tarn Access-Control-Allow-Origin {re.tarn.0}
	header @tarn Vary Origin
	reverse_proxy localhost:8080
}
```

### nginx

```nginx
map $http_origin $tarn_origin {
    "~^tarn-extension://[0-9a-f]{32}$" $http_origin;
    default "";
}

server {
    server_name vault.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        add_header Access-Control-Allow-Origin $tarn_origin always;
        add_header Vary Origin always;
    }
}
```

nginx omits a header whose value is empty, so other origins get nothing.

### Traefik

Traefik's headers middleware can allow origins by regular expression:

```yaml
http:
  middlewares:
    tarn-cors:
      headers:
        accessControlAllowOriginListRegex:
          - '^tarn-extension://[0-9a-f]{32}$'
        accessControlAllowHeaders:
          ['authorization', 'content-type', 'accept', 'bitwarden-client-name', 'bitwarden-client-version', 'device-type']
        accessControlAllowMethods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS']
        addVaryHeader: true
```

Attach the middleware to the Vaultwarden router. (Unlike the two above, this snippet has not been run in our test setup.)

### Tailscale Serve and Funnel

`tailscale serve` cannot add headers. Put Caddy or nginx between Tailscale and Vaultwarden, for example `tailscale serve --https=443 http://127.0.0.1:8081` with Caddy listening on 8081 and proxying to Vaultwarden.

### bitwarden.com

You cannot add headers to Bitwarden's servers, so Bitwarden cloud accounts need a Tarn release with the permission prompt.

### Other causes

- **Certificate errors.** Tarn refuses invalid or self-signed certificates for extension requests and offers no exception. Use a certificate from a public authority (Let's Encrypt, or Tailscale's HTTPS certificates).
- **Private IP addresses.** Tarn's Shield blocks extension requests to IP literals in private ranges (`192.168.x.x`, `10.x.x.x`, `100.64.x.x`…) and `localhost`. Use a host name, even one that resolves to a private address.

## Fill does nothing, or says to allow the extension

Tarn asks before an extension runs on a site. If you dismissed the prompt, open the site's settings in Tarn and allow Vaultwarden for Tarn, then reload the page. Login forms inside iframes are not filled yet (see the roadmap in the README).

## The shortcut does not work

Tarn does not bind a suggested shortcut that Tarn itself, the desktop or another extension already uses. The extension's Settings page lists the shortcuts Tarn reports as bound.

## Unlocking takes a few seconds

Accounts that use Argon2id derive their key in pure JavaScript, because Tarn's extension pages cannot run WebAssembly. With Bitwarden's defaults (64 MiB, 3 iterations, 4 threads) that takes about two seconds in Tarn, on a worker thread so the popup stays responsive. Higher memory or iteration settings in the web vault make unlocking proportionally slower.
