# Troubleshooting

## Tarn could not reach your server

The popup says _Tarn could not reach vault.example.com_, or **Test connection** in Settings fails, while the web vault opens fine in a tab.

**Allow the server.** Extension pages in Tarn reach only the servers you allow. The extension asks the first time you log in; if you refused, wait a minute and try again. You can also add the server yourself in Tarn under Settings › Extensions, or with _Add Server_ in the command palette. The grant does not apply in a private space, at Lockdown or for a site set to Lockdown, and at Strict an `http://` server is upgraded to HTTPS. A fetch sent in the very moment you allow a server can fail once: try again.

**Check your Tarn version.** This needs a release that includes Quavon-dev/tarn-browser#210. Earlier releases treat extension requests as ordinary cross-origin requests, so the server must allow the extension's origin.

### Older Tarn versions: add a CORS header

Chrome and Firefox let an extension with host permissions call any server; older Tarn does not, so the server must send an `Access-Control-Allow-Origin` header for the extension's origin. Vaultwarden only sends that header for its own web vault and for Bitwarden's desktop and Safari apps, so WebKit blocks the response.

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

You cannot add headers to Bitwarden's servers, so on an older Tarn Bitwarden cloud accounts do not work.

### Other causes

- **Certificate errors.** Tarn refuses invalid or self-signed certificates for extension requests and offers no exception. Use a certificate from a public authority (Let's Encrypt, or Tailscale's HTTPS certificates).
- **Private IP addresses.** On an older Tarn, Shield blocks extension requests to IP literals in private ranges (`192.168.x.x`, `10.x.x.x`, `100.64.x.x`…) and `localhost`; use a host name, even one that resolves to a private address. With a Tarn that includes the extension servers feature, a server you allowed is reachable on your network, by name or by address.

## Fill does nothing, or says to allow the extension

Tarn asks before an extension runs on a site. If you dismissed the prompt, open the site's settings in Tarn and allow Vaultwarden for Tarn, then reload the page. Login forms inside iframes are not filled yet (see the roadmap in the README).

## The shortcut does not work

Tarn does not bind a suggested shortcut that Tarn itself, the desktop or another extension already uses. The extension's Settings page lists the shortcuts Tarn reports as bound.

## Unlocking takes a few seconds

Accounts that use Argon2id derive their key in pure JavaScript, because Tarn's extension pages cannot run WebAssembly. With Bitwarden's defaults (64 MiB, 3 iterations, 4 threads) that takes about two seconds in Tarn, on a worker thread so the popup stays responsive. Higher memory or iteration settings in the web vault make unlocking proportionally slower.
