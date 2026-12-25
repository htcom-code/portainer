# Running Portainer behind a gateway, under a sub-path

This guide covers a Portainer instance published by a reverse proxy ("the gateway") at an address such as
`https://gateway.example.com/portainer/`, next to other applications of the same host, with or without a
login enforced by the gateway.

The examples use nginx. Host names are placeholders.

## What Portainer needs to be told

Portainer does not see the address users type. Behind a gateway it receives requests for `/api/...` from
the gateway's address, and it does not try to rebuild the public address from forwarded headers. Two things
are therefore configured explicitly.

| What            | Where                                                                       | Example                                 |
| --------------- | --------------------------------------------------------------------------- | --------------------------------------- |
| Public URL      | Settings > Authentication > Public URL (`PublicURL` in `PUT /api/settings`) | `https://gateway.example.com/portainer` |
| Trusted proxies | `--trusted-proxies` flag or `TRUSTED_PROXIES` variable                      | `10.0.0.0/8,192.168.1.5`                |
| Trusted origins | `--trusted-origins` flag or `TRUSTED_ORIGINS` variable                      | `https://gateway.example.com`           |

**Public URL.** Scheme, host and optional path, no query. It is used for:

- the redirect URL proposed for a new OAuth provider, and the address an OpenID Connect provider is asked
  to return to after a logout;
- the `Path` of Portainer's cookies. With `https://gateway.example.com/portainer`, the session cookie is
  set with `Path=/portainer` and the short-lived cookie of an OAuth login with
  `Path=/portainer/api/auth/oauth`, so the other applications of the host do not receive them. Without a
  public URL the session cookie has `Path=/`, as in earlier versions;
- the `Secure` attribute of cookies: an `https://` public URL makes them `Secure` whatever the gateway
  forwards.

The public URL only applies to requests that came in through it. Portainer recognises them by the host
the browser asked for (the `Host` header, which the gateway must forward; see the rules below). A request
for any other host, Portainer's own address for instance, is handled as if no public URL were set. A
gateway that sends another `Host` is not recognised: its users still sign in, with host-wide cookies. Such
a gateway can be declared in `--trusted-proxies` and send the original host in `X-Forwarded-Host`.

After the public URL is set or changed, a browser that still holds the previous host-wide session cookie
keeps working. A new login through the gateway uses a new, narrower cookie, and a logout through the
gateway removes both.

## Portainer's own address stays usable

Publishing Portainer through a gateway does not close its own address (`https://10.0.0.5:9443/`,
`http://10.0.0.5:9000/`...). Whether it should stay reachable is a network decision; when it is:

- **Password login works there** as before, for the users the internal login policy allows. This is the
  way back in for the initial administrator when the gateway, the provider or the public URL is wrong: a
  mistyped public URL never affects this address.
- **An OAuth login completes at the provider's redirect URL only.** A provider sends the browser back to
  one fixed address. If that is the gateway address, the provider buttons shown at Portainer's own
  address start the login at the gateway address, and the user ends up signed in there. To sign in with
  OAuth at Portainer's own address, register a provider whose redirect URL is that address.
- **Automatic sign-in does not fire** at an address the provider does not return to, so the login screen
  is always shown there.
- Sessions are separate per address. On one host name with two ports (gateway on 443, Portainer on 9443)
  the browser keeps both; logging out through the gateway also ends the session opened at Portainer's own
  address on that host name, because browsers do not separate cookies by port.

The path of the public URL cannot be checked against a request (the gateway removes it). If it is
mistyped, users coming through the gateway sign in and are immediately signed out; correct it from
Portainer's own address. The settings page warns when the public URL is not the address it is being
viewed through.

**Trusted proxies.** The addresses or CIDR ranges the gateway connects from. When the list is set,
`X-Forwarded-Proto` and `X-Forwarded-For` are only believed from those addresses, and the login rate limit
counts per user address instead of per gateway. When it is empty, `X-Forwarded-Proto` is believed from any
peer and `X-Forwarded-For` from none, which is what earlier versions did: existing deployments behind a
proxy keep working without the flag. Set it whenever Portainer can also be reached without going through
the gateway.

**Trusted origins.** Needed when the gateway changes the `Host` header (see below): browsers send
`Origin: https://gateway.example.com`, which then no longer matches the host Portainer sees, and
state-changing requests are refused with 403.

## Gateway rules

Portainer serves everything from `/`. The gateway must remove the prefix before forwarding; the front end
finds its own base from the address of the page and uses relative paths for the API, the translations and
the OAuth login.

```nginx
# Needed once, at http level, for the WebSocket upgrade
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name gateway.example.com;

    # ssl_certificate ...; ssl_certificate_key ...;

    # /portainer -> /portainer/ : the application must be opened with the trailing slash
    location = /portainer {
        return 301 /portainer/;
    }

    location /portainer/ {
        # The trailing slash of proxy_pass removes the /portainer/ prefix
        proxy_pass http://portainer.internal.example.com:9000/;

        proxy_http_version 1.1;

        # Keeping the public host lets Portainer compare it with the Origin header of browsers.
        # If the gateway must send another Host, start Portainer with
        # --trusted-origins=https://gateway.example.com instead.
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;

        # Consoles, logs and attach use WebSockets under /portainer/api/websocket/
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;

        # Uploads (images, backups, stack files)
        client_max_body_size 0;
        proxy_request_buffering off;
    }
}
```

Notes:

- `$host` drops the port. When the gateway listens on a port other than 80 or 443, send
  `proxy_set_header Host $http_host;` instead, so that the host Portainer sees is the one in the browser's
  `Origin` header.
- `X-Forwarded-For $remote_addr` replaces whatever the client sent. With `$proxy_add_x_forwarded_for`
  Portainer still takes the last entry, the one the gateway added.
- Do not rewrite `Set-Cookie` paths (`proxy_cookie_path`) once the public URL is configured: Portainer
  already sets them for the public path. Without a public URL, `proxy_cookie_path / /portainer/;` is the
  way to keep the session cookie from the other applications, but it does not cover cookies set without a
  `Path`.
- Redirections sent by Portainer during an OAuth login are absolute URLs of the provider and are passed
  through; nothing has to be rewritten.

## When the gateway enforces a login

If the gateway authenticates every request (OpenID Connect at the gateway, `auth_request`, a forward-auth
service...), some routes must be let through without it. They are called by programs that cannot follow
the gateway's login page, and each of them has its own authentication.

| Route under the Portainer prefix                                                             | Caller                                       | Authentication done by Portainer                                                        |
| -------------------------------------------------------------------------------------------- | -------------------------------------------- | --------------------------------------------------------------------------------------- |
| `/api/mcp`                                                                                   | MCP clients                                  | API key (`X-API-KEY`); OAuth access token once the embedded authorization server exists |
| OAuth authorization server endpoints (planned: metadata, `authorize`, `token`, registration) | MCP clients, and the browser for `authorize` | Defined with that feature; this table will list the exact paths                         |
| `/api/webhooks/*`, `/api/stacks/webhooks/*`                                                  | CI systems, registries                       | The secret webhook identifier in the URL                                                |
| `/api/endpoints/*/edge/*` and the tunnel server port (8000 by default, not HTTP)             | Edge agents                                  | Edge key                                                                                |
| Any `/api/*` call carrying `X-API-KEY`                                                       | Scripts, Terraform, CLIs                     | API key                                                                                 |

```nginx
    # Inside the same server block, before "location /portainer/".
    # Program-to-program routes: no gateway login.
    location = /portainer/api/mcp {
        auth_request off;   # or the equivalent of your gateway
        proxy_pass http://portainer.internal.example.com:9000/api/mcp;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;

        # MCP responses can be streamed
        proxy_buffering off;
        proxy_read_timeout 1h;
    }

    location /portainer/api/webhooks/ {
        auth_request off;
        proxy_pass http://portainer.internal.example.com:9000/api/webhooks/;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }
```

The MCP endpoint only answers when it is enabled in the settings (`EnableMCPServer`). It refuses requests
whose `Origin` is not Portainer's own or one of the trusted origins.

Portainer never trusts an identity asserted by the gateway in a header (`X-Forwarded-User`,
`X-Forwarded-Email` and the like are ignored): a request that reaches Portainer without passing the gateway
could forge them. Do not rely on such headers reaching Portainer.

## Signing in once

A user who has logged in at the gateway can enter Portainer without a second manual login when both use
the same identity provider:

1. Register Portainer as a client of that identity provider, with the redirect URL
   `https://gateway.example.com/portainer/` (the public URL with a trailing slash).
2. In Settings > Authentication, choose OAuth, add the provider with its issuer, and turn on **Use SSO**
   and **Automatic sign-in** for it. Only one provider can have automatic sign-in.
3. Decide who is let in: either users are created beforehand, or automatic user provisioning is on.

The login screen then goes to the provider at once; the provider recognises the session opened through
the gateway and returns without asking anything, and the user lands in Portainer.

The login screen is still shown, with the provider buttons and the internal form according to the
internal login policy:

- when the address carries `auto_login=false`: `https://gateway.example.com/portainer/?auto_login=false`
  or `https://gateway.example.com/portainer/#!/auth?auto_login=false`. This is how the initial
  administrator signs in with a password when the provider is down or misconfigured;
- after a logout, in the same browser tab;
- after one automatic attempt that did not open a session (the provider returned an error, the account was
  refused), so that a failure never loops.

## Checklist

- [ ] The gateway removes the prefix and `https://gateway.example.com/portainer/` (with the slash) shows
      the login screen.
- [ ] Public URL is set; after a login through the gateway the browser shows `portainer_api_key` with
      `Path=/portainer`, and another application of the host does not receive it.
- [ ] A password login at Portainer's own address still works and stays signed in.
- [ ] `--trusted-proxies` lists the gateway; a request sent straight to Portainer with
      `X-Forwarded-Proto: https` does not get `Secure` cookies.
- [ ] A container console opens (WebSocket upgrade).
- [ ] `/portainer/api/mcp` is answered by Portainer, not by the gateway's login page, when called without
      credentials: 401 when the MCP endpoint is enabled, 404 when it is not.
