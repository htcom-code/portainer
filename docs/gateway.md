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

**Webhooks from private networks only.** With this application setting, calls to stack, service and container
webhooks from public addresses are refused with 403. Behind a gateway it needs `--trusted-proxies`: without it the
address of the caller is not known and every call that the gateway forwards is refused. The gateway has to
send `X-Forwarded-For` or `Forwarded`; a call through a declared gateway without them is refused as well. A
gateway that is neither declared nor sends such a header cannot be recognized: its calls count as coming
from the address of the gateway.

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

        # The host the browser asked for, port included. Portainer compares it with the Origin header of
        # browsers and with its public URL.
        proxy_set_header Host              $http_host;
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

- Use `$http_host`, not `$host`: `$host` drops the port. On a port other than 80 or 443 Portainer would
  then see a host that differs from the browser's `Origin`, and refuse the console WebSocket (403) and
  not recognise its public URL.
- If the gateway must send another `Host`, start Portainer with
  `--trusted-origins=https://gateway.example.com`, list the gateway in `--trusted-proxies`, and send
  `proxy_set_header X-Forwarded-Host $http_host;`.
- `X-Forwarded-For $remote_addr` replaces whatever the client sent. With `$proxy_add_x_forwarded_for`
  Portainer still takes the last entry, the one the gateway added.
- Do not rewrite `Set-Cookie` paths (`proxy_cookie_path`) once the public URL is configured: Portainer
  already sets them for the public path.
- Redirections sent by Portainer during an OAuth login are absolute URLs of the provider and are passed
  through; nothing has to be rewritten.

## When the gateway enforces a login

If the gateway authenticates every request (OpenID Connect at the gateway, a forward-auth service...),
some routes must be let through without it. They are called by programs that cannot follow the gateway's
login page, and each of them has its own authentication in Portainer.

| Route under the Portainer prefix                                                              | Caller                                       | Authentication done by Portainer                                                        |
| --------------------------------------------------------------------------------------------- | -------------------------------------------- | --------------------------------------------------------------------------------------- |
| `/api/mcp`                                                                                    | MCP clients                                  | API key (`X-API-KEY`); OAuth access token once the embedded authorization server exists |
| OAuth authorization server endpoints (planned: metadata, `authorize`, `token`, registration)  | MCP clients, and the browser for `authorize` | Defined with that feature; this table will list the exact paths                         |
| `/api/webhooks/*`, `/api/stacks/webhooks/*`                                                   | CI systems, registries                       | The secret webhook identifier in the URL; for stacks also a signature, if required      |
| `/api/notifications/webhooks/<id>/events*`                                                    | Receivers of notification webhooks           | The secret of the webhook in the `X-Webhook-Secret` header                              |
| `/api/endpoints/<id>/edge/*` and the tunnel server port (8000 by default, not HTTP)           | Edge agents                                  | Edge key                                                                                |
| `/api/*` calls carrying a valid `X-API-KEY` (optional, see "Letting API key clients through") | Scripts, Terraform, CLIs                     | API key                                                                                 |

The example below uses nginx `auth_request`. `auth.internal.example.com` stands for the service that knows
whether the browser is logged in at the gateway (it answers 2xx or 401) and that owns the login page; the
names of its endpoints depend on the product.

```nginx
# http level
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name gateway.example.com;

    # ssl_certificate ...; ssl_certificate_key ...;

    # --- the gateway's own login ---------------------------------------------------------------

    # Asked before every protected request: 2xx lets it through, 401 sends the browser to the login
    location = /_gateway/check {
        internal;

        proxy_pass http://auth.internal.example.com/check;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Cookie         $http_cookie;
        proxy_set_header X-Original-URI $request_uri;
    }

    # A page was asked for without a gateway session: the login service takes over. It receives the
    # address that was asked for in a header, where it needs no escaping, and answers with its own
    # redirection to its login page.
    location = /_gateway/start {
        internal;

        proxy_pass http://auth.internal.example.com/start;
        proxy_method GET;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Original-URI    $request_uri;
    }

    # The login page and its callback are of course not protected
    location /gateway/ {
        proxy_pass http://auth.internal.example.com/;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # --- Portainer, program-to-program routes: no gateway login ---------------------------------

    location = /portainer/api/mcp {
        proxy_pass http://portainer.internal.example.com:9000/api/mcp;
        proxy_http_version 1.1;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;

        # MCP responses can be streamed
        proxy_buffering off;
        proxy_read_timeout 1h;
    }

    location ^~ /portainer/api/webhooks/ {
        proxy_pass http://portainer.internal.example.com:9000/api/webhooks/;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    location ^~ /portainer/api/stacks/webhooks/ {
        proxy_pass http://portainer.internal.example.com:9000/api/stacks/webhooks/;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    location ^~ /portainer/api/notifications/webhooks/ {
        proxy_pass http://portainer.internal.example.com:9000/api/notifications/webhooks/;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    # Edge agents polling through the gateway: /portainer/api/endpoints/<id>/edge/...
    location ~ ^/portainer/api/endpoints/[0-9]+/edge/ {
        rewrite ^/portainer/(.*)$ /$1 break;
        proxy_pass http://portainer.internal.example.com:9000;
        proxy_http_version 1.1;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_read_timeout 1h;
    }

    # --- Portainer, everything else: behind the gateway login -----------------------------------

    location = /portainer {
        return 301 /portainer/;
    }

    # API calls of the application: without a gateway session they get a plain 401, never the
    # redirection to a login page, which a script running in a page cannot follow
    location /portainer/api/ {
        auth_request /_gateway/check;

        proxy_pass http://portainer.internal.example.com:9000/api/;
        proxy_http_version 1.1;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;
        client_max_body_size 0;
        proxy_request_buffering off;
    }

    # Pages: without a gateway session the browser is sent to the gateway's login
    location /portainer/ {
        auth_request /_gateway/check;
        error_page 401 = /_gateway/start;

        proxy_pass http://portainer.internal.example.com:9000/;
        proxy_http_version 1.1;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }
}
```

Notes:

- `error_page 401 = /_gateway/start` only applies to the 401 of the check. A 401 answered by Portainer (an
  expired Portainer session, a wrong API key) reaches the caller as it is, because `proxy_intercept_errors`
  is off by default; keep it off.
- Do not put the address that was asked for in the query string of a redirection built by nginx
  (`return 302 /gateway/login?return=$request_uri`): nginx does not escape it, and everything after the
  first `&` of the original address is lost or read as another parameter. The header above carries it
  whole. The part after `#` never reaches a server; Portainer keeps the page to come back to in the
  browser.
- The login service must check the address it sends the browser back to after the login: only an address
  of this gateway, starting with a path it publishes. Sending the browser wherever the parameter says is
  an open redirect.
- **When the gateway session ends while a Portainer page is open**, the next API call of the page gets the
  401 of the gateway. Portainer treats it like a lost session of its own: it remembers the page, and
  reloads; the reload is a page request, so the gateway shows its login, and after it the browser is
  back on the page that was displayed. If the Portainer session was still valid it is ended on the way
  (Portainer cannot tell whose 401 it was), and the user signs in to Portainer again, automatically when
  automatic sign-in is on. If API calls were redirected to the login page instead, the page would only
  show "Network Error" until it is reloaded by hand.
- If the gateway keeps serving the pages but answers every API call with 401, the login screen says that
  the server refused the request. A reload recovers once the gateway accepts the calls again.
- The Edge tunnel server (port 8000 by default) is not HTTP and is not published by these rules. Publish it
  as a TCP stream, or let agents reach it directly.

### Letting API key clients through (optional)

With the example above, a script that calls the Portainer API with an access token (`X-API-KEY`) is sent
to the gateway's login like a browser. If such clients must come through the gateway, add the block below.
It is not part of the main example on purpose.

What it costs: the holder of a valid Portainer access token reaches the Portainer API without logging in
at the gateway, so for those calls the gateway's login is no longer a second barrier, and every such call
makes one more request to Portainer.

The exception must not be "any request with the header": the header is chosen by the caller, and several
Portainer routes answer without a session (the password login `POST /api/auth`, the OAuth login routes,
the public settings, the front end itself). Letting a header through would remove the gateway in front of
all of them. Here the gateway asks Portainer whether the key is valid, and only then lets the call through;
any other value is treated like no key at all. The exception is limited to `/portainer/api/`.

```nginx
    # Inside the same server block. This location REPLACES "location /portainer/api/" of the main example;
    # /_gateway/check_api is added.

    # API calls: the gateway login, or a Portainer access token that Portainer itself accepts.
    # nginx matches this location on the decoded, normalized path: /portainer//api/... and
    # /portainer/%61pi/... are the same as /portainer/api/... here. The more specific locations of the
    # main example (MCP, webhooks, Edge) keep taking their requests.
    location /portainer/api/ {
        auth_request /_gateway/check_api;

        proxy_pass http://portainer.internal.example.com:9000/api/;
        proxy_http_version 1.1;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;
        client_max_body_size 0;
        proxy_request_buffering off;
    }

    location = /_gateway/check_api {
        internal;

        # No key: the ordinary check of the gateway login
        if ($http_x_api_key = "") {
            rewrite ^ /_gateway/check last;
        }

        # A key: Portainer says whether it is one of its access tokens (200) or not (401).
        # Only the key is sent: no cookie, no other credential.
        proxy_pass http://portainer.internal.example.com:9000/api/users/me;
        proxy_method GET;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host           $http_host;
        proxy_set_header X-API-KEY      $http_x_api_key;
        proxy_set_header Cookie         "";
        proxy_set_header Authorization  "";
    }
```

A request with an invalid key gets the gateway's answer for "not logged in", a plain 401, not Portainer's.
The front end (`/portainer/` outside `/api/`) is not covered by the exception: a key there changes nothing.
A valid key lets its holder reach every route under `/portainer/api/`, the ones that need no session
included; that holder is an authenticated Portainer user either way. There is no list of excluded routes
to keep up to date, because nothing passes without a key Portainer accepts.

The MCP endpoint only answers when it is enabled in the settings (`EnableMCPServer`). It refuses requests
whose `Origin` is not Portainer's own or one of the trusted origins. A request can carry a file, up to
100 MB including its base64 encoding, and a call takes up to the time limit in Settings > MCP (120 seconds
by default): the body size limit and the read timeout of the gateway have to allow for what is used.

Portainer never trusts an identity asserted by the gateway in a header (`X-Forwarded-User`,
`X-Forwarded-Email` and the like are ignored): a request that reaches Portainer without passing the gateway
could forge them. Do not rely on such headers reaching Portainer.

## MCP clients that sign in with OAuth

Portainer can let an MCP client, such as Claude Code, connect by signing the user in instead of with an
access token (Settings > MCP > Sign-in with OAuth; off by default). Portainer is then its own OAuth
authorization server. It needs a public URL that starts with `https://`: the two addresses a client works
with are derived from it.

|                                                                  | Address                                           |
| ---------------------------------------------------------------- | ------------------------------------------------- |
| MCP endpoint, which the user enters in the client                | `https://gateway.example.com/portainer/api/mcp`   |
| Authorization server (issuer), which the client finds on its own | `https://gateway.example.com/portainer/api/oauth` |

A client is a program, not a browser: it cannot pass the gateway's login. These addresses must reach
Portainer without it:

| Address                                                                                                                     | Who asks                                                                         | Through the gateway                                          |
| --------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `/portainer/api/mcp`                                                                                                        | the client; without credentials Portainer answers 401 and names the next address | open (already in the example above)                          |
| `/portainer/api/mcp/.well-known/oauth-protected-resource`                                                                   | the client, following that answer                                                | open                                                         |
| `/portainer/api/oauth/.well-known/openid-configuration` and `/portainer/api/oauth/.well-known/oauth-authorization-server`   | the client, as its last attempt                                                  | open                                                         |
| `/portainer/api/oauth/token` and `/portainer/api/oauth/revoke`                                                              | the client                                                                       | open                                                         |
| `/.well-known/oauth-authorization-server/portainer/api/oauth`, then `/.well-known/openid-configuration/portainer/api/oauth` | the client, as its first and second attempt                                      | **root of the host**: send to Portainer, or answer 404       |
| `/.well-known/oauth-protected-resource/portainer/api/mcp`                                                                   | a client that ignores the 401 answer                                             | **root of the host**: send to Portainer, or answer 404       |
| `/portainer/api/oauth/authorize`                                                                                            | the user's browser                                                               | may stay behind the gateway's login                          |
| `/portainer/api/oauth/consent`, `/portainer/api/oauth/grants`                                                               | the application in the user's browser                                            | behind the gateway's login, like the rest of the application |

The addresses at the root of the host are the ones to look at. The standards put the well-known name
first and the path of the issuer after it, so a client asks for them outside `/portainer/`, where another
application or the gateway's login may answer. A client goes on to its next attempt after a 404 (and
after a 401), but **stops when it receives a page**: an HTML answer with status 200, or a redirection to a
login page. Measured with the client of the MCP Go SDK 1.9.1. Either send these addresses to Portainer,
as below, or make sure they answer 404.

```nginx
    # Inside the same server block, next to "location = /portainer/api/mcp".

    # Discovery at the root of the host. Portainer answers these addresses as they are, with the
    # sub-path in them, so the path is passed on unchanged (no URI after the host in proxy_pass).
    location = /.well-known/oauth-authorization-server/portainer/api/oauth {
        proxy_pass http://portainer.internal.example.com:9000;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    location = /.well-known/openid-configuration/portainer/api/oauth {
        proxy_pass http://portainer.internal.example.com:9000;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    location = /.well-known/oauth-protected-resource/portainer/api/mcp {
        proxy_pass http://portainer.internal.example.com:9000;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    # Discovery under the sub-path
    location = /portainer/api/mcp/.well-known/oauth-protected-resource {
        proxy_pass http://portainer.internal.example.com:9000/api/mcp/.well-known/oauth-protected-resource;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    location ^~ /portainer/api/oauth/.well-known/ {
        proxy_pass http://portainer.internal.example.com:9000/api/oauth/.well-known/;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    # Opened in the user's browser. It is a page: without a gateway session it starts the gateway's
    # login, as "location /portainer/" does, and not the plain 401 of "location /portainer/api/".
    location = /portainer/api/oauth/authorize {
        auth_request /_gateway/check;
        error_page 401 = /_gateway/start;

        proxy_pass http://portainer.internal.example.com:9000/api/oauth/authorize;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    # Where the client exchanges and returns its tokens. No session and no cookie is involved:
    # what is accepted here is decided by Portainer alone.
    location = /portainer/api/oauth/token {
        proxy_pass http://portainer.internal.example.com:9000/api/oauth/token;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    location = /portainer/api/oauth/revoke {
        proxy_pass http://portainer.internal.example.com:9000/api/oauth/revoke;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }
```

Notes:

- `/portainer/api/oauth/authorize` is opened in the user's browser. Behind a gateway that enforces a login
  the user logs in there first; the gateway has to send the browser back to the address that was asked
  for, **with its query string**. Portainer then shows its own page, "Connect an application", to the
  signed-in user. With automatic sign-in (below) that is one click.
- These endpoints are limited per client address: a request over the rate is answered `429` with
  `Retry-After`, and nobody is banned. The token endpoint has a budget of its own, so that a flood of
  other requests cannot stop a client from refreshing. Without `--trusted-proxies` every client that
  comes through the gateway has the gateway's address for Portainer and **they all share one budget**:
  one client that asks too fast slows the others down until it stops. With the gateway declared
  (`--trusted-proxies <address of the gateway>`), Portainer takes the client's address from
  `X-Forwarded-For`, which the rules above set, and each client has its own budget. Settings > MCP
  warns when it is opened through a gateway that is not declared.
- What a connected application may do is never more than its user may do, and only reading unless the user
  ticks "allow changes" and the setting "Allow writes" is on. Its token is accepted by the MCP endpoint
  only, not by the rest of the API.
- Clients are known by a document they publish (Claude Code at `claude.ai`, VS Code at `vscode.dev`), which
  Portainer fetches over HTTPS from the hosts listed in the settings, without a proxy. **An instance that
  cannot reach the internet** cannot fetch it: empty the list of hosts and register the client in the
  settings instead, with a client ID that is also configured in the client (for Claude Code:
  `claude mcp add --transport http --client-id <id> --callback-port <port> ...`). Clients cannot register
  themselves.
- Tested: Claude Code and the client of the MCP Go SDK, on the same machine or network as Portainer.
  **Not tested: claude.ai and the Claude desktop and mobile apps.** They connect from Anthropic's servers,
  not from the user's machine, so the MCP endpoint, the token endpoint and the discovery addresses must be
  reachable from the internet for them, and their redirect address is `https://claude.ai/api/mcp/auth_callback`.
- The number of client documents Portainer fetches is limited for the whole instance (30 a minute), and
  anyone can cause a fetch by starting a sign-in. A document that was fetched before stays in use for up
  to a day when it cannot be fetched again, so clients that have been used keep working. After a
  restart, the documents of clients that users have connected are fetched whatever the limit. Only a new
  client has to wait while the limit is used up by someone else. Registered clients need no fetch.
- The public URL cannot be removed, or changed to one that does not start with `https://`, while OAuth
  sign-in is on: switch OAuth off first.
- Changing the public URL disconnects every application: its access was given for the old address of the
  MCP endpoint. Going back to the old address does not bring it back; users connect again.
- Removing a registered client, or a host from the list of client documents, ends the use of the
  applications that were connected through it, at their next request. Registering the client or allowing
  the host again does not bring them back; users connect again. Connections that users are confirming at
  the moment of such a change, or when a redirect URI is removed, have to be started again as well.
- Disconnecting an application stops its next request. A tool call that is already running is not
  interrupted and may finish (a call runs for at most 120 seconds).
- If a refresh token is copied, the copy is noticed when both holders have used it: the application is
  then disconnected for both. There is one gap, kept so that a client that sends two refreshes at once,
  or repeats one after a lost answer, is not disconnected: the token that was replaced last is only
  refused, not treated as a copy, for 10 seconds after its replacement. A thief who refreshes just
  before the rightful client is therefore not noticed if that client tries only once within those
  10 seconds and then gives up. The user sees the application under "Connected applications" either
  way and can disconnect it there.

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

Set `--trusted-proxies` to the address of the gateway when you turn automatic sign-in on. Every sign-in
counts against the login rate limit of Portainer (about one per second per address after a short burst,
then that address is refused for an hour). Without the flag Portainer sees one address, the gateway's, for
everybody, so a few people signing in at once, or one browser that keeps signing in, can get all users
refused for an hour. With the flag the limit applies to each user's own address.

The login screen is still shown, with the provider buttons and the internal form according to the
internal login policy:

- when the address carries `?auto_login=false` before the `#`:
  `https://gateway.example.com/portainer/?auto_login=false`. This is how the initial administrator signs in
  with a password through the gateway when the provider is down or misconfigured. Write the parameter in
  this place: a parameter after the `#` is lost when the gateway shows its own login first;
- after a logout the user asked for, in the same browser tab;
- after one automatic attempt that did not open a session (the provider returned an error, the account was
  refused), when the browser never sends back a session that was just opened automatically, when two
  sessions opened automatically were each lost within a minute, and after three automatic sign-ins in the
  same tab within five minutes, so that a failure never loops. The screen then says that automatic
  sign-in has stopped in that tab. A single session that worked and is lost within a minute is renewed
  automatically.

A session that expires is renewed without a question while the session at the provider is alive: the
login screen signs in again and returns to the page that was displayed. This is what automatic sign-in
is for, and it means that the session lifetime of Portainer no longer ends access by itself: access
ends when the session at the provider does, or when the user logs out. A lost or expired session never
calls the provider's logout; only the "Log out" menu does.

## Recovering from a wrong public URL

A wrong host or port in the public URL is harmless: Portainer does not recognise its requests and treats
everyone as before the setting existed. A wrong **path** is not, because the gateway removes the path and
Portainer cannot see the mistake: users coming through the gateway sign in and are signed out by the next
request, since the browser does not send the cookie back. The settings page asks for confirmation before
saving a path that differs from the one it is viewed under.

To correct it:

1. Open Portainer at its own address (not through the gateway), for example `https://10.0.0.5:9443/`,
   sign in as an administrator with a password, and correct or empty the field in Settings >
   Authentication. That address is never affected by the public URL.
2. If its own address is not reachable from a browser, use the API through the gateway. A session cookie is
   not needed: the login answers a token, which is sent back as a bearer token. Keep the password out of
   the command line and of the shell history:

   ```sh
   # prompts for the password of the administrator
   read -r -s -p 'Password: ' PORTAINER_PASSWORD; echo
   TOKEN=$(jq -n --arg u admin --arg p "$PORTAINER_PASSWORD" '{Username: $u, Password: $p}' |
     curl -s https://gateway.example.com/portainer/api/auth -H 'Content-Type: application/json' -d @- |
     jq -r .jwt)
   unset PORTAINER_PASSWORD

   # an empty value removes the public URL; put the right one instead to correct it
   curl -s -X PUT https://gateway.example.com/portainer/api/settings \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"PublicURL": ""}' | jq .PublicURL
   ```

   Behind a gateway that enforces its own login, run it from a machine that reaches Portainer directly, or
   with an `X-API-KEY` header instead of the bearer token if an administrator has an access token.

3. Browsers that signed in while the path was wrong need nothing more: their next login works.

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
- [ ] With OAuth sign-in for MCP clients enabled: that 401 carries a `WWW-Authenticate` header;
      `/.well-known/oauth-authorization-server/portainer/api/oauth` at the root of the host answers with
      JSON from Portainer or with 404, never with a page; `/portainer/api/oauth/token` answers a POST
      without credentials with status 400 and JSON, not with the gateway's login.
