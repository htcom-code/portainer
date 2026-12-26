# Moving an existing Portainer to this fork

This fork is a modified version of Portainer Community Edition. It is not a release of Portainer.io,
and Portainer.io does not support it. This guide is for an installation that runs the official image
`portainer/portainer-ce` on Docker and is to run the fork's image instead, on the same data.

What was tried, with which data, is at the end.

## What changes and what does not

- The fork is built on Portainer CE **2.45.6** and says so: the API version stays 2.45.6. The fork's own
  version is in the image tag, for example `2.45.6-htcom.1`, and is shown in the application under the
  version number at the bottom of the side bar ("Image Tag").
- The data volume is used as it is. At its first start the fork's server copies the database to
  `backups/portainer.db.bak` inside the volume and then adds what it needs: new settings (public URL,
  provider list, MCP) and, when a single OAuth configuration exists, its copy as the first entry of the
  provider list. Users, teams, environments, stacks, registries, settings and access tokens stay as
  they are.
- Coming from 2.45.4 the database is also brought to 2.45.6, as the official 2.45.6 would do.
- The update notice in the application compares with the releases of Portainer.io. It will announce
  official versions. Do not follow it: a newer official image does not know the fork's settings. New
  versions of the fork are new image tags of the fork.

## 1. Back up the data volume

The copy made here is the way back. Make it while Portainer is stopped, so that the database is not
written to while it is copied.

Find the container and its volume (the names below, `portainer` and `portainer_data`, are the usual
ones; use yours):

```sh
docker ps --filter ancestor=portainer/portainer-ce --format '{{.Names}}  {{.Image}}  {{.Mounts}}'
docker inspect portainer --format '{{range .Mounts}}{{.Type}} {{.Name}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}'
```

Write down how the container was started (ports, volumes, flags), you need it again in step 2:

```sh
docker inspect portainer --format '{{json .Config.Cmd}} {{json .HostConfig.PortBindings}} {{json .HostConfig.Binds}} {{.HostConfig.RestartPolicy.Name}}'
```

Stop it and copy the volume into an archive in the current directory:

```sh
docker stop portainer
docker run --rm -v portainer_data:/data:ro -v "$PWD":/backup alpine \
  tar -C /data -czf /backup/portainer_data-before-fork.tar.gz .
tar -tzf portainer_data-before-fork.tar.gz | head
```

The archive must list `./portainer.db`. Keep it somewhere safe: it holds the database, the keys that
sign sessions and the certificates. If the data is a directory on the host instead of a volume, copy
that directory.

## 2. Start the fork's image on the same data

Remove the old container (the volume stays) and start the new one with the same ports, volumes and
flags as before. Only the image changes.

```sh
docker rm portainer
docker run -d --name portainer --restart=always \
  -p 9443:9443 -p 9000:9000 -p 8000:8000 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v portainer_data:/data \
  ghcr.io/htcom-code/portainer:2.45.6-htcom.1
```

With Compose, change the `image:` line of the service and run `docker compose up -d`.

The image is built for `linux/amd64` and `linux/arm64`. Its labels name the fork as its source
(`docker inspect --format '{{json .Config.Labels}}' <image>`), and `LICENSE` and `ATTRIBUTIONS.md` are
in `/licenses`.

## 3. Check

```sh
docker logs portainer 2>&1 | grep -i -E 'backing up|migrat'
```

The first start logs the backup and the migration, in this order:

```text
Backing up database | from=/data/portainer.db to=/data/backups/portainer.db.bak
migrating database from version 2.45.4 to 2.45.6
migrating the single OAuth configuration to the first entry of the provider list   (only with OAuth)
db migrated to 2.45.6
```

Coming from 2.45.6 the second line reads "from version 2.45.6 to 2.45.6": the version is the same and
only the fork's additions are made.

Then, in the application:

- Log in as before. The password of the administrator is unchanged.
- The version at the bottom of the side bar opens the build information; "Image Tag" shows the fork's
  version.
- Environments, stacks and users are there. An access token created before still works.
- With OAuth: Settings > Authentication shows the former configuration as one provider, and the login
  screen offers it as a button. Signing in automatically, without the login screen, is an option of a
  provider in the fork and is off after the move.

## 4. Going back to the official image

Go back with the copy from step 1, not with the data the fork has written to.

```sh
docker stop portainer && docker rm portainer
docker run --rm -v portainer_data:/data -v "$PWD":/backup alpine \
  sh -c 'find /data -mindepth 1 -delete && tar -C /data -xzf /backup/portainer_data-before-fork.tar.gz'
docker run -d --name portainer --restart=always \
  -p 9443:9443 -p 9000:9000 -p 8000:8000 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v portainer_data:/data \
  portainer/portainer-ce:2.45.4
```

Use the official version you had before. Everything that was changed in Portainer after the move
(new stacks registered, users, settings) is not in the copy.

What happens without the copy: in the trials below the official image of the same version also started
on the database the fork had changed, and users, teams, settings, the password login and the access
token were intact. The official 2.45.4 even accepted the database that had been brought to 2.45.6. But
the official server does not know the fork's settings and drops them when it saves its own, and this
was only tried with small, made-up data that the fork had migrated and not otherwise used. Treat it as a
last resort, not as the plan. `backups/portainer.db.bak` in the volume is the database as it was before
the fork's first start; it is overwritten by the next migration, so it is not a substitute for the copy
either.

## nginx with a sub-path per container port

A common set-up: nginx on the host publishes several containers under one host name, one sub-path per
container port, and Portainer is one of them. Nothing has to change for the move. The fork adds settings
that make this set-up work better; they are optional, and `docs/gateway.md` describes them in full.

```nginx
# http level, once: needed for the consoles, logs and stats, which use WebSocket
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name host.example.com;

    location = /portainer {
        return 301 /portainer/;
    }

    # The trailing slashes matter: nginx removes the prefix, Portainer receives "/api/..."
    location /portainer/ {
        proxy_pass http://127.0.0.1:9000/;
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
}
```

To proxy to the container's HTTPS port instead, use `proxy_pass https://127.0.0.1:9443/;` and, as long
as Portainer uses the certificate it generated itself, `proxy_ssl_verify off;`.

What each part is for:

- **`Host` and `X-Forwarded-Proto`** tell Portainer the address the browser used. It needs them to
  accept requests of its own pages (the cross-site check compares the `Origin` of the browser with
  them) and to mark cookies `Secure`.
- **`X-Forwarded-For`** carries the address of the client. Portainer believes it only from a proxy it
  was told about: start the container with `--trusted-proxies <address nginx connects from>` (or the
  environment variable `TRUSTED_PROXIES`). With nginx on the host and a published port, that is the
  address of the Docker bridge gateway, usually `172.17.0.1`. Without the flag every user has the
  address of nginx for Portainer, and the login limiter counts them as one: a user who mistypes a
  password too often locks everybody out for an hour. The flag also narrows `X-Forwarded-Proto`, which
  is otherwise believed from anyone who can reach the port.
- **`Upgrade` and `Connection`** let WebSocket connections through: container console, attach, logs
  that follow, and the Kubernetes shell.
- **Public URL** (Settings > Authentication, in the fork): set it to the address users type, here
  `https://host.example.com/portainer`. The session cookie is then valid for `/portainer` only and no
  longer sent to the other applications of the host, links that Portainer builds point to the right
  place, and it is the base of the MCP addresses below. Portainer stays reachable at its own address
  (`http://host:9000`) as before.
- The Edge tunnel on port 8000 is not HTTP for nginx's `location`. If you use Edge agents, publish that
  port as it is.

### MCP clients that sign in

The MCP endpoint is off unless it is switched on in the settings. With an access token (`X-API-KEY`) the
block above is all a client needs: its address is `https://host.example.com/portainer/api/mcp`.

Signing in with OAuth instead of a token (Settings > MCP, off by default) needs the public URL, and
three more addresses, because clients look for them **at the root of the host**, outside `/portainer/`:

```nginx
    # Inside the same server block. Portainer answers these addresses as they are, with the sub-path
    # in them, so the path is passed on unchanged (no URI after the port in proxy_pass).
    location = /.well-known/oauth-authorization-server/portainer/api/oauth {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    location = /.well-known/openid-configuration/portainer/api/oauth {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }

    location = /.well-known/oauth-protected-resource/portainer/api/mcp {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $remote_addr;
    }
```

If another application answers those addresses with a page, a client stops looking and the sign-in
fails; a 404 there is fine, the client then finds the same documents under `/portainer/`. Everything
else the sign-in uses (`/portainer/api/mcp`, `/portainer/api/oauth/...`) is covered by
`location /portainer/`. A gateway that puts its own login in front of Portainer needs more;
see "MCP clients that sign in with OAuth" in `docs/gateway.md`.

## What was tried

On 2026-12-26, twice: with the fork's server built from `main` (b61bb4fad) and run on the base image
of the fork's Dockerfile, and with the `linux/arm64` image that the image workflow built for the pull
request that added this guide. Both on Docker for macOS (linux/arm64), with the same results:

| Data written by | Single OAuth configuration | Move to the fork         | Back on the changed volume | Back on the copy | Forth again |
| --------------- | -------------------------- | ------------------------ | -------------------------- | ---------------- | ----------- |
| official 2.45.4 | no                         | ok                       | starts, core data intact   | ok               | ok          |
| official 2.45.4 | yes                        | ok, becomes one provider | starts, core data intact   | ok               | ok          |
| official 2.45.6 | no                         | ok                       | starts, core data intact   | ok               | ok          |
| official 2.45.6 | yes                        | ok, becomes one provider | starts, core data intact   | ok               | ok          |

The data was made up: an administrator, a second user, a team with a member, a tag, a logo address, a
session timeout and an access token; with OAuth, a configuration that points at an identity provider
that does not exist. "ok" means: the server started without errors in its log, the administrator's
password login worked, users, team, tag and settings were as before, and the access token was accepted.

The commands of steps 1, 2 and 4 were run as written, on a volume written by the official 2.45.4: after
the restore the official image started with the data of before the move, and what had been changed
under the fork was gone, as intended.

Not tried: data with environments, stacks or registries; a real OAuth login after the move; a volume the
fork had been used on for a while before going back; an installation with an encryption key
(`/run/secrets/portainer`); Docker Swarm and Kubernetes installations; Windows.

The nginx block of the first example is checked by the image workflow at every build
(`build/verify-image.sh`): the image is started behind nginx under `/portainer/`, through the HTTP and
through the HTTPS port, and must serve the page, its script, the API and a WebSocket upgrade, scope the
session cookie to the sub-path once the public URL is set, and name the MCP addresses under it.
