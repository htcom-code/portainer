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

Two things in the application are about the official product. Know them before you start:

- **The update notice** ("New version available", bottom of the side bar) is about the official
  product: it compares with the releases of Portainer.io and links to them. Following it means
  replacing the fork with an official image, which does not know the fork's settings (see "Going back").
  It never refers to a new version of the fork. New versions of the fork are new image tags of the fork.
- **"Upgrade to Business Edition"** is not offered by the fork. In the official Community Edition it
  replaces the running container with the official image `portainer/portainer-ee`, which would remove
  the fork. The button is not in the side bar, and the server refuses the request
  (`POST /api/system/upgrade`) with status 403.

## 1. Back up the data volume

The copy made here is the way back. Make it while Portainer is stopped, so that the database is not
written to while it is copied.

Find the container and its volume (the names below, `portainer` and `portainer_data`, are the usual
ones; use yours):

```sh
docker ps --format '{{.Names}}  {{.Image}}' | grep -i portainer
docker inspect portainer --format '{{range .Mounts}}{{.Type}}  {{.Name}}{{.Source}}  ->  {{.Destination}}{{"\n"}}{{end}}'
```

Write down how the container was started; you need all of it again in step 2. **Keep the output on
this machine and do not paste it anywhere**: the environment variables and the command can hold
secrets (an agent secret, a password for the first administrator, proxy credentials).

```sh
( umask 077; docker inspect portainer --format '
image:    {{.Config.Image}}
command:  {{json .Config.Cmd}}
env:      {{json .Config.Env}}
ports:    {{json .HostConfig.PortBindings}}
binds:    {{json .HostConfig.Binds}}
mounts:   {{json .HostConfig.Mounts}}
networks: {{range $name, $net := .NetworkSettings.Networks}}{{$name}} {{end}}
restart:  {{.HostConfig.RestartPolicy.Name}}' > portainer-container-before-fork.txt )
```

With Compose, the compose file is that record.

Stop Portainer and copy the volume into an archive in the current directory. The archive holds the
database, the keys that sign sessions and the certificates, so it is created readable by you alone:

```sh
docker stop portainer
( umask 077; docker run --rm -v portainer_data:/data:ro alpine tar -C /data -czf - . > portainer_data-before-fork.tar.gz )
```

Check it before you go on. Both commands must succeed; the second prints the database file,
`./portainer.db`, or `./portainer.edb` when the installation uses an encryption key:

```sh
gzip -t portainer_data-before-fork.tar.gz
tar -tzf portainer_data-before-fork.tar.gz | grep -E '^\./portainer\.e?db$'
```

Keep the archive somewhere safe. If the data is a directory on the host instead of a volume, copy that
directory.

## 2. Start the fork's image on the same data

At the time of writing no image of the fork is published; the repository's workflow builds one and can
publish it once a destination is chosen. `FORK_IMAGE` below stands for the image you were given, for
example `ghcr.io/htcom-code/portainer:2.45.6-htcom.1`.

Pull the new image first. If that fails, nothing has changed yet and the old container can simply be
started again (`docker start portainer`).

```sh
FORK_IMAGE=registry.example.com/portainer-fork:2.45.6-htcom.1   # a placeholder: put the real address here
docker pull "$FORK_IMAGE"
docker inspect "$FORK_IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.source"}} {{index .Config.Labels "org.opencontainers.image.version"}}'
```

The second command must print `https://github.com/htcom-code/portainer` and the version. Then remove
the old container (the volume stays) and start the new one with the same ports, volumes, networks,
environment variables and flags as before. Only the image changes.

```sh
docker rm portainer
docker run -d --name portainer --restart=always \
  -p 9443:9443 -p 9000:9000 -p 8000:8000 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v portainer_data:/data \
  "$FORK_IMAGE"
```

With Compose, change the `image:` line of the service and run `docker compose pull` and then
`docker compose up -d`.

The image is built for `linux/amd64` and `linux/arm64`. `LICENSE` and `ATTRIBUTIONS.md` are in
`/licenses`.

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

**Go back with the copy from step 1.** It is the only way back that is recommended here.

What the copy brings back is the installation as it was before the move, all of it: everything that
was changed under the fork is gone, and that includes things that were removed or tightened on
purpose. An access token that was deleted since works again, a password that was changed since has
its old value again, a user who was removed is back. Go through those after the restore.

Do the steps in this order. Nothing is deleted before the archive has been tested and the present
state has been saved.

```sh
# 1. the archive is readable and holds the database
gzip -t portainer_data-before-fork.tar.gz
tar -tzf portainer_data-before-fork.tar.gz | grep -E '^\./portainer\.e?db$'

# 2. stop the fork and keep what it has written, in case the restore has to be undone
docker stop portainer
( umask 077; docker run --rm -v portainer_data:/data:ro alpine tar -C /data -czf - . > portainer_data-fork.tar.gz )
gzip -t portainer_data-fork.tar.gz

# 3. only now: empty the volume and unpack the copy from before the move
docker run --rm -i -v portainer_data:/data alpine \
  sh -c 'find /data -mindepth 1 -delete && tar -C /data -xzf -' < portainer_data-before-fork.tar.gz

# 4. the official image, the version you had before, started as before
docker rm portainer
docker run -d --name portainer --restart=always \
  -p 9443:9443 -p 9000:9000 -p 8000:8000 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v portainer_data:/data \
  portainer/portainer-ce:2.45.4
```

Run step 1 in the directory that holds the archive, and stop if either command fails: a wrong
directory or a truncated archive would otherwise leave an empty volume.

### Without the copy: the official image on the data the fork has used

This is a last resort, for when the copy is lost. In the trials the official image of the same version
did start on a volume the fork had been used on, and users, teams, settings and the administrator's
password login were there. But the official server does not know what the fork added, and **several
restrictions silently stop applying**:

- **Read-only users can write again.** The official image ignores the role. Remove their access first.
- **Access tokens lose their limits.** A read-only token can write, and an expired token works again:
  the official server knows neither field. After a token has been used there, the limits are also
  gone from the database, for good: back under the fork the token is a full token without an expiry.
- **The OAuth sign-in gets wider.** The official server uses the first provider of the fork's list as
  its single configuration, without the fork's restrictions on it: the list of allowed e-mail domains,
  the allowed GitHub organizations and the rule for matching existing users do not exist there. In the trial, an account from a domain
  the fork had refused signed in and got a user. The other providers are not offered. A user
  that waits for the approval of an administrator can sign in there.
- **The fork's settings are dropped** when the official server saves its own: the provider list, the
  password policy, the public URL and the MCP settings. Starting the fork again afterwards does not
  bring them back; it builds one provider from the single configuration, without those limits.
- Applications connected to the MCP endpoint stop working, and the endpoint does not exist.

Password login did not get wider in the trial: a standard user who was not allowed to use a password
under the fork was refused by the official server as well.

If you must go this way, do this first, **under the fork, before changing the image**:

1. Delete every read-only access token and every token with an expiry, of every user (My account >
   Access tokens). What stays will be a full token without an expiry.
2. If a provider is limited to certain e-mail domains or GitHub organizations, or does not create users automatically for
   everyone, either switch off "Automatic user provisioning" on the first provider, or set the
   authentication method to internal, so that nobody new can sign in through it afterwards.
3. Make the archive of step 2 above anyway (`portainer_data-fork.tar.gz`).

`backups/portainer.db.bak` in the volume is the database as it was before the last migration. It is
overwritten by the next one (also by the official server's, when it starts on a database of the fork),
so it is not a substitute for the copy.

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
  address of nginx for Portainer, and the limiter on the login routes counts them as one: more than
  10 login requests within one second from that address bar it, and so everybody, for an hour. The flag
  also narrows `X-Forwarded-Proto`, which is otherwise believed from anyone who can reach the port.
- **`Upgrade` and `Connection`** are what WebSocket connections need: container console, attach, logs
  that follow, and the Kubernetes shell.
- **Public URL** (Settings > Authentication, in the fork): set it to the address users type, here
  `https://host.example.com/portainer`. The session cookie is then valid for `/portainer` only and no
  longer sent to the other applications of the host, links that Portainer builds point to the right
  place, and it is the base of the MCP addresses below. Portainer stays reachable at its own address
  (`http://host:9000`) as before.
- The Edge tunnel on port 8000 is not HTTP for nginx's `location`. If you use Edge agents, publish that
  port as it is.

### MCP clients that sign in

The MCP endpoint is off unless it is switched on in the settings. Once it is on, it offers by default what
the separate portainer-mcp server offers by default: tools that change things, and the proxies to the
Docker and Kubernetes API, which logs, commands in containers, file transfer and image builds go through.
A call never has more than the permissions of its user. Settings > MCP can turn writes and proxies off,
and has an _Additional protection_ that also withholds the tools for sign-in, API keys, passwords,
backups and the audit log, refuses to read container files, and redacts more. An instance that already
had the endpoint on when it was updated to this version keeps its settings and gets the additional
protection switched on, so that nothing opens by itself; switch it off for the full set.

With an access token (`X-API-KEY`) the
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

All of it on 2026-12-26, on Docker for macOS (linux/arm64), with made-up data, and with the
`linux/arm64` image that the image workflow built for the pull request that added this guide. The first
table was also run with a local build of the server on the base image, with the same results.

**The move, on data written by an official release**

| Data written by | Single OAuth configuration | Move to the fork         | Back on the copy | Back on the changed volume | Forth again |
| --------------- | -------------------------- | ------------------------ | ---------------- | -------------------------- | ----------- |
| official 2.45.4 | no                         | ok                       | ok               | starts, data as before     | ok          |
| official 2.45.4 | yes                        | ok, becomes one provider | ok               | starts, data as before     | ok          |
| official 2.45.6 | no                         | ok                       | ok               | starts, data as before     | ok          |
| official 2.45.6 | yes                        | ok, becomes one provider | ok               | starts, data as before     | ok          |

The data: an administrator, a second user, a team with a member, a tag, a logo address, a session
timeout and an access token; with OAuth, a configuration that points at an identity provider that does
not exist. "ok" means: the server started without errors in its log, the administrator's password
login worked, users, team, tag and settings were as before, and the access token was accepted. In
these four cases the fork had only migrated the volume and nothing had been set up in it.

**The commands of this guide**, as written, on a volume from the official 2.45.4: the archive, its
test, the move, the archive of the fork's state, and the restore. After the restore the official image
had the data of before the move, and what had been changed under the fork was gone.

**Going back on a volume the fork was used on** (run twice: with the official 2.45.4 and with the official
2.45.6, before and after the fork, with the same results): two providers backed
by a local stand-in for an identity provider, the first limited to one e-mail domain, password login
for administrators only, a user created by a sign-in through the first provider, a public URL, the
MCP endpoint with OAuth and one connected application, and three access tokens of the administrator
(full, read-only, expired). Under the official image on that volume:

|                                                   | Under the fork               | Under the official image           | Under the fork again                                                                      |
| ------------------------------------------------- | ---------------------------- | ---------------------------------- | ----------------------------------------------------------------------------------------- |
| Read-only token, writing                          | refused (403)                | accepted                           | accepted once it was used under the official image for more than a minute; refused before |
| Expired token                                     | refused (401)                | accepted                           | accepted, without expiry                                                                  |
| Sign-in from an e-mail domain that is not allowed | refused (403)                | accepted, user created             | provider no longer limited                                                                |
| Standard user's password login                    | refused                      | refused                            | refused                                                                                   |
| Providers                                         | two                          | the first, as single configuration | one, rebuilt from it                                                                      |
| Public URL, MCP settings                          | set                          | not known                          | empty, off                                                                                |
| Token of the connected application                | accepted at the MCP endpoint | no such endpoint                   | not accepted                                                                              |

Not tried: data with environments, stacks or registries; a login at a real identity provider; an
installation with an encryption key (`/run/secrets/portainer`); Docker Swarm and Kubernetes installations; Windows; the `linux/amd64`
image on such data.

The nginx block of the first example is checked by the image workflow at every build
(`build/verify-image.sh`): the image is started behind nginx under `/portainer/`, through the HTTP and
through the HTTPS port, and must serve the page, its script and the API, scope the session cookie to
the sub-path once the public URL is set, and name the MCP addresses under it. For WebSocket the check
only shows that a request with the upgrade headers reaches Portainer; it does not open a console.
