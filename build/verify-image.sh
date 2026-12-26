#!/usr/bin/env bash
# Starts a built Portainer image and checks that it serves: over HTTP, over HTTP/2 on 9443, and under
# a sub-path behind nginx. The image workflow runs it before anything is published.
#
#   build/verify-image.sh <image> [expected API version] [expected image tag]
#
# FORK_CHECKS=0 skips what only an image of this fork has (labels, licence files, the image tag in the
# build information, the public URL and the MCP sign-in), so that the script can be tried on an
# official image.
#
# Everything it starts is named portainer-verify-* (or after NAME) and listens on 127.0.0.1 only; the Docker socket is
# not mounted. No secret is printed: the administrator's password is random and stays in a variable.
set -euo pipefail
# A caller's grep settings (colours, line numbers) would end up in what is compared
unset GREP_OPTIONS GREP_COLOR GREP_COLORS

IMAGE=${1:?usage: verify-image.sh <image> [expected API version] [expected image tag]}
EXPECT_API_VERSION=${2:-}
EXPECT_IMAGE_TAG=${3:-}
FORK_CHECKS=${FORK_CHECKS:-1}

# nginx:stable-alpine, pinned
NGINX_IMAGE=${NGINX_IMAGE:-nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce}
HTTP_PORT=${HTTP_PORT:-19500}
HTTPS_PORT=${HTTPS_PORT:-19501}
GATEWAY_PORT=${GATEWAY_PORT:-19502}

NAME=${NAME:-portainer-verify}
NETWORK=$NAME-net
DIRECT=http://127.0.0.1:$HTTP_PORT
GATEWAY=http://127.0.0.1:$GATEWAY_PORT
WORK=$(mktemp -d)
FAILED=0

cleanup() {
  docker rm -f "$NAME-server" "$NAME-nginx" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker volume rm "$NAME-data" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
cleanup
WORK=$(mktemp -d)

check() { # description, command...
  local what=$1
  shift
  if "$@" >"$WORK/check.out" 2>&1; then
    echo "PASS  $what"
  else
    echo "FAIL  $what"
    sed 's/^/        /' "$WORK/check.out" | head -5
    FAILED=$((FAILED + 1))
  fi
}

equals() { # actual, expected
  [ "$1" = "$2" ] || {
    echo "got \"$1\", expected \"$2\""
    return 1
  }
}

contains() { # haystack, needle
  case "$1" in
  *"$2"*) return 0 ;;
  esac
  echo "\"$2\" not found in: $(printf '%s' "$1" | head -c 300)"
  return 1
}

label() { docker image inspect "$IMAGE" --format "{{ index .Config.Labels \"$1\" }}"; }

echo "# image $IMAGE ($(docker image inspect "$IMAGE" --format '{{.Os}}/{{.Architecture}}'))"

# --- what the image says about itself ----------------------------------------------------------------
if [ "$FORK_CHECKS" = 1 ]; then
  check "label: the source is the fork" equals "$(label org.opencontainers.image.source)" "https://github.com/htcom-code/portainer"
  check "label: the description says it is a modified version" contains "$(label org.opencontainers.image.description)" "modified version of Portainer"
  check "label: the vendor is not Portainer.io" equals "$(label org.opencontainers.image.vendor)" "htcom-code"
  check "label: the extension publisher is the fork" equals "$(label com.docker.extension.publisher-url)" "https://github.com/htcom-code/portainer"
  check "label: the extension's links do not lead to Portainer.io" sh -c "! docker image inspect '$IMAGE' --format '{{ index .Config.Labels \"com.docker.extension.additional-urls\" }}' | grep -q -i -E 'portainer\\.io|slack\\.com'"
  check "label: licence" equals "$(label org.opencontainers.image.licenses)" "Zlib"
  if [ -n "$EXPECT_IMAGE_TAG" ]; then
    check "label: version" equals "$(label org.opencontainers.image.version)" "$EXPECT_IMAGE_TAG"
  fi

  docker create --name "$NAME-server" "$IMAGE" >/dev/null
  for file in LICENSE ATTRIBUTIONS.md; do
    check "the image holds /licenses/$file" sh -c "docker cp '$NAME-server:/licenses/$file' - | tar -tf - | grep -qx '$file'"
  done
  docker rm "$NAME-server" >/dev/null
fi

# --- the server -------------------------------------------------------------------------------------
docker network create "$NETWORK" >/dev/null
docker volume create "$NAME-data" >/dev/null
docker run -d --name "$NAME-server" --network "$NETWORK" \
  -p "127.0.0.1:$HTTP_PORT:9000" -p "127.0.0.1:$HTTPS_PORT:9443" \
  -v "$NAME-data:/data" "$IMAGE" --no-setup-token >/dev/null

for _ in $(seq 1 60); do
  curl -fs "$DIRECT/api/system/status" >/dev/null 2>&1 && break
  sleep 1
done

STATUS=$(curl -s "$DIRECT/api/system/status" || true)
check "HTTP: /api/system/status answers" contains "$STATUS" '"Version"'
if [ -n "$EXPECT_API_VERSION" ]; then
  check "the API version is $EXPECT_API_VERSION" equals "$(printf '%s' "$STATUS" | jq -r .Version)" "$EXPECT_API_VERSION"
fi

HTTPS=$(curl -sk --http2 -o /dev/null -w '%{http_code} HTTP/%{http_version}' "https://127.0.0.1:$HTTPS_PORT/api/system/status" || true)
if [ "$FORK_CHECKS" = 1 ]; then
  check "HTTPS on 9443: /api/system/status answers over HTTP/2" equals "$HTTPS" "200 HTTP/2"
else
  # official 2.45.6 does not offer HTTP/2
  check "HTTPS on 9443: /api/system/status answers" contains "$HTTPS" "200 HTTP/"
fi

# The front end is the production build: a page that loads scripts which are in the image
INDEX=$(curl -s "$DIRECT/")
SCRIPT=$(printf '%s' "$INDEX" | grep -o 'src="[^"]*\.js"' | head -1 | sed 's/^src="//; s/"$//')
check "the front end is served: the page names a script" test -n "$SCRIPT"
check "the script of the page is in the image" equals "$(curl -s -o /dev/null -w '%{http_code}' "$DIRECT/${SCRIPT#/}")" "200"

# An administrator, for the checks that need a session
PW=$(openssl rand -hex 16)
curl -s -o /dev/null -X POST "$DIRECT/api/users/admin/init" -H 'Content-Type: application/json' \
  --data "$(jq -cn --arg pw "$PW" '{Username:"admin", Password:$pw}')"
JWT=$(curl -s -X POST "$DIRECT/api/auth" -H 'Content-Type: application/json' \
  --data "$(jq -cn --arg pw "$PW" '{Username:"admin", Password:$pw}')" | jq -r '.jwt // empty')
check "an administrator can be created and can log in" test -n "$JWT"

if [ "$FORK_CHECKS" = 1 ] && [ -n "$EXPECT_IMAGE_TAG" ]; then
  check "the build information names the fork's version ($EXPECT_IMAGE_TAG)" equals \
    "$(curl -s -H "Authorization: Bearer $JWT" "$DIRECT/api/system/version" | jq -r .Build.ImageTag)" "$EXPECT_IMAGE_TAG"
fi

# --- under a sub-path behind nginx ------------------------------------------------------------------
# The case the migration guide describes: nginx maps one sub-path to the container port.
cat >"$WORK/nginx.conf" <<EOF
events {}
http {
  map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
  }
  server {
    listen 80;
    location = /portainer { return 301 /portainer/; }
    location /portainer/ {
      proxy_pass http://$NAME-server:9000/;
      proxy_http_version 1.1;
      proxy_set_header Host              \$http_host;
      proxy_set_header X-Forwarded-Proto \$scheme;
      proxy_set_header X-Forwarded-For   \$remote_addr;
      proxy_set_header Upgrade    \$http_upgrade;
      proxy_set_header Connection \$connection_upgrade;
    }
    # The same through the container's HTTPS port, whose certificate is self-signed
    location = /portainer-tls { return 301 /portainer-tls/; }
    location /portainer-tls/ {
      proxy_pass https://$NAME-server:9443/;
      proxy_ssl_verify off;
      proxy_http_version 1.1;
      proxy_set_header Host              \$http_host;
      proxy_set_header X-Forwarded-Proto \$scheme;
      proxy_set_header X-Forwarded-For   \$remote_addr;
      proxy_set_header Upgrade    \$http_upgrade;
      proxy_set_header Connection \$connection_upgrade;
    }
    # Another application owns the rest of the host
    location / { default_type text/html; return 200 "<html>another application</html>"; }
  }
}
EOF
chmod 644 "$WORK/nginx.conf"
docker run -d --name "$NAME-nginx" --network "$NETWORK" -p "127.0.0.1:$GATEWAY_PORT:80" \
  -v "$WORK/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX_IMAGE" >/dev/null

for _ in $(seq 1 30); do
  curl -fs "$GATEWAY/portainer/api/system/status" >/dev/null 2>&1 && break
  sleep 1
done

check "sub-path: /portainer/api/system/status answers" contains "$(curl -s "$GATEWAY/portainer/api/system/status")" '"Version"'
check "sub-path: the page is served" contains "$(curl -s "$GATEWAY/portainer/")" "$SCRIPT"
check "sub-path: the script of the page is served" equals "$(curl -s -o /dev/null -w '%{http_code}' "$GATEWAY/portainer/${SCRIPT#/}")" "200"
check "sub-path to the HTTPS port: /portainer-tls/api/system/status answers" contains "$(curl -s "$GATEWAY/portainer-tls/api/system/status")" '"Version"'
check "sub-path to the HTTPS port: the script of the page is served" equals "$(curl -s -o /dev/null -w '%{http_code}' "$GATEWAY/portainer-tls/${SCRIPT#/}")" "200"
check "sub-path: the rest of the host is not Portainer" contains "$(curl -s "$GATEWAY/")" "another application"

# A request with the upgrade headers must reach Portainer through nginx. Without a session it is
# Portainer that refuses it, with its own JSON, and not nginx. This shows that nginx passes the
# request on; it does not open a WebSocket connection, which needs a session and an environment.
WS=$(curl -s -o "$WORK/ws.out" -w '%{http_code}' --max-time 10 \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  "$GATEWAY/portainer/api/websocket/exec?endpointId=1&id=x" || true)
check "sub-path: a request with the WebSocket upgrade headers reaches Portainer (refused there without a session)" sh -c "[ '$WS' = 401 ] || [ '$WS' = 403 ] && grep -q message '$WORK/ws.out'"

if [ "$FORK_CHECKS" = 1 ]; then
  # The public URL scopes the session cookie to the sub-path for requests that came through it
  SAVED=$(curl -s -o /dev/null -w '%{http_code}' -X PUT "$DIRECT/api/settings" -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
    --data "$(jq -cn --arg url "$GATEWAY/portainer" '{PublicURL:$url}')")
  check "the public URL can be set to the sub-path" equals "$SAVED" "200"

  sleep 1.1
  COOKIE=$(curl -s -D - -o /dev/null -X POST "$GATEWAY/portainer/api/auth" -H 'Content-Type: application/json' -H "Origin: $GATEWAY" \
    --data "$(jq -cn --arg pw "$PW" '{Username:"admin", Password:$pw}')" | grep -i '^set-cookie: portainer_api_key=' | sed -E 's/(portainer_api_key=)[^;]+/\1MASKED/' | tr -d '\r')
  check "sub-path: the session cookie of a login through nginx is scoped to /portainer" contains "$COOKIE" "Path=/portainer;"

  # The MCP endpoint and its sign-in, under the sub-path
  curl -s -o /dev/null -X PUT "$DIRECT/api/settings" -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
    --data '{"EnableMCPServer":true,"MCPSettings":{"OAuth":{"Enabled":true}}}'
  check "sub-path: the MCP endpoint answers 401 and names its metadata under the public URL" contains \
    "$(curl -s -D - -o /dev/null -X POST "$GATEWAY/portainer/api/mcp" | tr -d '\r' | grep -i '^www-authenticate:')" \
    "resource_metadata=\"$GATEWAY/portainer/api/mcp/.well-known/oauth-protected-resource\""
  check "sub-path: the authorization server metadata names the issuer under the public URL" equals \
    "$(curl -s "$GATEWAY/portainer/api/oauth/.well-known/openid-configuration" | jq -r .issuer)" "$GATEWAY/portainer/api/oauth"
fi

# Nothing above may have made the server log an error
ERRORS=$(docker logs "$NAME-server" 2>&1 | grep -c -E 'ERR|FTL|"level":"(error|fatal)"' || true)
check "the server logged no error" equals "$ERRORS" "0"

if [ "$FAILED" -gt 0 ]; then
  echo "# $FAILED check(s) failed"
  docker logs "$NAME-server" 2>&1 | tail -20
  exit 1
fi

echo "# all checks passed"
