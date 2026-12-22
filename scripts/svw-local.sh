#!/usr/bin/env bash
# Local production-topology deployment of stig-viewer-web in podman.
#
#   browser -> Caddy (TLS, https://localhost:28443 app, :28444 Keycloak)
#           -> svw-local-app (production image, read-only, uid 1001, /data volume)
#           -> svw-local-pg (Postgres 18, hostssl cert only, no passwords)
#   svw-local-migrate (one-shot, owner role cert) runs before the server.
#
# Usage:  scripts/svw-local.sh up | down | status | admin
#   up      build the image from $REF, start everything, log in once as the
#           generated test user and make it an admin
#   admin   re-grant admin to the test user (e.g. after it was changed)
#   down    remove every svw-local-* container, secret, volume and $STATE
#
#   CRYPTO=non-fips|fips   SKIP_BUILD=1 (reuse svw-local:<crypto>)   REF=main
#   SVW_LOCAL_STATE (default ${XDG_STATE_HOME:-~/.local/state}/svw-local)
#
# Every credential, key and certificate is generated per run into $STATE
# (mode 700, outside the repository); credentials.txt there holds the login and
# caddy-root.crt the CA to trust for https://localhost:28443. Ports 28443/28444
# are bound to 127.0.0.1 only. Never touches the dev stack.
# shellcheck disable=SC2016
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
STATE="${SVW_LOCAL_STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/svw-local}"
MARKER=.svw-local-state
CRYPTO="${CRYPTO:-non-fips}"
REF="${REF:-main}"
APP_PORT=28443
KC_PORT=28444
P=svw-local
NET=$P-net
PG=$P-pg
KC=$P-kc
APP=$P-app
CADDY=$P-caddy
IMAGE=$P:$CRYPTO
CADDY_IMAGE="${CADDY_IMAGE:-docker.io/library/caddy:2.10-alpine}"

die() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "== $*"; }

case "$CRYPTO" in non-fips|fips) ;; *) die "CRYPTO must be non-fips or fips" ;; esac
for n in "$NET" "$PG" "$KC" "$APP" "$CADDY"; do
  case "$n" in stig-viewer-web*|web-layout-redesign*) die "refusing dev-stack name $n" ;; *) ;; esac
done

# $STATE is deleted recursively, so only accept a directory this script made
# (it holds the marker file), an empty one, or one that does not exist yet.
check_state() {
  case "$STATE" in
    /*) ;;
    *) die "SVW_LOCAL_STATE must be an absolute path" ;;
  esac
  case "$STATE" in "$REPO"|"$REPO"/*) die "SVW_LOCAL_STATE must be outside the repository" ;; *) ;; esac
  [[ -e "$STATE" || -L "$STATE" ]] || return 0
  [[ -d "$STATE" && ! -L "$STATE" ]] || die "$STATE is not a plain directory"
  [[ -f "$STATE/$MARKER" || -z "$(ls -A "$STATE")" ]] ||
    die "$STATE was not created by this script (no $MARKER file); refusing to delete it"
}

down() {
  check_state
  podman rm -f "$CADDY" "$APP" "$P-migrate" "$KC" "$PG" >/dev/null 2>&1 || true
  for s in $(podman secret ls --format '{{.Name}}' | grep "^$P-" || true); do podman secret rm "$s" >/dev/null; done
  podman volume rm -f "$P-data" "$P-caddy" >/dev/null 2>&1 || true
  podman network rm -f "$NET" >/dev/null 2>&1 || true
  rm -rf "$STATE"
  note "removed $P-* resources"
}

status() {
  podman ps -a --filter "name=^$P-" --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'
}

compose_image() {
  local service=$1
  git -C "$REPO" show "$REF:docker-compose.yml" |
    awk -v svc="  $service:" '$0 == svc {f=1; next} f && /^  [a-z]/ {f=0} f && $1 == "image:" {print $2; exit}'
}

up() {
  check_state
  if [[ -n "$(podman ps -a --format '{{.Names}}' | grep "^$P-" || true)" ]]; then
    die "$P-* containers exist; run '$0 down' first"
  fi
  for port in $APP_PORT $KC_PORT; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then die "port $port already in use"; fi
  done
  command -v openssl >/dev/null || die "openssl required"
  command -v python3 >/dev/null || die "python3 required"

  PG_IMAGE=$(compose_image postgres); KC_IMAGE=$(compose_image keycloak)
  [[ -n "$PG_IMAGE" && -n "$KC_IMAGE" ]] || die "could not read images from docker-compose.yml"

  # --- image, built from a clean export of $REF ------------------------------
  if [[ "${SKIP_BUILD:-}" != 1 ]]; then
    ctx=$(mktemp -d "${TMPDIR:-/tmp}/svw-local-ctx.XXXXXX")
    git -C "$REPO" archive "$REF" | tar -x -C "$ctx"
    note "building $IMAGE from $REF ($(git -C "$REPO" rev-parse --short "$REF"))"
    podman build --format docker --build-arg "CRYPTO=$CRYPTO" -t "$IMAGE" -f "$ctx/Containerfile" "$ctx"
    rm -rf "$ctx"
  fi
  podman image exists "$IMAGE" || die "image $IMAGE missing"

  # --- state: certs, realm, credentials --------------------------------------
  rm -rf "$STATE"; mkdir -p "$STATE"; chmod 700 "$STATE"; cd "$STATE"
  : >"$MARKER"
  note "generating certificates and credentials in $STATE"
  key() {
    local name=$1
    openssl ecparam -name secp384r1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out "$name.key" 2>/dev/null
  }
  key ca
  openssl req -x509 -new -key ca.key -sha384 -days 7 -subj "/CN=svw-local db CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -out ca.crt 2>/dev/null
  leaf() {
    local name=$1 cn=$2 ext=$3
    key "$name"
    openssl req -new -key "$name.key" -subj "/CN=$cn" -out "$name.csr" 2>/dev/null
    printf '%s\n' "$ext" >"$name.ext"
    openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -sha384 -days 7 \
      -extfile "$name.ext" -out "$name.crt" 2>/dev/null
    rm -f "$name.csr" "$name.ext"
  }
  leaf server "$PG" $'subjectAltName=DNS:'"$PG"$'\nextendedKeyUsage=serverAuth'
  leaf stig_owner stig_owner 'extendedKeyUsage=clientAuth'
  leaf stig_app stig_app 'extendedKeyUsage=clientAuth'
  rm -f ./*.srl
  chmod 600 ./*.key

  OIDC_CLIENT_SECRET=$(openssl rand -hex 24)
  TEST_USER=tester
  TEST_PW=$(openssl rand -base64 18 | tr -d '/+=')
  export OIDC_CLIENT_SECRET TEST_PW
  git -C "$REPO" show "$REF:dev/keycloak/stig-viewer-realm.json" >realm.src.json
  python3 -I - "$APP_PORT" "$TEST_USER" <<'PY'
import json, os, sys
port, user = sys.argv[1], sys.argv[2]
r = json.load(open("realm.src.json"))
origin = f"https://localhost:{port}"
def fix(v):
    if isinstance(v, str):
        for old in ("http://localhost:8080", "http://localhost:5173"):
            v = v.replace(old, origin)
        return v
    if isinstance(v, list): return [fix(x) for x in v]
    if isinstance(v, dict): return {k: fix(x) for k, x in v.items()}
    return v
for c in r.get("clients", []):
    if c.get("clientId") == "stig-viewer-app":
        c.update(fix({k: c[k] for k in c if k != "secret"}))
        c["secret"] = os.environ["OIDC_CLIENT_SECRET"]
template = dict(r["users"][0])
template.pop("id", None)
template.update(username=user, email=f"{user}@svw-local.test", firstName="Local", lastName="Tester",
                credentials=[{"type": "password", "value": os.environ["TEST_PW"], "temporary": False}])
r["users"] = [template]
json.dump(r, open("stig-viewer-realm.json", "w"))
PY
  rm -f realm.src.json; chmod 600 stig-viewer-realm.json
  umask 077
  printf 'App:      https://localhost:%s\nKeycloak: https://localhost:%s\nUser:     %s\nPassword: %s\n' \
    "$APP_PORT" "$KC_PORT" "$TEST_USER" "$TEST_PW" >credentials.txt
  unset TEST_PW

  # --- podman secrets (mounted for uid 1001, never on a command line) --------
  for f in ca.crt stig_owner.crt stig_owner.key stig_app.crt stig_app.key; do
    podman secret create "$P-${f//./-}" "$STATE/$f" >/dev/null
  done
  printf '%s' "$OIDC_CLIENT_SECRET" | podman secret create "$P-oidc-client-secret" - >/dev/null
  unset OIDC_CLIENT_SECRET

  podman network create "$NET" >/dev/null
  podman volume create "$P-data" >/dev/null
  podman volume create "$P-caddy" >/dev/null

  # --- Postgres: hostssl cert only, roles without passwords ------------------
  note "starting $PG"
  mkdir srv; cp server.crt server.key ca.crt srv/
  printf 'local all postgres trust\nhostssl all all all cert\nhostnossl all all all reject\n' >srv/pg_hba.conf
  podman create --name "$PG" --network "$NET" -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=stig_viewer \
    --entrypoint sh "$PG_IMAGE" -c '
      chown -R postgres /tmp/svw-tls && chmod 700 /tmp/svw-tls && chmod 600 /tmp/svw-tls/*
      exec docker-entrypoint.sh postgres \
        -c hba_file=/tmp/svw-tls/pg_hba.conf -c ssl=on \
        -c ssl_cert_file=/tmp/svw-tls/server.crt -c ssl_key_file=/tmp/svw-tls/server.key \
        -c ssl_ca_file=/tmp/svw-tls/ca.crt -c ssl_min_protocol_version=TLSv1.3 \
        -c ssl_groups=secp384r1 -c ssl_tls13_ciphers=TLS_AES_256_GCM_SHA384 \
        -c log_connections=on' >/dev/null
  podman cp srv "$PG:/tmp/svw-tls"; rm -rf srv
  podman start "$PG" >/dev/null
  for i in $(seq 1 60); do
    podman exec "$PG" psql -U postgres -d stig_viewer -qAtc 'SELECT 1' >/dev/null 2>&1 && break
    [[ $i -lt 60 ]] || die "Postgres not ready"; sleep 1
  done
  podman exec -i "$PG" psql -U postgres -d stig_viewer -v ON_ERROR_STOP=1 -q >/dev/null <<'SQL'
CREATE ROLE stig_owner LOGIN NOSUPERUSER;
CREATE ROLE stig_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER DATABASE stig_viewer OWNER TO stig_owner;
REVOKE ALL ON DATABASE stig_viewer FROM PUBLIC;
GRANT CONNECT ON DATABASE stig_viewer TO stig_app;
SQL

  # --- Keycloak behind Caddy --------------------------------------------------
  note "starting $KC"
  podman run -d --name "$KC" --network "$NET" \
    -e KC_HTTP_PORT=8081 -e KC_HTTP_ENABLED=true -e KC_HOSTNAME_STRICT=false -e KC_PROXY_HEADERS=xforwarded \
    -v "$STATE/stig-viewer-realm.json:/opt/keycloak/data/import/stig-viewer-realm.json:ro,Z" \
    "$KC_IMAGE" start-dev --import-realm >/dev/null

  # --- Caddy: TLS for app and Keycloak ---------------------------------------
  note "starting $CADDY"
  cat >Caddyfile <<EOF
{
	local_certs
	skip_install_trust
}
https://localhost:$APP_PORT {
	reverse_proxy $APP:8080 {
		request_buffers 32MB
	}
}
https://localhost:$KC_PORT {
	reverse_proxy $KC:8081
}
EOF
  podman run -d --name "$CADDY" --network "$NET" \
    -p "127.0.0.1:$APP_PORT:$APP_PORT" -p "127.0.0.1:$KC_PORT:$KC_PORT" \
    -v "$STATE/Caddyfile:/etc/caddy/Caddyfile:ro,Z" -v "$P-caddy:/data" "$CADDY_IMAGE" >/dev/null

  disc='exec 3<>/dev/tcp/localhost/8081 && printf "GET /realms/stig-viewer/.well-known/openid-configuration HTTP/1.1\r\nHost: localhost:8081\r\nConnection: close\r\n\r\n" >&3 && head -1 <&3 | grep -q "200 OK"'
  for i in $(seq 1 90); do
    podman exec "$KC" bash -c "$disc" >/dev/null 2>&1 && break
    [[ $i -lt 90 ]] || die "Keycloak not ready"; sleep 2
  done
  for i in $(seq 1 30); do
    podman cp "$CADDY:/data/caddy/pki/authorities/local/root.crt" "$STATE/caddy-root.crt" 2>/dev/null && break
    [[ $i -lt 30 ]] || die "Caddy root CA not found"; sleep 1
  done

  # --- app env (shared by migrate and server) --------------------------------
  db_url() { echo "postgres://$1@$PG:5432/stig_viewer?sslmode=verify-full&sslrootcert=/run/secrets/ca.crt&sslcert=/run/secrets/$1.crt&sslkey=/run/secrets/$1.key"; }
  sec() { echo "--secret=$P-${1//./-},type=mount,target=/run/secrets/$1,uid=1001,gid=0,mode=0400"; }
  hardening=(--read-only --read-only-tmpfs=false --cap-drop=ALL --security-opt no-new-privileges --network "$NET")
  fips=(); [[ "$CRYPTO" == fips ]] && fips=(-e STIG_REQUIRE_FIPS=1)

  note "running migrate as stig_owner over TLS"
  rc=0
  for _ in 1 2 3 4 5; do
    rc=0
    podman run --rm --name "$P-migrate" "${hardening[@]}" "${fips[@]+"${fips[@]}"}" \
      "$(sec ca.crt)" "$(sec stig_owner.crt)" "$(sec stig_owner.key)" "$(sec stig_app.crt)" "$(sec stig_app.key)" \
      -e "DATABASE_URL=$(db_url stig_app)" -e "DATABASE_MIGRATION_URL=$(db_url stig_owner)" \
      "$IMAGE" migrate || rc=$?
    [[ $rc -ne 75 ]] && break; sleep 3
  done
  [[ $rc -eq 0 ]] || die "migrate failed (exit $rc)"

  note "starting $APP (app role only)"
  podman run -d --name "$APP" "${hardening[@]}" "${fips[@]+"${fips[@]}"}" \
    "$(sec ca.crt)" "$(sec stig_app.crt)" "$(sec stig_app.key)" \
    --secret "$P-oidc-client-secret,type=env,target=OIDC_CLIENT_SECRET" \
    -e "DATABASE_URL=$(db_url stig_app)" \
    -e "OIDC_INTERNAL_URL=http://$KC:8081/realms/stig-viewer" \
    -e "OIDC_PUBLIC_URL=https://localhost:$KC_PORT" \
    -e OIDC_CLIENT_ID=stig-viewer-app \
    -e "OIDC_REDIRECT_URI=https://localhost:$APP_PORT/auth/callback" \
    -e "FRONTEND_URL=https://localhost:$APP_PORT" \
    -e STIG_TRUST_PROXY_HEADERS=true -e STIG_TRUSTED_PROXY_HOPS=1 \
    -e STIG_SYNC_ON_START=false -e STIG_SYNC_INTERVAL_HOURS=999999 \
    -v "$P-data:/data" "$IMAGE" >/dev/null

  for i in $(seq 1 60); do
    podman healthcheck run "$APP" >/dev/null 2>&1 && break
    if [[ "$(podman inspect -f '{{.State.Status}}' "$APP")" != running || $i -eq 60 ]]; then
      podman logs --tail 40 "$APP" >&2; die "app did not become healthy"
    fi
    sleep 2
  done
  code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$STATE/caddy-root.crt" "https://localhost:$APP_PORT/api/health")
  [[ "$code" == 200 ]] || die "health through Caddy returned $code"
  make_admin
  note "UP: https://localhost:$APP_PORT (credentials and Caddy root CA in $STATE)"
}

# The tester's users row is created on first login, so log in once through the
# proxy (svw-local-login.py), then set its role as the Postgres superuser over the
# in-container socket. There is no in-app bootstrap for the first admin.
make_admin() {
  note "logging in once as tester and granting admin"
  (cd "$STATE" && python3 -I "$HERE/svw-local-login.py") >/dev/null || die "tester login failed"
  local n
  n=$(podman exec "$PG" psql -U postgres -d stig_viewer -qAtc \
    "UPDATE users SET role = 'admin' WHERE provider = 'oidc' AND email = 'tester@svw-local.test' RETURNING id" | grep -c . || true)
  [[ "$n" == 1 ]] || die "expected 1 tester row, updated $n"
}

case "${1:-up}" in
  up) up ;;
  admin) make_admin ;;
  down) down ;;
  status) status ;;
  *) die "usage: $0 up|down|status|admin" ;;
esac
