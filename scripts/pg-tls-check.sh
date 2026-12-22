#!/usr/bin/env bash
# Checks Postgres TLS with client-certificate auth (#228): starts a throwaway
# Postgres that accepts only `hostssl ... cert` logins for roles without
# passwords, runs the real `stig-viewer-backend migrate` against it with
# sslmode=verify-full and per-role client certificates, then the `pg_tls`
# integration tests. It then restricts the server to ssl_groups=secp384r1 and
# connects again (#233). Never touches the dev stack. Prints PASS/FAIL lines and
# exits non-zero on any failure.
#
#   ENGINE (podman)  CRYPTO (non-fips|fips)  SVW_PGTLS_PORT (25432)
#   SVW_KEEP=1 (leave the container and temp directory for debugging)
#
# Every key and certificate is generated per run with openssl in a private
# temporary directory; nothing is committed and no password is used anywhere.
# The single-quoted bodies expand in the child shell or in psql.
# shellcheck disable=SC2016
set -euo pipefail
umask 077

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ENGINE="${ENGINE:-podman}"
CRYPTO="${CRYPTO:-non-fips}"
PORT="${SVW_PGTLS_PORT:-25432}"

die() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "== $*"; }

# --- guards (fail closed) ---------------------------------------------------
case "$ENGINE" in
  podman) ;;
  *) die "ENGINE must be podman (got '$ENGINE')" ;;
esac
case "$CRYPTO" in
  non-fips) features=() ;;
  fips) features=(--no-default-features --features fips) ;;
  *) die "CRYPTO must be non-fips or fips (got '$CRYPTO')" ;;
esac
case "$PORT" in
  ''|*[!0-9]*) die "bad port '$PORT'" ;;
  *) ;;
esac
PORT=$((10#$PORT))
if [[ "$PORT" -lt 1024 ]] || [[ "$PORT" -gt 65534 ]]; then die "port $PORT out of range"; fi
case "$PORT" in
  5173|8080|8081|5432|5433) die "refusing default dev port $PORT" ;;
  *) ;;
esac
if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then die "port $PORT is already listening"; fi
command -v openssl >/dev/null || die "openssl is required"

PREFIX=svw-pgtls
PG="$PREFIX-pg"
case "$PG" in
  "$PREFIX"-*) ;;
  *) die "resource name '$PG' must start with $PREFIX-" ;;
esac
if [[ -n "$($ENGINE ps -a --format '{{.Names}}' | grep "^$PREFIX-" || true)" ]]; then
  die "$PREFIX-* containers already exist; remove them first"
fi

dir=$(mktemp -d)
cleanup() {
  local rc=$?
  set +e
  if [[ "$rc" -ne 0 ]]; then
    $ENGINE logs --tail 40 "$PG" >&2 2>&1
  fi
  if [[ "${SVW_KEEP:-}" != 1 ]]; then
    $ENGINE rm -f "$PG" >/dev/null 2>&1
    rm -rf "$dir"
  else
    echo "SVW_KEEP=1: leaving $PG and $dir in place"
  fi
  exit "$rc"
}
trap cleanup EXIT

failures=0
check() { # description, command...
  local d="$1"; shift
  if "$@"; then note "PASS $d"; else note "FAIL $d"; failures=$((failures + 1)); fi
}

compose_image() {
  local service="$1"
  awk -v svc="  $service:" '$0 == svc {f=1; next} f && /^  [a-z]/ {f=0} f && $1 == "image:" {print $2; exit}' \
    "$repo/docker-compose.yml"
}
PG_IMAGE=$(compose_image postgres)
[[ -n "$PG_IMAGE" ]] || die "postgres image not found in docker-compose.yml"

# --- certificates (generated, never committed) -------------------------------
note "generating certificates in a private temporary directory"
cd "$dir"
new_ca() { # name
  local name="$1"
  openssl ecparam -name secp384r1 -genkey -noout -out "$name.key.sec1" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$name.key.sec1" -out "$name.key" 2>/dev/null
  openssl req -x509 -new -key "$name.key" -sha384 -days 2 -subj "/CN=svw-pgtls $name" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
    -out "$name.crt" 2>/dev/null
}
new_leaf() { # name, subject CN, signing CA, extra ext file content
  local name="$1" cn="$2" ca="$3" ext="$4"
  openssl ecparam -name secp384r1 -genkey -noout -out "$name.key.sec1" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$name.key.sec1" -out "$name.key" 2>/dev/null
  openssl req -new -key "$name.key" -subj "/CN=$cn" -out "$name.csr" 2>/dev/null
  printf '%s\n' "$ext" >"$name.ext"
  openssl x509 -req -in "$name.csr" -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial \
    -sha384 -days 2 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
  rm -f "$name.key.sec1" "$name.csr" "$name.ext"
}
new_ca ca
new_ca other-ca
client_ext='extendedKeyUsage=clientAuth'
new_leaf server localhost ca $'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth'
new_leaf stig_owner stig_owner ca "$client_ext"
new_leaf stig_app stig_app ca "$client_ext"
new_leaf other stig_app other-ca "$client_ext"
rm -f ./*.key.sec1 ./*.srl

# --- server ------------------------------------------------------------------
# The container is created first, the server files are copied in, and the
# server starts with ssl on and a pg_hba.conf of `hostssl ... cert` /
# `hostnossl ... reject` from its first accept, so the published loopback port
# is never reachable without a client certificate. initdb's own trust rule is
# used only by the entrypoint's temporary socket-only server and is then
# ignored (hba_file). No role has a password.
note "starting $PG ($PG_IMAGE)"
mkdir "$dir/srv"
cp "$dir/server.crt" "$dir/server.key" "$dir/ca.crt" "$dir/srv/"
cat >"$dir/srv/pg_hba.conf" <<'EOF'
local all postgres trust
hostssl all all all cert
hostnossl all all all reject
EOF
$ENGINE create --name "$PG" -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=stig_viewer \
  -p "127.0.0.1:$PORT:5432" --entrypoint sh "$PG_IMAGE" -c '
    chown -R postgres /tmp/svw-tls && chmod 700 /tmp/svw-tls && chmod 600 /tmp/svw-tls/*
    exec docker-entrypoint.sh postgres \
      -c hba_file=/tmp/svw-tls/pg_hba.conf -c ssl=on \
      -c ssl_cert_file=/tmp/svw-tls/server.crt -c ssl_key_file=/tmp/svw-tls/server.key \
      -c ssl_ca_file=/tmp/svw-tls/ca.crt -c ssl_min_protocol_version=TLSv1.3 \
      -c log_connections=on' >/dev/null
$ENGINE cp "$dir/srv" "$PG:/tmp/svw-tls"
$ENGINE start "$PG" >/dev/null
psql_root() { $ENGINE exec -i "$PG" psql -U postgres -v ON_ERROR_STOP=1 -qAt "$@"; }
for _ in $(seq 1 60); do
  if $ENGINE exec "$PG" pg_isready -U postgres -d stig_viewer >/dev/null 2>&1 &&
     psql_root -d stig_viewer -c 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
psql_root -d stig_viewer -c 'SELECT 1' >/dev/null || die "postgres did not become ready"

# Role setup over the in-container socket. No passwords: SCRAM is impossible,
# only certificate auth can succeed.
psql_root -d stig_viewer >/dev/null <<'SQL'
CREATE ROLE stig_owner LOGIN NOSUPERUSER;
CREATE ROLE stig_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER DATABASE stig_viewer OWNER TO stig_owner;
REVOKE ALL ON DATABASE stig_viewer FROM PUBLIC;
GRANT CONNECT ON DATABASE stig_viewer TO stig_app;
SQL
check "postgres started with ssl on" test "$(psql_root -d stig_viewer -c 'SHOW ssl')" = on

# INFO only (the image's OpenSSL decides): the group the server negotiates
# with an OpenSSL client offering the hybrid. This is not the backend's offer.
if group=$($ENGINE exec "$PG" sh -c \
    'openssl s_client -starttls postgres -connect 127.0.0.1:5432 -groups X25519MLKEM768:secp384r1 </dev/null 2>&1' |
    grep -i 'negotiated tls1.3 group\|server temp key'); then
  note "INFO server key exchange with an OpenSSL client: ${group//$'\n'/; }"
else
  note "INFO server key exchange not reported (no openssl client in the image)"
fi

# --- backend -----------------------------------------------------------------
note "building the backend ($CRYPTO)"
(cd "$repo/backend" && cargo build --locked ${features[@]+"${features[@]}"})
bin="$repo/backend/target/debug/stig-viewer-backend"
[[ -x "$bin" ]] || die "backend binary not found at $bin"

# On macOS the FIPS module is a dylib without an rpath in the binary (cargo
# sets the path for tests only); Linux links it statically.
if [[ "$CRYPTO" == fips && "$(uname -s)" == Darwin ]]; then
  fips_lib=$(find "$repo/backend/target/debug/build" -name 'libaws_lc_fips_*_crypto.dylib' -exec ls -t {} + | head -1)
  if [[ -n "$fips_lib" ]]; then
    DYLD_LIBRARY_PATH=$(dirname "$fips_lib")
    export DYLD_LIBRARY_PATH
  fi
fi

url() { # role
  echo "postgres://$1@localhost:$PORT/stig_viewer?sslmode=verify-full&sslrootcert=$dir/ca.crt&sslcert=$dir/$1.crt&sslkey=$dir/$1.key"
}
note "running migrate over TLS with client certificates (no password anywhere)"
rc=0
(unset PGPASSWORD  # macOS SIP strips DYLD_* through /usr/bin/env, so no env(1) here
  cd "$repo/backend" && DATA_DIR="$dir/data" \
  DATABASE_URL="$(url stig_app)" DATABASE_MIGRATION_URL="$(url stig_owner)" \
  "$bin" migrate) || rc=$?
check "migrate exits 0" test "$rc" -eq 0

note "running the pg_tls integration tests"
rc=0
(cd "$repo/backend" && STIG_PG_TLS_REQUIRED=1 STIG_PG_TLS_TEST_DIR="$dir" STIG_PG_TLS_TEST_PORT="$PORT" \
  cargo test --locked ${features[@]+"${features[@]}"} pg_tls -- --nocapture) \
  2>&1 | tee "$dir/pg_tls.out" || rc=${PIPESTATUS[0]}
check "pg_tls tests pass" test "$rc" -eq 0
# A run that skipped or filtered tests must not pass: expect all four.
ran=$(grep -c '^test db::tests::pg_tls::.* ok$' "$dir/pg_tls.out" || true)
check "all 4 pg_tls tests ran (saw $ran)" test "$ran" -ge 4

# --- non-vacuity: the server really authenticated by certificate -------------
logs=$($ENGINE logs "$PG" 2>&1)
check "server log: stig_owner authenticated by certificate" \
  grep -q 'identity="CN=stig_owner" method=cert' <<<"$logs"
check "server log: stig_app authenticated by certificate" \
  grep -q 'identity="CN=stig_app" method=cert' <<<"$logs"
check "server log: no password authentication" \
  bash -c '! grep -q "method=scram" <<<"$1"' _ "$logs"

# --- P-384-only server (#233) ------------------------------------------------
note "restricting the server to ssl_groups=secp384r1"
psql_root -d stig_viewer -c "ALTER SYSTEM SET ssl_groups = 'secp384r1'" >/dev/null
psql_root -d stig_viewer -c 'SELECT pg_reload_conf()' >/dev/null
groups=
for _ in $(seq 1 30); do
  groups=$(psql_root -d stig_viewer -c 'SHOW ssl_groups')
  [[ "$groups" == secp384r1 ]] && break
  sleep 1
done
check "server reloaded ssl_groups (now '$groups')" test "$groups" = secp384r1

# Non-vacuity: an OpenSSL client offering only P-256 must fail and one offering
# only P-384 must succeed. Use the image's openssl, else the host's.
if $ENGINE exec "$PG" sh -c 'command -v openssl' >/dev/null 2>&1; then
  s_client() { # group
    local group="$1"
    $ENGINE exec "$PG" sh -c \
      'openssl s_client -starttls postgres -connect 127.0.0.1:5432 -tls1_3 -groups "$1" </dev/null 2>&1' \
      _ "$group"
  }
else
  s_client() { # group
    local group="$1"
    openssl s_client -starttls postgres -connect "127.0.0.1:$PORT" -tls1_3 -groups "$group" </dev/null 2>&1
  }
fi
# A completed TLS 1.3 handshake prints the negotiated cipher.
handshakes() { # group
  local group="$1" out
  out=$(s_client "$group" || true)
  grep -q '^New, TLSv1.3, Cipher is TLS_' <<<"$out"
}
refuses() { # group; only a TLS handshake failure alert counts
  local group="$1" out
  out=$(s_client "$group" || true)
  grep -qi 'alert handshake failure' <<<"$out"
}
check "openssl client offering only P-384 connects" handshakes secp384r1
check "openssl client offering only P-256 is refused" refuses prime256v1

rc=0
(cd "$repo/backend" && STIG_PG_TLS_REQUIRED=1 STIG_PG_TLS_TEST_DIR="$dir" STIG_PG_TLS_TEST_PORT="$PORT" \
  cargo test --locked ${features[@]+"${features[@]}"} pg_tls_connects_with_client_certificate -- --nocapture) \
  2>&1 | tee "$dir/pg_tls_p384.out" || rc=${PIPESTATUS[0]}
check "backend connects to a P-384-only server" test "$rc" -eq 0
ran=$(grep -c '^test db::tests::pg_tls::pg_tls_connects_with_client_certificate.* ok$' "$dir/pg_tls_p384.out" || true)
check "the P-384-only connection test ran (saw $ran)" test "$ran" -eq 1

if [[ "$failures" -ne 0 ]]; then
  note "FAIL: $failures check(s) failed"
  exit 1
fi
note "PASS: all checks ($CRYPTO)"
