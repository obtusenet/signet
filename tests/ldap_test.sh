#!/bin/bash
# Copyright (c) 2026 Obtuse Networking LLC
# SPDX-License-Identifier: MIT
#
# Signet against a real OpenLDAP, in Docker: search then bind, by name and by
# mail; groups from memberOf and from a group search; ldaps:// with ca_file,
# StartTLS, plain ldap:// with an anonymous search, and verify_cert: false;
# refreshes that follow the directory, keep the claims through an outage, and
# empty the groups of a removed entry; and local accounts that never reach the
# directory.  Signet runs on unix sockets; slapd listens on loopback ports.
# Not part of make test.
#
# Usage: tests/ldap_test.sh [path/to/signet]

set -uo pipefail

SIGNET="$(cd "$(dirname "${1:-build/signet}")" && pwd)/$(basename "${1:-build/signet}")"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${LDAP_TEST_IMAGE:-alpine:3.22}"
NAME="signet-ldap-test-$$"
if [[ ! -x "$SIGNET" ]]; then
    echo "$SIGNET not found; run make first" >&2
    exit 2
fi

DIR="$(mktemp -d)"
OUT="$DIR/out"
mkdir -p "$OUT" && chmod 777 "$OUT"
PIDS=()
cleanup() {
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
    done
    [[ -n "${KEEP_LOGS:-}" ]] && docker logs "$NAME" > "$KEEP_LOGS" 2>&1
    docker rm -f "$NAME" > /dev/null 2>&1
    rm -rf "$DIR"
}
trap cleanup EXIT

passed=0
failed=0
check() { # name want got
    if [[ "$3" == "$2" ]]; then
        echo "ok   - $1"
        passed=$((passed + 1))
    else
        echo "FAIL - $1: want '$2', got '$3'"
        failed=$((failed + 1))
    fi
}
contains() { # name needle haystack
    if [[ "$3" == *"$2"* ]]; then
        echo "ok   - $1"
        passed=$((passed + 1))
    else
        echo "FAIL - $1: '$2' not in '$3'"
        failed=$((failed + 1))
    fi
}
lacks() { # name needle haystack
    if [[ "$3" != *"$2"* ]]; then
        echo "ok   - $1"
        passed=$((passed + 1))
    else
        echo "FAIL - $1: '$2' is in it"
        failed=$((failed + 1))
    fi
}

echo "=== Signet against OpenLDAP ==="
docker run -d --name "$NAME" -p 127.0.0.1::389 -p 127.0.0.1::636 \
    -v "$ROOT/tests/ldap/slapd.conf:/etc/openldap/slapd-test.conf:ro" \
    -v "$ROOT/tests/ldap/data.ldif:/data.ldif:ro" \
    -v "$ROOT/tests/ldap/start.sh:/start.sh:ro" \
    -v "$OUT:/out" \
    "$IMAGE" /start.sh > /dev/null || { echo "docker run failed" >&2; exit 1; }
for _ in $(seq 120); do
    [[ -e "$OUT/ready" ]] && break
    sleep 0.5
done
if [[ ! -e "$OUT/ready" ]]; then
    docker logs "$NAME" 2>&1 | tail -20
    echo "slapd did not start" >&2
    exit 1
fi
PLAIN="$(docker port "$NAME" 389/tcp | head -1 | sed 's/.*://')"
TLS="$(docker port "$NAME" 636/tcp | head -1 | sed 's/.*://')"
CA="$OUT/cert.pem"
echo "slapd on 127.0.0.1:$PLAIN (ldap) and :$TLS (ldaps)"
ldapmodify() { docker exec -i "$NAME" ldapmodify -x -H ldap://127.0.0.1 -D cn=admin,dc=example,dc=com -w admin-pw > /dev/null; }

# start <name> <ldap yaml lines>: a signet on $DIR/<name>.sock with one local
# account, local@example.com, and the given ldap settings after the common ones.
start() {
    local dir="$DIR/$1"
    mkdir -p "$dir"
    cat > "$dir/config.yaml" <<YAML
listen: "$dir/signet.sock"
database_path: "$dir/sessions.db"
csv_path: "$dir/users.csv"
templates_dir: "$ROOT/web/templates"
static_dir: "$ROOT/web/static"
cookie_secret: "$(printf 'ldap-only-%.0s' 1 2 3 4 5)"
cookie_secure: false
log_syslog: false
mail:
  program: ""
ldap:
  enabled: true
  timeout_seconds: 2
  base_dn: "ou=people,dc=example,dc=com"
  hook_attributes: ["title"]
$2
YAML
    "$SIGNET" user-add -config "$dir/config.yaml" -password-stdin local@example.com \
        <<< "local-long-password" > /dev/null || { echo "user-add failed" >&2; exit 1; }
    "$SIGNET" serve -config "$dir/config.yaml" > "$dir/log" 2>&1 &
    PIDS+=("$!")
    for _ in $(seq 50); do
        [[ -S "$dir/signet.sock" ]] && return
        sleep 0.1
    done
    cat "$dir/log" >&2
    echo "signet $1 did not start" >&2
    exit 1
}

SOCK=""
use() { SOCK="$DIR/$1/signet.sock"; rm -f "$DIR/jar"; }
http() { curl --silent --show-error --max-time 15 --unix-socket "$SOCK" "$@"; }
login() {
    http -c "$DIR/jar" -H 'Accept: application/json' \
        --data-urlencode "email=$1" --data-urlencode "password=$2" http://localhost/login
}
status() {
    http -o /dev/null -w '%{http_code}' -H 'Accept: application/json' \
        --data-urlencode "email=$1" --data-urlencode "password=$2" http://localhost/login
}
session() { http -b "$DIR/jar" -D "$DIR/headers" "http://localhost/session${1:-}"; }

SERVICE='  bind_dn: "cn=signet,ou=services,dc=example,dc=com"
  bind_password: "service-pw"'

start memberof-ldaps "  servers: [\"ldaps://localhost:$TLS\"]
  ca_file: \"$CA\"
$SERVICE"
start search-starttls "  servers: [\"ldap://localhost:$PLAIN\"]
  start_tls: true
  ca_file: \"$CA\"
$SERVICE
  groups:
    source: search
    base_dn: \"ou=groups,dc=example,dc=com\""
start anonymous-plain "  servers: [\"ldap://127.0.0.1:$PLAIN\"]"
start no-verify "  servers: [\"ldaps://localhost:$TLS\"]
  verify_cert: false
$SERVICE"
start unknown-ca "  servers: [\"ldaps://localhost:$TLS\"]
$SERVICE"
start failover "  servers: [\"ldap://127.0.0.1:1\", \"ldaps://localhost:$TLS\"]
  ca_file: \"$CA\"
$SERVICE"

for inst in memberof-ldaps search-starttls anonymous-plain no-verify failover; do
    echo "--- $inst"
    use "$inst"
    contains "jdoe signs in by name" '"success":true' "$(login jdoe jdoe-pw)"
    s="$(session)"
    contains "the session is jdoe's" '"user":"jdoe"' "$s"
    contains "by LDAP" '"method":"ldap"' "$s"
    contains "with both groups" '"wiki-admins"' "$s"
    contains "and staff" '"staff"' "$s"
    contains "the entry's mail is the address" '"email":"jdoe@example.com"' "$s"
    contains "Remote-Email is set" "Remote-Email: jdoe@example.com" "$(cat "$DIR/headers")"
    contains "jdoe signs in by mail, in another case" '"success":true' "$(login JDoe@Example.com jdoe-pw)"
    contains "as the same account" '"user":"jdoe"' "$(session)"
    check "a wrong password is refused" 401 "$(status jdoe wrong-pw)"
    check "an unknown name is refused" 401 "$(status nobody jdoe-pw)"
    check "an injected filter finds nobody" 401 "$(status '*' jdoe-pw)"
    contains "a local account signs in" '"success":true' "$(login local@example.com local-long-password)"
    contains "with no groups" '"claims":{}' "$(session)"
done

echo "--- transport warnings and a certificate signet cannot check"
contains "plain ldap:// is warned of" "without TLS: passwords cross the network in clear" "$(cat "$DIR/anonymous-plain/log")"
lacks "ldaps:// is not" "without TLS" "$(cat "$DIR/memberof-ldaps/log")"
lacks "nor StartTLS" "without TLS" "$(cat "$DIR/search-starttls/log")"
contains "verify_cert: false is warned of" "verify_cert is false" "$(cat "$DIR/no-verify/log")"
use unknown-ca
check "an unknown CA fails closed" 503 "$(status jdoe jdoe-pw)"
contains "and says why" "certificate" "$(cat "$DIR/unknown-ca/log")"

echo "--- refresh"
use memberof-ldaps
login jdoe jdoe-pw > /dev/null
ldapmodify <<'LDIF'
dn: cn=staff,ou=groups,dc=example,dc=com
changetype: modify
delete: member
member: uid=jdoe,ou=people,dc=example,dc=com
LDIF
contains "before a refresh the groups are the sign-in's" '"staff"' "$(session)"
s="$(session '?claims=refresh')"
contains "a refresh reads them again" '"claims":{"groups":["wiki-admins"]}' "$s"
contains "and says so" '"claims_refreshed":true' "$s"

docker pause "$NAME" > /dev/null
s="$(session '?claims=refresh')"
docker unpause "$NAME" > /dev/null
contains "during an outage the session stays" '"valid":true' "$s"
contains "with the claims it had" '"claims":{"groups":["wiki-admins"]}' "$s"
contains "not refreshed" '"claims_refreshed":false' "$s"
contains "and the outage is logged" "keeping the claims it has" "$(cat "$DIR/memberof-ldaps/log")"

docker exec "$NAME" ldapdelete -x -H ldap://127.0.0.1 -D cn=admin,dc=example,dc=com -w admin-pw \
    uid=jdoe,ou=people,dc=example,dc=com
s="$(session '?claims=refresh')"
contains "a removed entry keeps its session" '"valid":true' "$s"
contains "with no groups" '"claims":{"groups":[]}' "$s"
check "and cannot sign in again" 401 "$(status jdoe jdoe-pw)"

contains "jane signs in" '"success":true' "$(login jane jane-pw)"
contains "session-revoke takes the entry's name" "sessions of jane" \
    "$("$SIGNET" session-revoke -config "$DIR/memberof-ldaps/config.yaml" jane)"
contains "and the session is gone" '"valid":false' "$(session)"

echo "--- what slapd saw"
logs="$(docker logs "$NAME" 2>&1)"
lacks "local accounts never reached it" "local@example.com" "$logs"
contains "the search account bound" 'dn="cn=signet,ou=services,dc=example,dc=com"' "$logs"
contains "the filter was escaped" '(uid=\2A)' "$logs"
contains "StartTLS was used" "STARTTLS" "$logs"

echo
echo "passed: $passed, failed: $failed"
[[ $failed -eq 0 ]]
