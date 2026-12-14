#!/bin/sh
# Copyright (c) 2026 Obtuse Networking LLC
# SPDX-License-Identifier: MIT
#
# Signet against OpenBSD's own ldapd(8), on the box (make test-ldap-box): one
# ldapd with plain ldap:// (marked secure, so it takes passwords), StartTLS and
# ldaps:// on loopback ports, groups from memberOf and from a search, refreshes
# that follow the directory, an outage that keeps the claims, and a removed
# entry.  ldapd needs root, through doas; Signet runs as the user, on unix
# sockets.  Needs curl.
#
# Usage: SIGNET_BIN=... LDAPLOAD=... sh tests/ldap_box_test.sh

set -u

SIGNET="${SIGNET_BIN:?SIGNET_BIN is the signet binary}"
LDAPLOAD="${LDAPLOAD:?LDAPLOAD is the ldapload binary}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

DIR="$(mktemp -d /tmp/signet-ldapd.XXXXXXXX)" || exit 1
PIDS=""
LDAPD=""
cleanup() {
    for pid in $PIDS; do
        kill "$pid" 2>/dev/null
    done
    if [ -n "$LDAPD" ]; then
        doas kill -CONT "$LDAPD" $(pgrep -P "$LDAPD") 2>/dev/null
        doas kill "$LDAPD" 2>/dev/null
        sleep 1
    fi
    # Only the directory mktemp made: ldapd left root-owned files in it.
    case "$DIR" in
    /tmp/signet-ldapd.*) doas rm -r "$DIR" ;;
    esac
}
trap cleanup EXIT INT TERM

passed=0
failed=0
check() { # name want got
    if [ "$3" = "$2" ]; then
        echo "ok   - $1"; passed=$((passed + 1))
    else
        echo "FAIL - $1: want '$2', got '$3'"; failed=$((failed + 1))
    fi
}
contains() { # name needle haystack
    case "$3" in
    *"$2"*) echo "ok   - $1"; passed=$((passed + 1)) ;;
    *) echo "FAIL - $1: '$2' not in '$3'"; failed=$((failed + 1)) ;;
    esac
}
lacks() { # name needle haystack
    case "$3" in
    *"$2"*) echo "FAIL - $1: '$2' is in it"; failed=$((failed + 1)) ;;
    *) echo "ok   - $1"; passed=$((passed + 1)) ;;
    esac
}

# A free loopback port.
free_port() {
    while :; do
        p=$((20000 + $(jot -r 1 0 9999)))
        netstat -an -f inet | grep -q "127.0.0.1.$p " || { echo "$p"; return; }
    done
}
PLAIN=$(free_port); STARTTLS=$(free_port); TLS=$(free_port)

echo "=== Signet against ldapd(8) ==="
cd "$DIR" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout cert.key -out cert.crt 2> /dev/null || { echo "openssl failed" >&2; exit 1; }
cat > ldapd.conf <<CONF
schema "/etc/ldap/core.schema"
schema "/etc/ldap/inetorgperson.schema"
listen on 127.0.0.1 port $PLAIN secure
listen on 127.0.0.1 port $STARTTLS tls certificate "$DIR/cert"
listen on 127.0.0.1 port $TLS ldaps certificate "$DIR/cert"
namespace "dc=example,dc=com" {
    rootdn "cn=admin,dc=example,dc=com"
    rootpw "admin-pw"
    relax schema
    fsync off
}
CONF
mkdir db
doas chown root ldapd.conf cert.key && doas chmod 600 ldapd.conf cert.key
doas ldapd -d -f "$DIR/ldapd.conf" -r "$DIR/db" -s "$DIR/ldapd.sock" > "$DIR/ldapd.log" 2>&1 &
LDAPD=$!
for _ in $(jot 50); do
    netstat -an -f inet | grep -q "127.0.0.1.$TLS .*LISTEN" && break
    sleep 0.2
done
admin() { "$LDAPLOAD" -H "ldap://127.0.0.1:$PLAIN" -D cn=admin,dc=example,dc=com -w admin-pw "$1"; }
admin "$ROOT/tests/ldap/ldapd.ldif" || { cat "$DIR/ldapd.log" >&2; echo "loading the directory failed" >&2; exit 1; }
echo "ldapd on 127.0.0.1: $PLAIN (ldap), $STARTTLS (StartTLS), $TLS (ldaps)"

start() { # name, ldap yaml lines
    d="$DIR/$1"
    mkdir -p "$d"
    cat > "$d/config.yaml" <<YAML
listen: "$d/signet.sock"
database_path: "$d/sessions.db"
csv_path: "$d/users.csv"
templates_dir: "$ROOT/web/templates"
static_dir: "$ROOT/web/static"
cookie_secret: "ldapd-only-ldapd-only-ldapd-only-ldapd-only"
cookie_secure: false
log_syslog: false
mail:
  program: ""
ldap:
  enabled: true
  timeout_seconds: 2
  base_dn: "ou=people,dc=example,dc=com"
  bind_dn: "cn=signet,ou=services,dc=example,dc=com"
  bind_password: "service-pw"
$2
YAML
    echo "local-long-password" | "$SIGNET" user-add -config "$d/config.yaml" -password-stdin local@example.com > /dev/null ||
        { echo "user-add failed" >&2; exit 1; }
    "$SIGNET" serve -config "$d/config.yaml" > "$d/log" 2>&1 &
    PIDS="$PIDS $!"
    for _ in $(jot 50); do
        [ -S "$d/signet.sock" ] && return
        sleep 0.1
    done
    cat "$d/log" >&2
    echo "signet $1 did not start" >&2
    exit 1
}

SOCK=""
use() { SOCK="$DIR/$1/signet.sock"; : > "$DIR/jar"; }
http() { curl --silent --show-error --max-time 15 --unix-socket "$SOCK" "$@"; }
signin() {
    http -c "$DIR/jar" -H 'Accept: application/json' \
        --data-urlencode "email=$1" --data-urlencode "password=$2" http://localhost/login
}
status() {
    http -o /dev/null -w '%{http_code}' -H 'Accept: application/json' \
        --data-urlencode "email=$1" --data-urlencode "password=$2" http://localhost/login
}
session() { http -b "$DIR/jar" -D "$DIR/headers" "http://localhost/session${1:-}"; }

CA="$DIR/cert.crt"
start memberof-ldaps "  servers: [\"ldaps://localhost:$TLS\"]
  ca_file: \"$CA\""
start search-starttls "  servers: [\"ldap://localhost:$STARTTLS\"]
  start_tls: true
  ca_file: \"$CA\"
  groups:
    source: search
    base_dn: \"ou=groups,dc=example,dc=com\""
start plain "  servers: [\"ldap://127.0.0.1:$PLAIN\"]"

for inst in memberof-ldaps search-starttls plain; do
    echo "--- $inst"
    use "$inst"
    contains "jdoe signs in by name" '"success":true' "$(signin jdoe jdoe-pw)"
    s="$(session)"
    contains "the session is jdoe's" '"user":"jdoe"' "$s"
    contains "by LDAP" '"method":"ldap"' "$s"
    contains "in wiki-admins" '"wiki-admins"' "$s"
    contains "and staff" '"staff"' "$s"
    contains "Remote-Email is the entry's mail" "Remote-Email: jdoe@example.com" "$(cat "$DIR/headers")"
    contains "jdoe signs in by mail" '"success":true' "$(signin jdoe@example.com jdoe-pw)"
    contains "as the same account" '"user":"jdoe"' "$(session)"
    check "a wrong password is refused" 401 "$(status jdoe wrong-pw)"
    check "an unknown name is refused" 401 "$(status nobody jdoe-pw)"
    contains "a local account signs in" '"success":true' "$(signin local@example.com local-long-password)"
done
contains "plain ldap:// is warned of" "without TLS" "$(cat "$DIR/plain/log")"
lacks "ldaps:// is not" "without TLS" "$(cat "$DIR/memberof-ldaps/log")"

echo "--- refresh, an outage, a removed entry"
use search-starttls
signin jdoe jdoe-pw > /dev/null
cat > "$DIR/change.ldif" <<'LDIF'
dn: cn=staff,ou=groups,dc=example,dc=com
changetype: modify
delete: member
member: uid=jdoe,ou=people,dc=example,dc=com
-
LDIF
admin "$DIR/change.ldif" || echo "FAIL - the change was not made"
s="$(session '?claims=refresh')"
contains "a refresh reads the groups again" '"claims":{"groups":["wiki-admins"]}' "$s"

doas kill -STOP "$LDAPD" $(pgrep -P "$LDAPD")
s="$(session '?claims=refresh')"
doas kill -CONT "$LDAPD" $(pgrep -P "$LDAPD")
contains "during an outage the session stays" '"valid":true' "$s"
contains "with its claims" '"claims":{"groups":["wiki-admins"]}' "$s"
contains "not refreshed" '"claims_refreshed":false' "$s"

printf 'dn: uid=jdoe,ou=people,dc=example,dc=com\nchangetype: delete\n' > "$DIR/delete.ldif"
admin "$DIR/delete.ldif" || echo "FAIL - the delete was not made"
s="$(session '?claims=refresh')"
contains "a removed entry keeps its session" '"valid":true' "$s"
contains "with no groups" '"claims":{"groups":[]}' "$s"
check "and cannot sign in again" 401 "$(status jdoe jdoe-pw)"

echo
echo "passed: $passed, failed: $failed"
[ "$failed" -eq 0 ]
