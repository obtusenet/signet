#!/bin/sh
# Copyright (c) 2026 Obtuse Networking LLC
# SPDX-License-Identifier: MIT
#
# Runs in the container: installs slapd, makes a certificate for localhost and
# 127.0.0.1 (its public half in /out/cert.pem for Signet's ca_file), loads
# data.ldif, then serves ldap:// and ldaps:// until stopped.
set -e
apk add --no-cache openldap openldap-back-mdb openldap-overlay-memberof openldap-clients openssl > /dev/null
mkdir -p /certs /run/openldap /var/lib/openldap/openldap-data
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout /certs/key.pem -out /out/cert.pem 2> /dev/null
chmod 644 /out/cert.pem
slapadd -f /etc/openldap/slapd-test.conf -l /data.ldif 2> /dev/null || true
# The memberof overlay sets memberOf on changes, not on slapadd: add the
# groups again through slapd so it sees them.
slapd -f /etc/openldap/slapd-test.conf -h "ldap:/// ldaps:///" -d 256 &
for i in $(seq 50); do
    ldapsearch -x -H ldap://127.0.0.1 -b dc=example,dc=com -s base > /dev/null 2>&1 && break
    sleep 0.2
done
for g in wiki-admins staff; do
    ldapdelete -x -H ldap://127.0.0.1 -D cn=admin,dc=example,dc=com -w admin-pw \
        "cn=$g,ou=groups,dc=example,dc=com"
done
awk '/^dn: cn=wiki-admins/{p=1} p' /data.ldif | \
    ldapadd -x -H ldap://127.0.0.1 -D cn=admin,dc=example,dc=com -w admin-pw > /dev/null
touch /out/ready
wait
