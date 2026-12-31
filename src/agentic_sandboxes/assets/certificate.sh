#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# @HEADER@
# agbox-certificate FOLDER HOST...: what the proxy shows a program that calls a
# host whose connection it opens to add a token (security.api_tokens, and the
# agent's API for some agents).
# Writes FOLDER/ca.crt, for the sandbox to trust, and FOLDER/server.crt and
# server.key, for the proxy. The authority's own key is gone once it has
# signed that one certificate, so nothing else can ever be signed with it, and
# it is limited to these hosts besides.
set -eu
umask 077
folder=$1
shift
[ $# -gt 0 ]
work=$(mktemp -d "$folder/.certificate-XXXXXX")
trap 'rm -rf "$work"' EXIT
names=
permitted=
for host in "$@"; do
  names="$names${names:+,}DNS:$host"
  permitted="$permitted${permitted:+,}permitted;DNS:$host"
done
cat > "$work/openssl.cnf" <<CONFIG
[req]
distinguished_name = name
prompt = no
[name]
CN = agbox sandbox proxy
[authority]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign
nameConstraints = critical,$permitted
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $names
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CONFIG
export OPENSSL_CONF="$work/openssl.cnf"
serial() {
  echo "0x01$(openssl rand -hex 15)"
}
for key in authority server; do
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/$key.key"
done
openssl req -x509 -new -sha256 -days 397 -set_serial "$(serial)" \
  -subj "/CN=agbox sandbox $(openssl rand -hex 4)" -extensions authority \
  -key "$work/authority.key" -out "$work/ca.crt"
openssl req -new -sha256 -key "$work/server.key" -out "$work/server.csr"
openssl x509 -req -sha256 -days 397 -set_serial "$(serial)" \
  -CA "$work/ca.crt" -CAkey "$work/authority.key" \
  -extfile "$work/openssl.cnf" -extensions server \
  -in "$work/server.csr" -out "$work/server.crt" 2>/dev/null
rm -f "$work/authority.key"
chmod 644 "$work/ca.crt"
mv -f "$work/ca.crt" "$work/server.crt" "$work/server.key" "$folder/"
