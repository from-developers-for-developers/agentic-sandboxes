#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# @HEADER@
# Base tools and the unprivileged "agent" user, with the host user's ids so
# files it creates in the mounted folder belong to you.
set -eu
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends \
    bash ca-certificates curl git iproute2 iptables less libcap2-bin \
    openssh-client procps python3 util-linux
  rm -rf /var/lib/apt/lists/*
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache \
    bash ca-certificates curl git iproute2 iptables ip6tables less libcap-utils \
    openssh-client procps python3 setpriv shadow libgcc libstdc++ ripgrep
else
  echo "agbox: the base image needs apt-get or apk" >&2
  exit 1
fi
uid="${AGBOX_UID:-1000}"
gid="${AGBOX_GID:-1000}"
getent group "$gid" >/dev/null 2>&1 || groupadd -g "$gid" agent
useradd -o -m -u "$uid" -g "$gid" -d @HOME@ -s /bin/bash agent
# The outbound proxy's own user: in a strict sandbox the only one let out.
useradd -r -U -M -d /nonexistent -s /bin/false agbox-proxy
# The mounted folder is owned by another uid as far as git can tell.
git config --system --add safe.directory '*'
mkdir -p /etc/ssh
ssh-keyscan -t rsa,ecdsa,ed25519 github.com gitlab.com bitbucket.org \
  >> /etc/ssh/ssh_known_hosts 2>/dev/null || true
