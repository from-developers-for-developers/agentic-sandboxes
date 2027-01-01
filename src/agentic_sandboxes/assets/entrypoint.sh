#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# @HEADER@
# Starts as root only to set up the network rules (and, in a strict sandbox,
# the outbound proxy), then runs everything as the unprivileged agent user,
# which can change neither.
set -e

# The addresses of this machine as Docker names it, for one address family.
host_ips() {
  getent "$1" host.docker.internal gateway.docker.internal 2>/dev/null \
    | awk '{print $1}' | sort -u
}

# Local IPv4 ranges: private, link-local, shared (CGNAT), "this network"
# (OrbStack's host is 0.250.250.254) and benchmarking (some VMs' host side).
LOCAL_V4="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 0.0.0.0/8 198.18.0.0/15"
LOCAL_V6="fe80::/10 fc00::/7"

# Whether the sandbox has any IPv6 address besides loopback's.
has_ipv6() {
  [ -n "$(ip -o -6 addr show 2>/dev/null | awk '$2 != "lo"')" ]
}

has_global_ipv6() {
  [ -n "$(ip -o -6 addr show scope global 2>/dev/null)" ]
}

# The gateways of every network joined (from the host, AGBOX_GATEWAYS) and of
# every route, and the host as Docker names it, for one family (4 or 6).
blocked_ips() {
  if [ "$1" = 4 ]; then
    host_ips ahostsv4
    printf '%s\n' $AGBOX_GATEWAYS | grep -v ':' || true
  else
    host_ips ahostsv6
    printf '%s\n' $AGBOX_GATEWAYS | grep ':' || true
  fi
  ip -"$1" route | awk '/ via /{print $3}'
}

# security.host_ports, each a TCP port number (1-65535); false for anything
# else, and the sandbox doesn't start.
host_ports_valid() {
  for port in ${AGBOX_HOST_PORTS:-}; do
    case $port in
      '' | *[!0-9]*) return 1 ;;
    esac
    [ "${#port}" -le 5 ] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1
  done
}

# The TCP ports of security.host_ports on one address of this machine:
# allowed ($1 the command, $2 the chain, $3 the address).
open_host_ports() {
  for port in ${AGBOX_HOST_PORTS:-}; do
    $1 -A "$2" -d "$3" -p tcp --dport "$port" -j RETURN
  done
}

block_local() {
  iptables -N AGBOX 2>/dev/null || iptables -F AGBOX
  iptables -C OUTPUT -j AGBOX 2>/dev/null || iptables -I OUTPUT -j AGBOX
  # The host machine and every gateway: blocked, but for the ports of
  # security.host_ports over TCP.
  for ip in $(blocked_ips 4 | sort -u); do
    open_host_ports iptables AGBOX "$ip"
    iptables -A AGBOX -d "$ip" -j REJECT
  done
  # The sandbox's own networks (the services it may reach): allowed.
  for net in $(ip -o -4 addr show scope global | awk '{print $4}'); do
    iptables -A AGBOX -d "$net" -j RETURN
  done
  # The rest of the local network: blocked. The internet stays open.
  for net in $LOCAL_V4; do
    iptables -A AGBOX -d "$net" -j REJECT
  done
  # IPv6, whenever the sandbox has an address (link-local ones included).
  if has_ipv6; then
    command -v ip6tables >/dev/null 2>&1 || {
      echo "agbox: the sandbox has IPv6 but no ip6tables" >&2
      exit 1
    }
    ip6tables -N AGBOX 2>/dev/null || ip6tables -F AGBOX
    ip6tables -C OUTPUT -j AGBOX 2>/dev/null || ip6tables -I OUTPUT -j AGBOX
    if has_global_ipv6; then
      for ip in $(blocked_ips 6 | sort -u); do
        open_host_ports ip6tables AGBOX "$ip"
        ip6tables -A AGBOX -d "$ip" -j REJECT
      done
      for net in $(ip -o -6 addr show scope global | awk '{print $4}'); do
        ip6tables -A AGBOX -d "$net" -j RETURN
      done
      for net in $LOCAL_V6; do
        ip6tables -A AGBOX -d "$net" -j REJECT
      done
    else
      # No route to the internet over IPv6: only the local network is left.
      ip6tables -A AGBOX ! -o lo -j REJECT
    fi
  fi
}

# Strict outbound: the proxy runs as its own user, and only that user may
# connect beyond the sandbox's own networks (and the ports of
# security.host_ports on this machine). It also answers everyone else's DNS
# lookups, for service names only (see agbox-proxy).
start_proxy() {
  mkdir -p /run/agbox-proxy
  # chmod while root owns it: root has CHOWN but not FOWNER.
  chmod 700 /run/agbox-proxy
  chown -R agbox-proxy:agbox-proxy /run/agbox-proxy
  # This machine, never reached through the proxy (host_ports are reached
  # directly).
  blocked="$( (blocked_ips 4; has_ipv6 && blocked_ips 6) | sort -u | tr '\n' ' ')"
  AGBOX_LOCAL_NETS="$(ip -o addr show scope global | awk '{print $4}' | tr '\n' ' ')" \
    AGBOX_BLOCKED_IPS="$blocked" \
    setpriv --reuid=agbox-proxy --regid=agbox-proxy --clear-groups \
      --inh-caps=-all --bounding-set=-all \
      -- python3 /usr/local/bin/agbox-proxy serve \
      </dev/null >/dev/null 2>>/run/agbox-proxy/errors 3>>"${mcp_log:-/dev/null}" \
      4>>"${egress_log:-/dev/null}" &
  python3 /usr/local/bin/agbox-proxy wait
}

# The agent's token (`agbox token set`) is mounted in a folder that
# only root may enter; it is copied where only the proxy's user can read it,
# and the agent gets a placeholder (see agbox-proxy).
lock_credentials() {
  folder=$(dirname @CREDENTIAL_TARGET@)
  chown root:root "$folder"
  chmod 700 "$folder"
  mkdir -p /run/agbox-proxy
  chmod 700 /run/agbox-proxy
}

take_credential() {
  if [ ! -s @CREDENTIAL_TARGET@ ]; then
    echo "agbox: the agent's token did not reach the sandbox; not starting" >&2
    exit 1
  fi
  cp @CREDENTIAL_TARGET@ /run/agbox-proxy/credential
  chmod 600 /run/agbox-proxy/credential
}

# The tokens of the folder's remotes, for the proxy's git port alone.
take_git_tokens() {
  mkdir -p /run/agbox-proxy/git
  chmod 700 /run/agbox-proxy/git
  n=0
  for entry in $AGBOX_GIT_REPOS; do
    n=$((n + 1))
    if [ ! -s "@GIT_TOKENS_TARGET@/$n" ]; then
      echo "agbox: the git token for $entry did not reach the sandbox; not starting" >&2
      exit 1
    fi
    cp "@GIT_TOKENS_TARGET@/$n" "/run/agbox-proxy/git/$n"
    chmod 600 "/run/agbox-proxy/git/$n"
  done
}

# The tokens remote MCP servers' `auth:` gives hosts, for the proxy's API
# port alone.
take_api_tokens() {
  mkdir -p /run/agbox-proxy/api
  chmod 700 /run/agbox-proxy/api
  n=0
  for entry in $AGBOX_API_HOSTS; do
    n=$((n + 1))
    if [ ! -s "@API_TOKENS_TARGET@/$n" ]; then
      echo "agbox: the API token for ${entry%%:*} did not reach the sandbox; not starting" >&2
      exit 1
    fi
    cp "@API_TOKENS_TARGET@/$n" "/run/agbox-proxy/api/$n"
    chmod 600 "/run/agbox-proxy/api/$n"
  done
}

# security.api_tokens: the tokens for command-line tools' hosts, for the proxy
# alone.
take_tools() {
  if [ ! -s "@TOOLS_TARGET@" ]; then
    echo "agbox: the tokens for $AGBOX_TOOL_HOSTS did not reach the sandbox; not starting" >&2
    exit 1
  fi
  mkdir -p /run/agbox-proxy/tools
  chmod 700 /run/agbox-proxy/tools
  cp "@TOOLS_TARGET@" /run/agbox-proxy/tools/tools.json
  chmod 600 /run/agbox-proxy/tools/tools.json
}

# security.inject: its rules and secrets, for the proxy alone.
take_inject() {
  if [ ! -s "@INJECT_TARGET@" ]; then
    echo "agbox: the secrets for $AGBOX_INJECT_HOSTS did not reach the sandbox; not starting" >&2
    exit 1
  fi
  mkdir -p /run/agbox-proxy/tools
  chmod 700 /run/agbox-proxy/tools
  cp "@INJECT_TARGET@" /run/agbox-proxy/tools/inject.json
  chmod 600 /run/agbox-proxy/tools/inject.json
}

# The hosts whose HTTPS connections end in the proxy (security.api_tokens' and
# security.inject's, and
# the agent's API when it takes no other address): the certificate it shows for
# them, made anew at each start (agbox-certificate) and trusted in this sandbox
# only.
make_certificate() {
  mkdir -p /run/agbox-proxy/tools
  chmod 700 /run/agbox-proxy/tools
  mkdir -p "$(dirname @TOOL_CA_FILE@)"
  # shellcheck disable=SC2086 # host names, one a word
  if ! { /usr/local/bin/agbox-certificate /run/agbox-proxy/tools $1 &&
    cp /run/agbox-proxy/tools/ca.crt @TOOL_CA_FILE@ &&
    chmod 644 @TOOL_CA_FILE@ &&
    update-ca-certificates >/dev/null 2>&1 &&
    openssl verify -CAfile @CA_BUNDLE@ /run/agbox-proxy/tools/server.crt >/dev/null; }; then
    echo "agbox: the certificate for $1 could not be set up; not starting" >&2
    exit 1
  fi
}

# security.mcp_log: what the proxy needs for it, and this session's log. Root
# makes the file and opens it for the proxy (start_proxy's descriptor 3), which
# can't enter the folder; it is your user's, so you can read it there.
take_mcp_log() {
  if [ ! -s "@MCP_LOG_SETUP_TARGET@" ]; then
    echo "agbox: the MCP log's settings did not reach the sandbox; not starting" >&2
    exit 1
  fi
  cp "@MCP_LOG_SETUP_TARGET@" /run/agbox-proxy/mcp-log.json
  chmod 600 /run/agbox-proxy/mcp-log.json
  mcp_log=$(mktemp "@MCP_LOG_TARGET@/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX") &&
    chown "$(id -u agent):$(id -g agent)" "$mcp_log" || {
    echo "agbox: the MCP log could not be made; not starting" >&2
    exit 1
  }
}

# Strict outbound: this session's log of the connections the proxy makes, made
# and handed over like the MCP log (start_proxy's descriptor 4).
take_egress_log() {
  egress_log=$(mktemp "@EGRESS_LOG_TARGET@/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX") &&
    chown "$(id -u agent):$(id -g agent)" "$egress_log" || {
    echo "agbox: the egress log could not be made; not starting" >&2
    exit 1
  }
}

# The folder's remotes, each over HTTPS, an SSH one too: those with a token go
# to the proxy's git port, the others to their repository's HTTPS address. In
# the system's git config, which the agent can't change (it can only send a URL
# elsewhere, where no token is added).
rewrite_git_urls() {
  command -v git >/dev/null 2>&1 || return 0
  printf '%s\n' "$AGBOX_GIT_REWRITES" | while read -r target prefix; do
    if [ -n "$target" ] && [ -n "$prefix" ]; then
      git config --system --add "url.$target.insteadOf" "$prefix"
    fi
  done
}

only_through_proxy() {
  for family in 4 6; do
    cmd=iptables
    if [ $family = 6 ]; then
      has_ipv6 || continue
      cmd=ip6tables
    fi
    $cmd -N AGBOX_OUT 2>/dev/null || $cmd -F AGBOX_OUT
    $cmd -C OUTPUT -j AGBOX_OUT 2>/dev/null || $cmd -A OUTPUT -j AGBOX_OUT
    $cmd -A AGBOX_OUT -m owner --uid-owner agbox-proxy -j RETURN
    # DNS is the proxy's (redirected to it below): the DNS server itself, on
    # any port, and any other server's port 53 are refused.
    for ns in $(awk '/^nameserver/{print $2}' /etc/resolv.conf); do
      case $ns in *:*) [ $family = 6 ] || continue ;; *) [ $family = 4 ] || continue ;; esac
      $cmd -A AGBOX_OUT -d "$ns" -j REJECT
    done
    $cmd -A AGBOX_OUT -p udp --dport 53 -j REJECT
    $cmd -A AGBOX_OUT -p tcp --dport 53 -j REJECT
    $cmd -A AGBOX_OUT -o lo -j RETURN
    for net in $(ip -o -$family addr show scope global | awk '{print $4}'); do
      $cmd -A AGBOX_OUT -d "$net" -j RETURN
    done
    # security.host_ports: reached directly, the proxy refusing this machine.
    for ip in $(blocked_ips $family | sort -u); do
      open_host_ports $cmd AGBOX_OUT "$ip"
    done
    $cmd -A AGBOX_OUT -j REJECT
  done
  # Every DNS query but the proxy's goes to the proxy, before Docker's own
  # rule for its DNS server sends it on.
  iptables -t nat -N AGBOX_DNS 2>/dev/null || iptables -t nat -F AGBOX_DNS
  iptables -t nat -C OUTPUT -j AGBOX_DNS 2>/dev/null ||
    iptables -t nat -I OUTPUT 1 -j AGBOX_DNS
  iptables -t nat -A AGBOX_DNS -m owner --uid-owner agbox-proxy -j RETURN
  iptables -t nat -A AGBOX_DNS -p udp --dport 53 -j REDIRECT --to-ports @DNS_PORT@
  iptables -t nat -A AGBOX_DNS -p tcp --dport 53 -j REDIRECT --to-ports @DNS_PORT@
}

# An isolated workspace's session socket (agbox-fetch): mounted from your
# machine in a folder only root may enter, as Docker Desktop hands it over as
# root's. The relay runs as root with no capability but reading it, and
# offers the agent user a socket that passes each connection on as the one
# request there is, reading nothing from it.
start_requests_relay() {
  upstream_dir=$(dirname @REQUESTS_UPSTREAM@)
  chown root:root "$upstream_dir"
  chmod 700 "$upstream_dir"
  setpriv --inh-caps=-all --bounding-set=-all,+dac_override \
    -- python3 -I /usr/local/bin/agbox-fetch --relay \
    @REQUESTS_UPSTREAM@ @REQUESTS_SOCKET@ </dev/null >/dev/null 2>&1 &
}

if [ "$(id -u)" = 0 ]; then
  if [ "${AGBOX_OUTBOUND:-open}" = strict ] || [ -n "${AGBOX_CREDENTIAL_HOST:-}" ] \
    || [ -n "${AGBOX_GIT_REPOS:-}" ] || [ -n "${AGBOX_API_HOSTS:-}" ] \
    || [ -n "${AGBOX_MCP_LOG:-}" ] || [ -n "${AGBOX_TOOL_HOSTS:-}" ] \
    || [ -n "${AGBOX_INJECT_HOSTS:-}" ]; then
    lock_credentials
  fi
  if [ -n "${AGBOX_CREDENTIAL_HOST:-}" ]; then
    take_credential
  fi
  if [ -n "${AGBOX_GIT_REPOS:-}" ]; then
    take_git_tokens
  fi
  if [ -n "${AGBOX_API_HOSTS:-}" ]; then
    take_api_tokens
  fi
  if [ -n "${AGBOX_TOOL_HOSTS:-}" ]; then
    take_tools
  fi
  if [ -n "${AGBOX_INJECT_HOSTS:-}" ]; then
    take_inject
  fi
  opened_hosts="${AGBOX_TOOL_HOSTS:-}${AGBOX_INJECT_HOSTS:+ $AGBOX_INJECT_HOSTS}"
  if [ -n "${AGBOX_CREDENTIAL_OPENED:-}" ]; then
    opened_hosts="$opened_hosts ${AGBOX_CREDENTIAL_HOST:?}"
  fi
  if [ -n "$opened_hosts" ]; then
    make_certificate "$opened_hosts"
  fi
  mcp_log=
  if [ -n "${AGBOX_MCP_LOG:-}" ]; then
    take_mcp_log
  fi
  egress_log=
  if [ "${AGBOX_OUTBOUND:-open}" = strict ]; then
    take_egress_log
  fi
  if [ -n "${AGBOX_GIT_REWRITES:-}" ]; then
    rewrite_git_urls
  fi
  if ! host_ports_valid; then
    echo "agbox: security.host_ports must be TCP port numbers; not starting" >&2
    exit 1
  fi
  trap 'echo "agbox: could not set up the sandbox network; not starting (if the image is old or its base lacks iptables, rebuild it: agbox install)" >&2' EXIT
  block_local
  if [ -n "${AGBOX_HOST_PORTS:-}" ] && [ -z "$(blocked_ips 4)" ]; then
    echo "agbox: warning: security.host_ports: this machine's address was not found; none of its ports is reachable" >&2
  fi
  if [ "${AGBOX_OUTBOUND:-open}" = strict ] || [ -n "${AGBOX_CREDENTIAL_HOST:-}" ] \
    || [ -n "${AGBOX_GIT_REPOS:-}" ] || [ -n "${AGBOX_API_HOSTS:-}" ] \
    || [ -n "${AGBOX_MCP_LOG:-}" ] || [ -n "${AGBOX_TOOL_HOSTS:-}" ] \
    || [ -n "${AGBOX_INJECT_HOSTS:-}" ]; then
    start_proxy
  fi
  if [ "${AGBOX_OUTBOUND:-open}" = strict ]; then
    only_through_proxy
  fi
  trap - EXIT
  if [ -S @REQUESTS_UPSTREAM@ ]; then
    start_requests_relay
  fi
  AGBOX_SET_UP=1 exec setpriv --reuid=agent --regid="$(id -g agent)" --init-groups \
    --inh-caps=-all --bounding-set=-all \
    -- /usr/local/bin/agbox-entrypoint "$@"
fi
# Fail closed: started as another user (say, `docker compose run --user`),
# the network rules and the proxy above were never set up.
if [ "${AGBOX_SET_UP:-}" != 1 ]; then
  echo "agbox: the sandbox must start as root to set up its network; not starting" >&2
  exit 1
fi
unset AGBOX_SET_UP
if [ -n "${AGBOX_STORED_LOGIN:-}" ] && [ -f "$AGBOX_STORED_LOGIN" ]; then
  # Left from when the agent could sign in inside the sandbox, or signed in
  # there since: agbox's proxy adds the token stored on your machine.
  echo "agbox: warning: a login of the agent's own is still stored in the sandbox" \
    "($AGBOX_STORED_LOGIN), where the agent can read it; agbox's proxy adds your" \
    "token, so remove it: \`agbox bash\`, then \`rm $AGBOX_STORED_LOGIN\`" >&2
fi

# Key files an earlier agbox copied in for git over SSH go: git reaches every
# remote over HTTPS now.
rm -f "$HOME"/.ssh/agbox_key_*
if [ "${AGBOX_OUTBOUND:-open}" = strict ]; then
  mkdir -p "$HOME/.ssh"
  chmod 700 "$HOME/.ssh"
  : > "$HOME/.ssh/config"
fi
if [ -n "${AGBOX_SKILLS_DIR:-}" ] && [ -d @SKILLS_TARGET@ ]; then
  # agbox's own skills, fresh at every start, where the agent reads skills.
  for skill in @SKILLS_TARGET@/*/; do
    name=$(basename "$skill")
    rm -rf "${AGBOX_SKILLS_DIR:?}/$name"
    mkdir -p "$AGBOX_SKILLS_DIR/$name"
    cp -R "$skill." "$AGBOX_SKILLS_DIR/$name/"
  done
fi
if [ "${AGBOX_OUTBOUND:-open}" = strict ]; then
  # ssh goes through the proxy too, to listed hosts only.
  printf 'Host *\n  ProxyCommand /usr/local/bin/agbox-proxy connect %%h %%p\n' >> "$HOME/.ssh/config"
fi

if [ -n "${AGBOX_INJECT_HOSTS:-}" ] && command -v certutil >/dev/null 2>&1; then
  # Chromium trusts what its user's own store holds, not the system's. This
  # start's certificate replaces the last one's.
  nss="$HOME/.pki/nssdb"
  mkdir -p "$nss"
  [ -f "$nss/cert9.db" ] || certutil -N -d "sql:$nss" --empty-password || true
  certutil -D -d "sql:$nss" -n agbox-sandbox >/dev/null 2>&1 || true
  certutil -A -d "sql:$nss" -n agbox-sandbox -t C,, -i @TOOL_CA_FILE@ \
    || echo "agbox: warning: browsers here won't trust the proxy's certificate" >&2
fi

# sandbox.setup: the project's own commands, run as the agent's user by what
# then becomes the agent, so that a stop reaches them as it reaches the agent.
if [ -f @PROJECT_SETUP_TARGET@ ]; then
  set -- python3 -I /usr/local/bin/agbox-project-setup "$@"
fi

# This shell stays the container's main process, with the agent as its child.
# `docker compose run` forwards signals it gets by number, and iTerm sends it
# 29 (SIGINFO on macOS), which is SIGIO here and kills a process that does not
# handle it; agents reset its handling, so only a parent that is not the
# agent can take it. Ctrl+C reaches the agent from the terminal by itself;
# `docker stop` (TERM) and a closed terminal (HUP) are passed on.
trap '' IO INT
# A background job starts with SIGINT and SIGQUIT ignored, and Python ignores
# SIGPIPE and SIGXFSZ: the agent starts with them at their defaults. A
# background job's stdin is /dev/null before its own redirections apply, so
# the terminal is kept on fd 3 first and handed back as the agent's stdin.
# -I: the folder is the working directory, and a signal.py there must not be
# imported in place of Python's own.
exec 3<&0
python3 -I -c '
import os, signal, sys
for name in ("SIGINT", "SIGQUIT", "SIGPIPE", "SIGXFSZ", "SIGIO"):
    signal.signal(getattr(signal, name), signal.SIG_DFL)
try:
    os.execvp(sys.argv[1], sys.argv[1:])
except OSError as error:
    sys.exit("agbox: {}: {}".format(sys.argv[1], error.strerror))
' "$@" <&3 3<&- &
child=$!
exec 3<&-
trap 'kill -TERM "$child" 2>/dev/null' TERM
trap 'kill -HUP "$child" 2>/dev/null' HUP
status=0
while :; do
  # A trapped signal ends `wait` early: wait again until the agent is gone.
  if wait "$child"; then status=0; else status=$?; fi
  kill -0 "$child" 2>/dev/null || break
done
exit "$status"
