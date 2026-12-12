#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
compose=(docker compose -f docker-compose.yml)
if [[ ${1:-} == --local ]]; then compose+=(-f compose.local.yml); shift; fi
if (($#)); then echo 'Usage: bash deploy.sh [--local]' >&2; exit 2; fi
# Compose parses .env without executing shell code.
settings=$("${compose[@]}" config --environment)
mode=$(printf '%s\n' "$settings" | sed -n 's/^DOCKER_IPV6_MODE=//p')
mode=${mode:-auto}
case "$mode" in
 auto)
  enabled=false
  if command -v ip >/dev/null && [[ -n $(ip -6 route show default) ]]; then
   probe="simple-netflow-ipv6-probe-$$"
   if docker network create --driver bridge --ipv6 "$probe" >/dev/null; then
    docker network rm "$probe" >/dev/null
    enabled=true
   else
    echo 'IPv6 bridge probe failed; using IPv4.' >&2
   fi
  fi
  ;;
 true|false) enabled=$mode ;;
 *) echo 'DOCKER_IPV6_MODE must be auto, true or false' >&2; exit 2 ;;
esac
export DOCKER_IPV6_ENABLED=$enabled
"${compose[@]}" config --quiet
# Check daemon before interpreting a missing network.
docker info >/dev/null
if current=$(docker network inspect -f '{{.EnableIPv6}}' simple-netflow 2>/dev/null); then
 if [[ $current != "$enabled" ]]; then
  echo 'Recreating project network; named volumes will be preserved.'
  "${compose[@]}" down
  if docker network inspect simple-netflow >/dev/null 2>&1; then
   echo 'Existing network remains; remove it safely before retrying.' >&2; exit 1
  fi
 fi
fi
echo "Deploying with IPv6 enabled: $enabled"
"${compose[@]}" up -d --build
