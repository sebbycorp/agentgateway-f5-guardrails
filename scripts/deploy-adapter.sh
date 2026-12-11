#!/usr/bin/env bash
# Push the adapter, its systemd unit and its env file to the gateway host.
# Usage: scripts/deploy-adapter.sh [root@host]   (default root@172.16.10.240, SSH key auth)
# The env file is built from the local .env (gitignored) and is only rewritten when it differs.
set -euo pipefail
cd "$(dirname "$0")/.."
HOST="${1:-${AGW_HOST:-root@172.16.10.240}}"
[ -f .env ] || { echo "missing .env (copy .env.example and fill it in)" >&2; exit 1; }
grep -q '^F5_AISEC_PROJECT=.\+' .env || { echo "F5_AISEC_PROJECT is empty in .env (run scripts/f5-setup.py)" >&2; exit 1; }

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cp adapter/f5_guardrail_adapter.py systemd/f5-guardrail-adapter.service "$tmp/"
grep -E '^(F5_[A-Z_]+)=' .env > "$tmp/adapter.env"

COPYFILE_DISABLE=1 tar czf - --no-xattrs -C "$tmp" . | ssh "$HOST" '
  set -e
  tmp=$(mktemp -d); trap "rm -rf \"$tmp\"" EXIT; tar xzf - -C "$tmp"
  restart=0
  sync() { # sync <src> <dest> <mode> <owner>
    if ! cmp -s "$tmp/$1" "$2"; then
      install -D -m "$3" -o "$4" -g "$4" "$tmp/$1" "$2"; echo "updated $2"; restart=1
    fi
  }
  sync f5_guardrail_adapter.py        /opt/f5-guardrail-adapter/f5_guardrail_adapter.py  0644 root
  sync f5-guardrail-adapter.service   /etc/systemd/system/f5-guardrail-adapter.service   0644 root
  sync adapter.env                    /etc/agentgateway/f5-guardrail-adapter.env         0600 agentgateway
  systemctl daemon-reload
  systemctl enable -q f5-guardrail-adapter
  if [ "$restart" = 1 ] || ! systemctl is-active -q f5-guardrail-adapter; then systemctl restart f5-guardrail-adapter; fi
  sleep 2
  systemctl is-active f5-guardrail-adapter
  curl -fsS -o /dev/null -w "adapter healthz %{http_code}\n" http://127.0.0.1:8787/healthz
'
