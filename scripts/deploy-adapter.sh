#!/usr/bin/env bash
# Push the LLM webhook adapter, the MCP guardrail processor, their systemd units and the
# shared env file to the gateway host.
# Usage: scripts/deploy-adapter.sh [root@host]   (default root@172.16.10.240, SSH key auth)
# The env file is built from the local .env (gitignored) and is only rewritten when it differs.
set -euo pipefail
cd "$(dirname "$0")/.."
HOST="${1:-${AGW_HOST:-root@172.16.10.240}}"
[ -f .env ] || { echo "missing .env (copy .env.example and fill it in)" >&2; exit 1; }
grep -q '^F5_AISEC_PROJECT=.\+' .env || { echo "F5_AISEC_PROJECT is empty in .env (run scripts/f5-setup.py)" >&2; exit 1; }

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cp adapter/f5_guardrail_adapter.py adapter/f5_mcp_guardrail.py systemd/f5-guardrail-adapter.service systemd/f5-mcp-guardrail.service "$tmp/"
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
  sync f5_mcp_guardrail.py            /opt/f5-guardrail-adapter/f5_mcp_guardrail.py      0644 root
  sync f5-guardrail-adapter.service   /etc/systemd/system/f5-guardrail-adapter.service   0644 root
  sync f5-mcp-guardrail.service       /etc/systemd/system/f5-mcp-guardrail.service       0644 root
  sync adapter.env                    /etc/agentgateway/f5-guardrail-adapter.env         0600 agentgateway
  # The MCP processor speaks gRPC; grpcio comes from the distribution package.
  python3 -c "import grpc" 2>/dev/null || { apt-get install -y -q python3-grpcio >/dev/null && echo "installed python3-grpcio"; }
  systemctl daemon-reload
  for svc in f5-guardrail-adapter f5-mcp-guardrail; do
    systemctl enable -q "$svc"
    if [ "$restart" = 1 ] || ! systemctl is-active -q "$svc"; then systemctl restart "$svc"; fi
  done
  sleep 2
  systemctl is-active f5-guardrail-adapter f5-mcp-guardrail
  curl -fsS -o /dev/null -w "adapter healthz %{http_code}\n" http://127.0.0.1:8787/healthz
  ss -ltn | grep -q "127.0.0.1:8788" && echo "mcp processor listening on 127.0.0.1:8788"
'
