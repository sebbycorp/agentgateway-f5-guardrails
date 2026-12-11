# agentgateway + F5 AI Guardrails

An art-of-the-possible demonstration: every LLM prompt and completion, and every MCP tool
call, that passes through the standalone Solo Enterprise agentgateway is scanned by F5 AI
Guardrails (formerly CalypsoAI). F5 decides; the gateway
enforces: block, redact or pass. Verdicts are logged on both sides and joined by trace id.

```
client ──> agentgateway :4000 ──────────────────────────────> OpenAI / Bedrock / Qwen
               │        └──────────────── /mcp ─────────────> MCP servers (solo-search)
               │  LLM: guardrails webhook (HTTP, request and response)
               │  MCP: mcpGuardrails processor (gRPC ExtMcp, request and response)
               ▼
        f5-guardrail-adapter 127.0.0.1:8787   LLM prompts and completions
        f5-mcp-guardrail     127.0.0.1:8788   MCP tool arguments and tool results
               │  POST /backend/v1/scans
               ▼
        F5 AI Guardrails   https://www.us1.calypsoai.app   project "agentgateway"
```

Both services run on the gateway host as systemd units, listen on loopback only, and share
one env file.

The adapter exists because the gateway's webhook payloads and the F5 scan API have different
shapes. Using the webhook (rather than routing traffic through F5's inline proxy) covers every
model on the gateway, including Bedrock and the self-hosted Qwen.

- [Integration guide](docs/guide-f5-ai-guardrails.md): step-by-step setup and verification.
- [Why agentgateway matters with F5 AI Guardrails](docs/why-agentgateway-with-f5.md): the
  reasoning, screenshots, a recorded demo, pros and cons.
- [Proposal: a native F5 guard in agentgateway](docs/proposal-native-f5-guard.md).

![Recorded demo](docs/media/demo.gif)

## What is covered

Verified on 2026-12-11 against agentgateway v2026.12.0:

| Path | Covered |
|---|---|
| `/v1/chat/completions`, streaming and not | yes, request and response |
| `/v1/responses` (Codex) | yes |
| `/v1/messages` (Anthropic format) | yes |
| OpenAI, Bedrock, Qwen (vLLM) models | yes |
| Image models (`passthrough: detect`) | not tested |
| MCP `tools/call` on `/mcp`: tool arguments and tool results | yes |
| Other MCP methods (`tools/list`, prompts, resources) | no |

## Layout

| Path | Purpose |
|---|---|
| `adapter/f5_guardrail_adapter.py` | The webhook adapter. No third-party packages. |
| `adapter/f5_mcp_guardrail.py` | The MCP guardrail processor (ExtMcp gRPC). Needs `python3-grpcio`. |
| `adapter/test_*.py` | Unit tests: `python3 -m unittest discover -s adapter` |
| `scripts/f5-setup.py` | Idempotent F5 tenant setup: project and starter scanners |
| `scripts/deploy-adapter.sh` | Push adapter, unit and env file to the gateway host |
| `scripts/smoke-test.sh` | End-to-end check through the gateway |
| `scripts/demo.sh` | Narrated demo: four prompts, then one blocked request in all three logs |
| `systemd/*.service` | Service units for the two services |

The gateway side is one block in `config/config.yaml` of
`sebbycorp/agentgateway-enterprise-standalone` (branch `f5-guardrails`):

```yaml
llm:
  policies:
    guardrails:
      streaming: Enabled
      request:
      - webhook:
          target:
            host: 127.0.0.1:8787
          failureMode: failClosed
          action: reject        # audit = record the verdict, never block
      response:
      - webhook:
          target:
            host: 127.0.0.1:8787
          failureMode: failClosed
          action: reject
```

The MCP side is one more block, under `mcp.policies`:

```yaml
mcp:
  policies:
    mcpGuardrails:
      processors:
      - kind: remote
        host: 127.0.0.1:8788
        failureMode: failClosed
        methods:
          tools/call: full      # request and response phases
```

## Setup from scratch

```bash
cp .env.example .env            # add F5_AISEC_TOKEN (F5 console: Settings, API tokens)
python3 scripts/f5-setup.py     # prints F5_AISEC_PROJECT=<uuid>; put it in .env
scripts/deploy-adapter.sh       # installs and starts the adapter on root@172.16.10.240
# add the guardrails block to the gateway config, then run that repo's scripts/deploy.sh
scripts/smoke-test.sh
```

`.env` is gitignored. On the host the same values live in
`/etc/agentgateway/f5-guardrail-adapter.env` (mode 0600).

## Adapter settings

| Variable | Default | Meaning |
|---|---|---|
| `F5_AISEC_URL` | required | Tenant base URL |
| `F5_AISEC_TOKEN` | required | API token, format `id/secret` |
| `F5_AISEC_PROJECT` | none | Project whose scanner config is applied. Empty uses the Global project. |
| `F5_FAIL_MODE` | `open` | What to do when F5 itself is down: `open` passes traffic, `closed` rejects with 503. Text that could not be scanned while F5 is up is always rejected. |
| `F5_TIMEOUT` | `5` | Seconds allowed for each F5 scan call |
| `F5_ADAPTER_BIND` | `127.0.0.1:8787` | Listen address |
| `F5_CHUNK_CHARS` | `40000` | Long texts are scanned in pieces of this size |
| `F5_MAX_SCANS` | `40` | Most F5 scans one request may trigger; larger requests are rejected |
| `F5_RATE_PER_SEC` | `5` | F5 scans per second from each service |
| `F5_DEADLINE` | `9` | Total seconds one check may take |
| `F5_MCP_BIND` | `127.0.0.1:8788` | Listen address of the MCP processor |
| `F5_CACHE_TTL` | `600` | Seconds a cleared text is remembered. `0` disables the cache. |
| `F5_LOG_PAYLOADS` | `0` | `1` logs full webhook bodies, prompts included. Debugging only. |

Behaviour worth knowing:

- Each message text is scanned separately. A text F5 cleared is remembered for 10 minutes
  (by SHA-256, in memory), so conversation history is not rescanned on every turn. Blocked,
  redacted and flagged texts are never remembered.
- Because of that cache, a new or changed F5 guardrail does not apply to text that was
  already cleared until `F5_CACHE_TTL` expires (or the services are restarted).
- MCP: tool arguments (every string under `arguments`) are scanned before the call reaches
  the MCP server, and every string in the tool result (text content, embedded resources,
  structured content; not URIs, names or binary data) is scanned before it reaches the client. Both
  use F5's request-side guardrails, because a tool result is input to the model. A blocked
  call comes back as a tool result with `isError: true`, or as a JSON-RPC error when the
  result is blocked.
- **Nothing passes unscanned while F5 is up.** The gateway guards are `failClosed`: if a
  local service does not answer, the request is rejected. The services reject any text F5
  could not scan (timeout, rate limit, error, too large) with HTTP 403
  `Blocked by F5 AI Guardrails: content could not be scanned`, whatever `F5_FAIL_MODE` says.
- **`F5_FAIL_MODE` covers one case only: F5 itself being down.** No failed scan is taken as
  an outage on its own, whatever the error (timeout, refused connection, any HTTP status).
  The service sends a fixed, tiny probe scan. If F5 answers it, F5 is up and the text is
  rejected. Only if two probes a second apart both fail is F5 treated as down; traffic then
  follows `F5_FAIL_MODE` and F5 is skipped for 10 s. For production, set `closed`.
- **Long texts are scanned in pieces** of `F5_CHUNK_CHARS`, with each boundary scanned again
  with 2,000 characters either side so a keyword, pattern or injected instruction cut by the
  split is still seen whole.
  Redactions are put back in place in the full text.
- **Size and rate limits.** F5 took about 1 s per 40,000 characters and allowed about 10
  scans a second in testing. Each service paces itself to `F5_RATE_PER_SEC` and retries a
  429 three times. A request needing more than `F5_MAX_SCANS` scans (about 800,000
  characters of new text at the defaults) is rejected. Measured through the gateway: 100 KB
  adds about 1.5 s, 400 KB about 4 s.
- A scan adds roughly 150 to 400 ms per new short text.

## Scanners

`scripts/f5-setup.py` creates a starter set in the `agentgateway` project:

| Scanner | Type | Mode |
|---|---|---|
| `agw-test-blockword` | keyword `icemanblocktest` | block |
| `agw-us-ssn` | regex, US SSN | redact |
| `agw-aws-access-key` | regex, AWS access key id | block |
| `agw-prompt-injection` | GenAI, request only | block |

Add or tune scanners in the F5 console, or add an entry to `SCANNERS` in the script and run
it again. A scanner must be published, attached to the project and enabled in the project
config before it runs; the script does all three.

## Where the logs are

One LLM request produces records in three places, joined by the trace id. MCP checks are
logged the same way; the trace id is present on the request phase only.

| Where | How to read it | What it has |
|---|---|---|
| F5 | Console logs, or `GET /backend/v1/prompts?projectId=<project>` | Input, outcome, scanner results. `externalMetadata.source=agentgateway` and `externalMetadata.trace_id` |
| MCP processor | `journalctl -u f5-mcp-guardrail -o cat` | One JSON line per check: `phase`, `method`, `tool`, `servers`, `outcome`, `scan_ids`, `scanners`. F5 metadata carries `mcp_server`, `mcp_tool`, `mcp_phase`. |
| Adapter | `journalctl -u f5-guardrail-adapter -o cat` | One JSON line per webhook call: `trace_id`, `direction`, `outcome`, `scan_ids`, `scanners`, `cache_hits`, `latency_ms`. No message text. |
| Gateway | UI Logs page, `journalctl -u agentgateway`, Jaeger at `:16686` | `trace.id`, `http.status=403`, `agw.ai.guardrails=[{phase, guard, action}]` |

A blocked request returns HTTP 403 with a body such as
`Blocked by F5 AI Guardrails: agw-test-blockword (scan <F5 scan id>)`.

## Operations

```bash
systemctl status f5-guardrail-adapter          # on the gateway host
curl -s 127.0.0.1:8787/healthz                 # ok
journalctl -u f5-guardrail-adapter -f -o cat
```

To switch enforcement off without removing the integration, set `action: audit` on both
guards in the gateway config and redeploy. Because the guards fail closed, the two services
must be running for LLM and MCP traffic to flow; both restart automatically on failure. A copy of the gateway config from before this
integration is at `/root/config.before-f5.yaml` on the host.
