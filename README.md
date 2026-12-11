# agentgateway + F5 AI Guardrails

Every LLM prompt and completion that passes through the standalone Solo Enterprise
agentgateway is scanned by F5 AI Guardrails (formerly CalypsoAI). F5 decides; the gateway
enforces: block, redact or pass. Verdicts are logged on both sides and joined by trace id.

```
client ──> agentgateway :4000 ──────────────────────────────> OpenAI / Bedrock / Qwen
               │  guardrails webhook (request and response)
               ▼
        f5-guardrail-adapter 127.0.0.1:8787   (this repo, Python stdlib)
               │  POST /backend/v1/scans
               ▼
        F5 AI Guardrails   https://www.us1.calypsoai.app   project "agentgateway"
```

The adapter exists because the gateway's webhook payloads and the F5 scan API have different
shapes. Using the webhook (rather than routing traffic through F5's inline proxy) covers every
model on the gateway, including Bedrock and the self-hosted Qwen.

For the reasoning, screenshots, a recorded demo and the pros and cons, see
[Why agentgateway matters with F5 AI Guardrails](docs/why-agentgateway-with-f5.md).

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
| MCP traffic | no, the policy is on `llm` only |

## Layout

| Path | Purpose |
|---|---|
| `adapter/f5_guardrail_adapter.py` | The webhook adapter. No third-party packages. |
| `adapter/test_adapter.py` | Unit tests: `python3 -m unittest discover -s adapter` |
| `scripts/f5-setup.py` | Idempotent F5 tenant setup: project and starter scanners |
| `scripts/deploy-adapter.sh` | Push adapter, unit and env file to the gateway host |
| `scripts/smoke-test.sh` | End-to-end check through the gateway |
| `scripts/demo.sh` | Narrated demo: four prompts, then one blocked request in all three logs |
| `systemd/f5-guardrail-adapter.service` | Service unit |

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
          failureMode: failOpen
          action: reject        # audit = record the verdict, never block
      response:
      - webhook:
          target:
            host: 127.0.0.1:8787
          failureMode: failOpen
          action: reject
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
| `F5_FAIL_MODE` | `open` | `open` passes traffic when F5 is unreachable; `closed` rejects with 503 |
| `F5_TIMEOUT` | `5` | Seconds allowed for each F5 scan call |
| `F5_ADAPTER_BIND` | `127.0.0.1:8787` | Listen address |
| `F5_LOG_PAYLOADS` | `0` | `1` logs full webhook bodies, prompts included. Debugging only. |

Behaviour worth knowing:

- Each message text is scanned separately. A text F5 cleared is remembered for 10 minutes
  (by SHA-256, in memory), so conversation history is not rescanned on every turn. Blocked,
  redacted and flagged texts are never remembered.
- Both the gateway (`failureMode: failOpen`) and the adapter (`F5_FAIL_MODE=open`) fail open.
  To fail closed, change both.
- A scan adds roughly 150 to 400 ms per new text.
- One webhook call never waits longer than `F5_TIMEOUT` plus one second in total. When F5 is
  unreachable or returns a server error, the adapter skips F5 for 10 seconds (answering per
  `F5_FAIL_MODE`) instead of making every request wait out the timeout. A slow scan of one
  text does not trigger this.
- Known gap: a very large text (about 100 KB took F5 9 seconds in testing) can exceed
  `F5_TIMEOUT`. With `F5_FAIL_MODE=open` it is then passed unscanned and logged as
  `error_open`. Use `closed`, or raise `F5_TIMEOUT`, where that matters.
- Re-running `scripts/f5-setup.py` only adds missing starter scanners. It does not reset modes
  changed in the F5 console.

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

One request produces records in three places, joined by the trace id:

| Where | How to read it | What it has |
|---|---|---|
| F5 | Console logs, or `GET /backend/v1/prompts?projectId=<project>` | Input, outcome, scanner results. `externalMetadata.source=agentgateway` and `externalMetadata.trace_id` |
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
guards in the gateway config and redeploy. A copy of the gateway config from before this
integration is at `/root/config.before-f5.yaml` on the host.
