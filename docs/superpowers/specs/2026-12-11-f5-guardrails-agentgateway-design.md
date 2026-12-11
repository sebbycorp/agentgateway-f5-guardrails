# F5 AI Guardrails + agentgateway standalone: design

Date: 2026-12-11. Status: approved in conversation ("build me a plan and lets make it happen").

## Intent

Every prompt and response passing through the standalone Solo Enterprise agentgateway
(`172.16.10.240:4000`, v2026.12.0) is checked by F5 AI Guardrails (CalypsoAI tenant
`https://www.us1.calypsoai.app`). Violations are blocked or redacted. Verdicts are visible
in the logs on both sides.

## Goals

- Guardrails apply to every LLM model on the gateway: OpenAI, Bedrock and the local Qwen.
- Block, redact and audit outcomes from F5 are honoured by the gateway.
- Each scan is logged in F5; each verdict is logged on the gateway host with the F5 scan id.
- Reproducible: F5 tenant setup, adapter deploy and smoke test are scripts in this repo.

## Non-goals

- Guarding MCP traffic or image generation (passthrough models).
- Shipping logs to a SIEM. Not asked for.
- Kubernetes packaging.

## Anti-goals

- The F5 token or any other secret in git.
- An F5 outage taking the gateway down for every client.

## Approaches

1. **Webhook adapter (chosen).** The gateway's `promptGuard` webhook calls a small adapter on
   the same host; the adapter calls F5 `POST /backend/v1/scans`. Covers every model because
   the gateway still talks to the providers itself. Costs one small service to run.
2. **Inline proxy.** Point gateway models at F5's `/openai/{provider}` endpoint. No adapter,
   but F5 inline only speaks OpenAI, Anthropic and Google, needs the provider keys stored in
   F5, and cannot reach the Qwen box on a private address. Covers only the OpenAI models.
3. **Direct webhook to F5.** Not possible: the gateway's webhook request and response shapes
   differ from the F5 scan API.

## Design

- **Adapter** (`adapter/f5_guardrail_adapter.py`): Python 3.12 standard library only (the host
  has Python 3.12.3 and no package manager set up). Listens on `127.0.0.1:8787`. Serves
  `POST /request`, `POST /response`, `GET /healthz`.
  - Extracts each text item from the webhook payload and scans each one with F5
    (`flagOnly:false`, `verbose:true`, project id, `scanDirection`).
  - Verdict mapping: any `blocked` -> reject (403, body names the scanners); any redaction
    (`redactedInput` differs from the input) -> mask with the redacted text; otherwise pass.
  - Cleared texts are cached by SHA-256 for 10 minutes so conversation history is not
    rescanned every turn. Blocked and redacted results are never cached.
  - F5 call timeout 5 s. On F5 error the adapter answers per `F5_FAIL_MODE`
    (`open` default, `closed`).
  - One JSON log line per webhook call to stdout (journald): direction, outcome, F5 scan ids,
    triggered scanner names, text count, cache hits, latency.
- **Gateway** (`config/config.yaml` in `agentgateway-enterprise-standalone`):
  `llm.policies.ai.promptGuard` with a `webhook` guard on request and response, target
  `127.0.0.1:8787`, `failureMode: failOpen`. Rolled out with `action: audit` first, then
  `reject`.
- **F5 tenant** (`scripts/f5-setup.py`, idempotent): project `agentgateway`, set `live`, with
  scanners: keyword test word (block), US SSN regex (redact), AWS access key regex (block),
  GenAI prompt-injection scanner (block).
- **Secrets:** `F5_AISEC_URL`, `F5_AISEC_TOKEN`, `F5_AISEC_PROJECT` in
  `/etc/agentgateway/f5-guardrail-adapter.env` (mode 0600) on the host, and a gitignored
  `.env` locally.

## Calls made on the user's behalf

- Python standard library, no framework: nothing to install on the LXC.
- Fail open by default: a lab gateway used by Codex should survive an F5 outage.
- Adapter code lives in this repo; the gateway config change lives in the standalone repo.
- Starter scanner set is a demo baseline, to be tuned in the F5 console.

## Left to the builder

- The exact webhook wire format of this gateway build: capture real payloads in audit mode
  before enforcing.
- Whether streaming responses can be guarded (`promptGuard.streaming`); enable if it works
  with Codex, otherwise document the gap.
