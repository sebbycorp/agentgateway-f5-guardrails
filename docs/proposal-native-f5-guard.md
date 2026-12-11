# Proposal: a native F5 AI Guardrails guard in agentgateway

Status: proposal, 2026-12-11. Nothing in the "Proposed configuration" section exists today.
Everything under "What we measured" was observed on a lab gateway (Solo Enterprise for
agentgateway standalone v2026.12.0) against an F5 AI Guardrails cloud tenant.

## Summary

Agentgateway has built-in prompt guards for several providers: OpenAI moderation, AWS
Bedrock Guardrails, Google Model Armor, Azure Content Safety and, in the Kubernetes
enterprise edition, CrowdStrike AIDR. Each is one block of policy and the gateway calls the
provider directly.

F5 AI Guardrails has no built-in guard. To use it we run an adapter between the gateway's
`webhook` guard and the F5 scan API. It works and is tested, but it is an extra service in
the request path that customers must deploy, monitor and trust.

We propose adding `f5AiGuardrails` as a native guard type. The adapter in this repository is
a working reference for its behaviour.

## Why it is worth doing

- **One block of config instead of a service.** The CrowdStrike integration is a policy and
  a secret. The F5 integration today is a policy, two systemd services, an env file and a
  deploy script.
- **No extra hop or failure point.** The adapter sits in the critical path. The gateway must
  fail closed toward it, so an adapter crash stops LLM traffic.
- **Better context for free.** A native guard can pass the caller identity, model and
  provider to F5 from the gateway's own request context. The webhook guard hands the adapter
  only message text and a trace header, so F5 attributes every scan to one token owner.
- **A familiar vendor.** F5 AI Guardrails (formerly CalypsoAI) comes from a vendor that many
  network and security teams already run in front of their applications.

## Proposed configuration

Modelled on the existing `crowdStrikeAidr` guard.

Kubernetes:

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: openai-f5-guardrails
  namespace: agentgateway-system
spec:
  targetRefs:
  - group: enterpriseagentgateway.solo.io
    kind: EnterpriseAgentgatewayBackend
    name: openai
  backend:
    ai:
      entPromptGuard:
        streaming: Enabled
        request:
        - f5AiGuardrails:
            action: Reject
            failureMode: FailClosed
            baseUrl: https://www.us1.calypsoai.app
            project: 01a266a9-1272-706f-bbcc-3340565d1c7e
            externalMetadata:
              user: jwt.sub
              source_ip: string(source.address)
          policies:
            auth:
              secretRef:
                name: f5-ai-guardrails-token
        response:
        - f5AiGuardrails:
            action: Audit
            baseUrl: https://www.us1.calypsoai.app
            project: 01a266a9-1272-706f-bbcc-3340565d1c7e
          policies:
            auth:
              secretRef:
                name: f5-ai-guardrails-token
```

Standalone:

```yaml
llm:
  policies:
    guardrails:
      request:
      - f5AiGuardrails:
          baseUrl: https://www.us1.calypsoai.app
          project: 01a266a9-1272-706f-bbcc-3340565d1c7e
          failureMode: failClosed
          action: reject
```

| Setting | Description |
|---|---|
| `baseUrl` | The F5 tenant URL. Tenants are regional. |
| `project` | The F5 project whose guardrail configuration applies. Omitted means the tenant's global project. |
| `action` | `Reject` enforces F5's outcome. `Audit` records it. |
| `failureMode` | What to do when F5 is unreachable. See "Failure handling" for why this must not cover a failed scan of one input. |
| `externalMetadata` | CEL expressions sent to F5 with each scan. F5 allows up to 10 keys. |
| `policies.auth` | The F5 API token, sent as `Authorization: Bearer <token>`. |

## The F5 API the guard would call

`POST {baseUrl}/backend/v1/scans`, verified:

```json
{
  "input": "text to scan",
  "project": "<project uuid>",
  "scanDirection": "request",
  "flagOnly": false,
  "verbose": true,
  "externalMetadata": {"source": "agentgateway", "trace_id": "..."}
}
```

- `flagOnly` defaults to `true`, in which case nothing is ever `blocked`. The guard must send
  `false`.
- `scanDirection` is `request` or `response` and selects which guardrails apply.
- The response has `id`, `redactedInput` and `result.outcome`.

| F5 `result.outcome` | Guard behaviour |
|---|---|
| `cleared` | Pass. |
| `flagged` | Pass, and record it. An audit-mode guardrail triggered. |
| `redacted` | Replace the text with `redactedInput`. |
| `blocked` | Reject with HTTP 403 and name the guardrails that triggered. |

With `verbose: true` the response lists each guardrail result (`result.scannerResults[]`,
where `outcome: failed` means it triggered) and the guardrail names under
`scanners.scanners`, which is a map keyed by guardrail id.

F5 also has `POST /backend/v1/scans/raw/{format}` for `openai-chat-request`,
`openai-chat-sse`, `openai-responses-request` and `openai-responses-sse`. It takes a provider
request or response body and returns it with the result applied. This may suit a native guard
better than scanning text by text. We have not tested it.

## What we measured

These shaped the adapter and would shape a native guard.

- **Scan time grows with input size:** about 0.4 s at 8,000 characters, 1.05 s at 40,000,
  1.9 s at 80,000 and 3.7 s at 150,000.
- **Rate limit:** the tenant returned HTTP 429 above roughly 10 scans a second, with no
  rate-limit headers. Of 24 scans sent 8 at a time, 14 were rejected.
- **Regex redaction preserved length** (an SSN became eleven asterisks). We do not know that
  this holds for every guardrail type.
- **The gateway gives a webhook guard about 10 seconds** before it applies its failure mode.
- **One false positive pattern:** an untuned GenAI prompt-injection guardrail blocked search
  queries about prompt injection.

## Failure handling: the part that is easy to get wrong

Our first version failed open whenever a scan failed. That made padding a prompt a way
around the guardrail: a 100 KB prompt took longer than the timeout, the scan failed, and the
text went through. Automated review then found several more ways to reach the fail-open
path through input. The rules we ended with:

1. **A failed scan is not an outage.** Timeout, HTTP error of any status, rate limit or
   malformed answer means this text was not scanned, and it is rejected whatever the failure
   mode says.
2. **An outage is confirmed independently.** After a failure, send a fixed, tiny probe scan.
   Only when two probes a second apart both fail is F5 treated as down and the failure mode
   applied.
3. **Split long inputs.** We scan 40,000-character pieces and rescan each boundary with 2,000
   characters either side, then put redactions back in place.
4. **Pace calls and retry 429** with backoff. If it still fails, rule 1 applies.
5. **Cap the work.** A request needing more scans than the budget is rejected up front.
6. **Cache cleared text briefly** so conversation history is not rescanned every turn. This
   delays a changed F5 guardrail by the cache time for text already cleared.

A native guard has an advantage here: it knows the request size before it calls F5 and can
choose a timeout to match, and it can use the raw-format endpoint to scan a whole request in
one call.

## MCP

The adapter also implements the gateway's ExtMcp gRPC processor so that F5 scans MCP tool
arguments and tool results. A native guard could offer the same through `mcpGuardrails`
without a separate gRPC service. Tool results are scanned with request-side guardrails,
because a tool result is input to the model and is where injected instructions arrive.

## Open questions

- Does F5 publish rate limits and a maximum input size, and can they be raised per tenant?
- Is the raw-format endpoint the better integration point, and does it handle streaming
  responses chunk by chunk?
- Does F5 offer a self-hosted or in-region scanner, so prompts need not leave the customer's
  network?
- Should caller identity map to an F5 user, so F5's per-user reporting works, or stay in
  `externalMetadata`?
- F5 has an "agentic" project type and agent sessions. Do they fit MCP traffic better than
  plain scans?

## What exists today

- `adapter/f5_guardrail_adapter.py`: the webhook adapter, Python standard library only.
- `adapter/f5_mcp_guardrail.py`: the ExtMcp processor.
- 70 unit tests and a 24-case end-to-end smoke test, all passing on the lab gateway.
- [Integration guide](guide-f5-ai-guardrails.md) and a
  [write-up with screenshots and a recorded demo](why-agentgateway-with-f5.md).

It is a tested lab integration, not a production deployment: single host, no redundancy, no
load testing, and the gateway's own endpoints are unauthenticated.

## The ask

1. Agree whether a native `f5AiGuardrails` guard belongs on the roadmap.
2. If so, review the failure-handling rules above before implementation. They are the part
   we got wrong first.
3. Until then, decide whether the adapter should be published as a supported sample.
