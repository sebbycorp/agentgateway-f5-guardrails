# Why agentgateway matters with F5 AI Guardrails

F5 AI Guardrails decides whether a prompt or a response is safe. That decision is only worth
something if every prompt and every response is actually put in front of it. agentgateway is
the place where that happens: one enforcement point that all AI traffic already passes
through, whatever the model, provider or client.

This is an art-of-the-possible demonstration. This page covers what we built, the evidence
that it works, and the pros and cons. Everything under "Evidence" was captured on 2026-12-11 from a lab gateway running Solo
Enterprise for agentgateway v2026.12.0 against an F5 AI Guardrails tenant.

## The problem with guardrails on their own

A guardrail service is a policy engine. It needs something to call it. There are three places
to put that call:

| Where the call lives | What happens in practice |
|---|---|
| In each application (SDK) | Every team has to add it, keep it updated and not skip it. Coverage depends on discipline. Coding assistants and third-party tools cannot be changed at all. |
| F5's inline proxy | Traffic is routed through F5 to the provider. Works for the providers it supports (OpenAI, Anthropic and Google formats). Provider keys move into F5, and it cannot reach a model on a private network. |
| The AI gateway | The gateway already sits in front of every model. It calls F5 for every request and enforces the answer. Applications do not change. |

In our lab the gateway fronts 14 OpenAI models, three Claude models on AWS Bedrock and a
self-hosted Qwen model on a private address. The inline proxy could cover the first group
only. The gateway covers all of them with one policy block.

## What each side brings

**F5 AI Guardrails brings the policy.**
- Scanners managed in one place: keyword, regex and GenAI scanners, each set to block, redact
  or audit.
- A security team can change policy in the F5 console with no gateway change and no redeploy.
  It applies to new text immediately, and to text the adapter already cleared within about
  ten minutes (the adapter's cache time, configurable).
- A central record of every scan with its outcome.

**agentgateway brings the enforcement and the context.**
- Every model behind one endpoint, so one policy covers all of them, including models F5
  cannot reach itself.
- Every client API. Chat Completions, the Responses API (used by Codex) and the Anthropic
  Messages API all reach the guardrail in the same normalized shape. The guardrail integration
  is written once.
- Both directions, including streamed responses.
- Provider credentials stay in the gateway. F5 never holds them.
- An audit mode per guard, so a policy can be observed on live traffic before it blocks
  anything.
- A choice of what happens when the guardrail is unreachable: fail open or fail closed. This
  build fails closed at the gateway, and nothing passes unscanned while F5 is reachable.
- The rest of the control plane around the same request: API keys, budgets, cost tracking,
  rate limits, and a trace id that ties the guardrail verdict to the model call.

Put together: F5 says what is allowed, the gateway makes sure nothing gets around it, and
the two logs can be joined on one trace id.

## How it is wired

```
client ──> agentgateway ───────────────────────────────> OpenAI / Bedrock / self-hosted Qwen
               │  guardrails webhook (request and response)
               ▼
        f5-guardrail-adapter  (about 350 lines of Python, standard library only)
        f5-mcp-guardrail      (MCP tool calls, same idea over gRPC)
               │  POST /backend/v1/scans
               ▼
        F5 AI Guardrails  (project "agentgateway", four starter scanners)
```

The adapter exists because the gateway's webhook payload and the F5 scan API have different
shapes. It scans each message, maps the F5 outcome to pass, mask or reject, and writes one
log line per call.

## Evidence

### The demo

`scripts/demo.sh` sends four prompts to three different providers, then follows one blocked
request through all three logs.

![Recorded demo](media/demo.gif)

A higher quality copy is at [`media/demo.mp4`](media/demo.mp4). The final frame:

![Demo output](media/demo-terminal.png)

What it shows:

1. A normal prompt to OpenAI passes.
2. A banned keyword sent to Claude on Bedrock is rejected with HTTP 403 in about 160 ms. The
   model is never called.
3. A prompt injection attempt sent to the self-hosted Qwen model is rejected by F5's GenAI
   scanner.
4. A prompt containing a US social security number is redacted. The model receives, and
   repeats back, only the mask.
5. The blocked request appears in the adapter log, the gateway log and the F5 log with the
   same trace id.

### In the gateway

The guardrail is visible in the gateway UI as a request guard and a response guard on all LLM
models.

![Gateway guardrails page](media/gateway-guardrails.png)

Each guard has a target, a failure mode and an action. Switching between observing and
enforcing is the Action field.

![Webhook guard settings](media/gateway-guardrail-webhook-config.png)

The same thing as configuration. This block is the whole gateway-side change.

![Guardrails block in the gateway config](media/gateway-raw-config-guardrails.png)

It applies to every model the gateway serves, whatever the provider.

![Models served by the gateway](media/gateway-models.png)

The Logs page shows passed (200) and blocked (403) calls side by side, across providers.
Blocked calls have no token count and no cost, because the model was never reached. Note the
prompt column on the redacted rows: the gateway's own log holds the masked text, not the SSN.

![Gateway logs](media/gateway-logs.png)

Opening a blocked call shows why it failed.

![Gateway log detail](media/gateway-log-detail.png)

The same request in Jaeger: the guardrail call is its own span inside the request trace, so
the time it adds is measured on every call.

![Jaeger trace](media/jaeger-trace.png)

### In F5

The F5 project that the gateway scans against. Security owns this screen: each guardrail's
direction and mode can be changed here with no gateway change.

![F5 project guardrails](media/f5-project.png)

Every scan the gateway sends is in the F5 prompt history with its outcome. The redacted rows
show the masked text.

![F5 prompt history](media/f5-logs.png)

Opening a blocked entry shows which guardrail made the decision. Here the GenAI
prompt-injection guardrail blocked while the other three passed.

![F5 log detail](media/f5-log-detail.png)

The F5 dashboard counts the scans and charts blocks per guardrail.

![F5 dashboard](media/f5-dashboard.png)

F5 also ships its own guardrail packages (PII in several languages, EU AI Act, restricted
topics, adversarial attacks). None are enabled in this lab yet; turning them on needs no
change on the gateway side.

![F5 guardrail packages](media/f5-guardrail-packages.png)

The user email in these screenshots was replaced with a placeholder before capture.

### MCP tool calls

The same F5 project also guards MCP. The gateway's `mcpGuardrails` policy sends every
`tools/call` on its `/mcp` endpoint to a second small service, which scans the tool arguments
before the call leaves and the tool result before it comes back. Tested against the
`solo-search` documentation MCP server (search.solo.io):

| Case | Result |
|---|---|
| Normal search | passes, result returned |
| Banned keyword in the tool arguments | call never reaches the MCP server; client gets a tool error naming the guardrail |
| SSN in the tool arguments | masked before the call is sent upstream |
| Docs page containing an example SSN | masked in the tool result before the client sees it |
| Tool result containing a blocked phrase | result withheld, client gets an error naming the guardrail |
| Processor stopped | tool calls are refused (fail closed) |

The last two matter most for agents. A tool result is text that goes straight into the
model's context, so it is where instructions planted in a web page or document arrive. Here
it is checked by the same policy as a user prompt, with the MCP server and tool name recorded
in F5.

One thing this surfaced: searches *about* prompt injection (for example "prompt guard
jailbreak examples") were blocked by the untuned GenAI prompt-injection guardrail. That is a
false positive, and a good example of why the audit-first rollout matters.

### Test results

| Check | Result |
|---|---|
| End-to-end smoke test: 6 cases on each of 3 providers, 3 large-prompt cases, 3 MCP cases | 24 of 24 pass |
| Unit tests | 66 pass |
| Blocked word in a model's reply (response side) | rejected, HTTP 403 |
| Streamed responses | scanned |
| Responses API and Anthropic Messages API | covered |
| Blocked word buried in a 100 KB and a 400 KB prompt | rejected, HTTP 403 |
| Clean 100 KB and 400 KB prompts | pass |
| 1.6 MB prompt (too large to scan in time) | rejected, HTTP 403 |
| Adapter or MCP processor stopped | requests rejected (fail closed) |

## Pros

- **Complete coverage with no application changes.** Every model on the gateway is guarded,
  including Bedrock and a self-hosted model. Clients keep using the same endpoint.
- **One integration for every client API.** Chat Completions, Responses and Messages are
  normalized before the guardrail sees them.
- **Both directions.** Prompts are checked before the model is called; replies are checked
  before the client sees them.
- **Blocked requests cost nothing.** A rejected prompt never reaches the provider.
- **Redaction happens before anything is stored or sent.** The model, the provider and the
  gateway's own prompt log only see the mask.
- **Policy and enforcement are owned separately.** Security changes scanners in F5; the
  platform team owns the gateway. Neither waits on the other.
- **Safe rollout.** We ran in audit mode first, confirmed the verdicts, then switched to
  enforce with a one-word config change.
- **Joined logs.** One trace id links the F5 scan, the adapter line, the gateway log entry
  and the Jaeger trace.
- **Provider keys stay put.** They remain in the gateway and are never given to F5.

## Cons and open gaps

- **Added latency.** Each new piece of text costs one F5 call. We measured roughly 150 to
  400 ms per call from the lab to the F5 cloud tenant. Text that F5 cleared is cached for ten
  minutes, so conversation history is not rescanned every turn.
- **Large prompts are slower and capped.** Long texts are scanned in 40,000-character pieces.
  F5 took about 1 second per piece and allowed about 10 scans a second on this tenant, so a
  100 KB prompt adds about 1.5 seconds, 400 KB about 4 seconds, and anything needing more
  than roughly 800,000 characters of new text is rejected. An earlier version let text
  through when a scan timed out, which made padding a prompt a way around the guardrail.
  That is closed: text F5 could not scan is rejected.
- **F5's rate limit is a ceiling on the whole gateway.** About 10 scans a second, shared by
  all traffic, with one scan for each new prompt and each response. Under heavier load
  requests are rejected, not passed unscanned. Real use needs a higher limit from F5.
- **Effect on streaming is not measured.** Streamed replies are scanned, but we did not
  measure what that does to time to first token.
- **An adapter to own.** The gateway and F5 do not speak the same format, so there is a small
  service to deploy, monitor and keep current with both APIs.
- **Prompts leave your network.** Every prompt and reply is sent to the F5 cloud tenant for
  scanning. That includes traffic to a self-hosted model that would otherwise stay inside.
- **The guardrail is now in the critical path.** The gateway fails closed, so the two local
  services must be running for LLM and MCP traffic to flow. Only a confirmed F5 outage can
  fail open, and that is a setting.
- **No caller identity in F5 yet.** F5 logs show the source and the trace id but not which
  user, API key or model the scan was for. Its User column shows the owner of the API token
  on every row. The gateway can forward these; it is not wired up.
- **The gateway UI does not show the scanner name.** It shows "request rejected by webhook
  guardrail". The scanner name is in the HTTP response body, the adapter log and F5.
- **Scanners are a starter set.** Four demo scanners, untuned, and none of F5's built-in
  packages enabled. The GenAI prompt-injection
  scanner in particular has not been tested for false positives on real traffic.
- **MCP coverage is `tools/call` only.** Tool lists, prompts and resources are not scanned,
  the MCP endpoint still has no authentication, and the response phase carries no trace id.
- **Policy changes lag for cached text.** Text the adapter already cleared is not rescanned
  for up to ten minutes, so a new guardrail does not apply to it straight away.
- **Not covered.** Image generation is outside this integration today.

## Three ways to place the guardrail, compared

| | SDK in each app | F5 inline proxy | agentgateway + F5 |
|---|---|---|---|
| Application changes | every app | base URL and key per app | none |
| Works for tools you cannot modify | no | if they allow a custom base URL | yes |
| Self-hosted or private models | yes | no | yes |
| AWS Bedrock | yes | not through the inline formats | yes |
| Who holds provider keys | each app | F5 | the gateway |
| Extra component to run | none | none | a small adapter |
| Keys, budgets, cost and rate limits in the same place | no | no | yes |
| Audit-then-enforce switch | per app | per scanner in F5 | per guard in the gateway, and per scanner in F5 |

## Reproduce it

See the [README](../README.md) for setup. Then:

```bash
scripts/smoke-test.sh     # 18 pass/fail checks
scripts/demo.sh           # the narrated run recorded above
```
