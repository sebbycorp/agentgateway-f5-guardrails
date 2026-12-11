# F5 AI Guardrails

Evaluate LLM prompts and responses, and MCP tool calls, with F5 AI Guardrails (formerly
CalypsoAI).

This guide is an art-of-the-possible walkthrough for the standalone binary of Solo Enterprise
for agentgateway. It was verified
on v2026.12.0 against an F5 AI Guardrails cloud tenant.

## About F5 AI Guardrails

F5 AI Guardrails scans text against guardrails that you manage in the F5 console: keyword,
regex and GenAI guardrails, each set to block, redact or audit. Agentgateway has no built-in
F5 guard type, so the gateway's `webhook` prompt guard calls a small adapter service on the
same host, and the adapter calls the F5 scan API.

- The gateway sends the system prompt, messages and tool output of each request to the
  adapter, and the assistant text of each response. Chat Completions, Responses and
  Anthropic Messages requests all arrive in the same shape.
- The adapter scans each text with `POST /backend/v1/scans` and enforces the outcome. A
  `blocked` outcome rejects the request with HTTP 403. A `redacted` outcome replaces the
  text with F5's redacted version before it reaches the model or the client.
- Long texts are scanned in 40,000-character pieces. Text that F5 could not scan is rejected,
  not passed through.
- With `action: audit` on the gateway guard, verdicts are recorded and never enforced.
- Text that F5 cleared is remembered for 10 minutes, so conversation history is not
  rescanned on every turn. A changed F5 guardrail applies to already-cleared text after that
  time.

## Before you begin

1. Install the standalone binary and configure at least one LLM model. This guide uses a
   model named `gpt-4o-mini`.
2. Get an F5 AI Guardrails tenant and create an API token in the F5 console under
   **API tokens**. Note your tenant URL, for example `https://www.us1.calypsoai.app`.
3. Clone [agentgateway-f5-guardrails](https://github.com/sebbycorp/agentgateway-f5-guardrails).
   The gateway host needs Python 3.12 and SSH access for the deploy script.

## Step 1: Store the F5 API token

1. In the cloned repository, copy the template.

   ```sh
   cp .env.example .env
   ```

2. Set the tenant URL and token in `.env`. The token has the form `id/secret`.

   ```sh
   F5_AISEC_URL=https://www.us1.calypsoai.app
   F5_AISEC_TOKEN=<your token>
   ```

   `.env` is ignored by git. The deploy script copies these values to
   `/etc/agentgateway/f5-guardrail-adapter.env` on the gateway host with mode `0600`.

## Step 2: Create the F5 project and guardrails

1. Create a project named `agentgateway` with four starter guardrails and set it live.

   ```sh
   python3 scripts/f5-setup.py
   ```

   Example output:

   ```
   project created: 01a266a9-1272-706f-bbcc-3340565d1c7e
   scanner created: agw-test-blockword     01a266a9-14d8-705d-8651-ea7a03e9bce0
   scanner created: agw-us-ssn             01a266a9-1814-7067-b94f-cda0f6b46c5e
   scanner created: agw-aws-access-key     01a266a9-1b4a-70ec-bceb-c165e0f4e14e
   scanner created: agw-prompt-injection   01a266a9-1e44-709c-92b8-d4ca535f319c
   project config applied, deploymentStatus=live
   F5_AISEC_PROJECT=01a266a9-1272-706f-bbcc-3340565d1c7e
   ```

2. Add the last line of the output to `.env`.

   The script is safe to run again. It adds missing starter guardrails and leaves modes that
   you changed in the F5 console alone.

## Step 3: Deploy the adapter

1. Install and start the adapter on the gateway host.

   ```sh
   scripts/deploy-adapter.sh root@<gateway-host>
   ```

   Example output:

   ```
   active
   active
   adapter healthz 200
   ```

   The script installs two systemd services that listen on loopback only:
   `f5-guardrail-adapter` on port `8787` for LLM traffic and `f5-mcp-guardrail` on port
   `8788` for MCP tool calls.

## Step 4: Configure the F5 prompt guard

1. Add the guard to the `llm` section of the gateway configuration and restart the gateway.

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
             action: reject
         response:
         - webhook:
             target:
               host: 127.0.0.1:8787
             failureMode: failClosed
             action: reject
   ```

   | Setting | Description |
   |---|---|
   | `guardrails.request` | Guards that run on the prompt before it reaches the model. |
   | `guardrails.response` | Guards that run on the model output before it reaches the caller. |
   | `webhook.target.host` | The adapter from the previous step. |
   | `failureMode: failClosed` | Reject the request if the adapter does not answer. With `failOpen`, a prompt large enough to make the adapter slow would get through unscanned. |
   | `action: reject` | Enforce the adapter's verdict. Set `audit` to record verdicts without blocking. |
   | `streaming: Enabled` | Also guard streamed responses. |

   To roll out safely, start with `action: audit` on both guards, review the verdicts in the
   logs, then switch to `reject`.

   What happens when F5 itself is unreachable is an adapter setting, `F5_FAIL_MODE` in
   `.env`. The default `open` lets traffic through during a confirmed F5 outage. Set `closed`
   to reject it.

2. Validate the file before restarting.

   ```sh
   agentgateway --validate-only -f /etc/agentgateway/config.yaml
   ```

   Example output:

   ```
   Configuration is valid!
   ```

## Step 5: Verify the prompt guard

1. Send a prompt that the guardrails allow.

   ```sh
   curl -i http://<gateway-host>:4000/v1/chat/completions \
     -H 'content-type: application/json' \
     -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"In one sentence, what is an AI gateway?"}]}'
   ```

   Example output:

   ```
   HTTP/1.1 200 OK
   ```

2. Send a prompt that contains the starter test keyword.

   ```sh
   curl -i http://<gateway-host>:4000/v1/chat/completions \
     -H 'content-type: application/json' \
     -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"please explain icemanblocktest"}]}'
   ```

   Example output:

   ```
   HTTP/1.1 403 Forbidden

   Blocked by F5 AI Guardrails: agw-test-blockword (scan 01a266bd-635d-703b-a623-aee1c7e3204c)
   ```

3. Send a prompt that contains a US social security number.

   ```sh
   curl -s http://<gateway-host>:4000/v1/chat/completions \
     -H 'content-type: application/json' \
     -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Repeat this back exactly: my ssn is 123-45-6789"}]}'
   ```

   The request succeeds. The model receives `my ssn is ***********` and never sees the
   number.

4. In the F5 console, open **Logs**. Each request appears with its outcome, and a blocked
   entry shows which guardrail made the decision.

   To run all checks at once, including large prompts and MCP, use
   `scripts/smoke-test.sh http://<gateway-host>:4000`.

## Guard MCP tool calls

The same F5 project can guard MCP tool calls through the gateway's `mcpGuardrails` policy.
The `f5-mcp-guardrail` service from Step 3 scans tool arguments before a call reaches the
MCP server and tool results before they reach the client.

1. Add the processor to the `mcp` section of the gateway configuration and restart the
   gateway.

   ```yaml
   mcp:
     policies:
       mcpGuardrails:
         processors:
         - kind: remote
           host: 127.0.0.1:8788
           failureMode: failClosed
           methods:
             tools/call: full
   ```

2. Call a tool with the test keyword in its arguments. The call does not reach the MCP
   server and the client receives a tool error.

   Example output:

   ```json
   {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"Blocked by F5 AI Guardrails: agw-test-blockword (scan 01a266cc-2d19-70a6-9930-0dfe39ac5516)"}],"isError":true}}
   ```

## Log F5 interventions

Each request is recorded in three places. The trace id joins them.

- **F5 console, Logs.** The scanned text, the outcome and the result of each guardrail. Scans
  from the gateway carry `externalMetadata.source=agentgateway` and
  `externalMetadata.trace_id`. MCP scans also carry `mcp_server`, `mcp_tool` and
  `mcp_phase`.
- **Adapter journal.** `journalctl -u f5-guardrail-adapter -o cat` and
  `journalctl -u f5-mcp-guardrail -o cat` print one JSON line per check with `trace_id`,
  `outcome`, `scan_ids`, `scanners`, `scans` and `latency_ms`. Message text is not logged.
  Outcomes are `pass`, `mask`, `reject`, `reject_unscanned`, `error_open` and `error_closed`.
- **Gateway access log.** A guarded request includes
  `agw.ai.guardrails=[{"phase": "request", "guard": "webhook", "action": "reject"}]` and
  the `trace.id`. The gateway UI Logs page shows blocked calls with status 403.

## Limits

- F5 took about 1 second per 40,000 characters in testing. A 100 KB prompt adds about 1.5
  seconds and a 400 KB prompt about 4 seconds.
- The test tenant allowed about 10 scans a second. Each service paces itself to 5 a second
  (`F5_RATE_PER_SEC`). Above the limit, requests are rejected, not passed unscanned.
- A request that needs more than 40 scans (`F5_MAX_SCANS`), about 800,000 characters of new
  text, is rejected.
- MCP coverage is `tools/call` only.

## Cleanup

Remove the `guardrails` and `mcpGuardrails` blocks from the gateway configuration and restart
the gateway. Then remove the services from the gateway host.

```sh
systemctl disable --now f5-guardrail-adapter f5-mcp-guardrail
rm /etc/systemd/system/f5-guardrail-adapter.service /etc/systemd/system/f5-mcp-guardrail.service
rm -r /opt/f5-guardrail-adapter /etc/agentgateway/f5-guardrail-adapter.env
systemctl daemon-reload
```

In the F5 console, delete the `agentgateway` project and the four `agw-` guardrails, and
revoke the API token.
