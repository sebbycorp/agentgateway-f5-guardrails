#!/usr/bin/env python3
"""agentgateway prompt-guard webhook -> F5 AI Guardrails (CalypsoAI) scan API.

The gateway POSTs to /request (prompts) and /response (completions). Each text in
the payload is scanned with F5; the result is translated to the gateway's
pass / mask / reject action. Standard library only.
"""
import copy
import hashlib
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 32 * 1024 * 1024
MAX_SCAN_THREADS = 8


@dataclass
class Verdict:
    path: tuple
    outcome: str  # cleared | flagged | redacted | blocked | error
    redacted: str | None = None
    scan_id: str | None = None
    scanners: list = field(default_factory=list)


# --- payload translation -------------------------------------------------

def _holders(direction, payload):
    """Yield (path_prefix, message_dict) for each message that may carry text."""
    body = payload.get("body") if isinstance(payload, dict) else None
    if not isinstance(body, dict):
        return
    if direction == "request":
        items = body.get("messages")
        if isinstance(items, list):
            for i, m in enumerate(items):
                if isinstance(m, dict):
                    yield ("messages", i), m
    else:
        items = body.get("choices")
        if isinstance(items, list):
            for i, c in enumerate(items):
                m = c.get("message") if isinstance(c, dict) else None
                if isinstance(m, dict):
                    yield ("choices", i), m


def extract_texts(direction, payload):
    out = []
    for prefix, msg in _holders(direction, payload):
        content = msg.get("content")
        if isinstance(content, str):
            if content.strip():
                out.append((prefix, content))
        elif isinstance(content, list):
            for j, part in enumerate(content):
                if isinstance(part, dict) and isinstance(part.get("text"), str) and part["text"].strip():
                    out.append((prefix + (j,), part["text"]))
    return out


def apply_redactions(payload, redactions):
    body = copy.deepcopy(payload["body"])
    for path, text in redactions.items():
        item = body[path[0]][path[1]]
        msg = item if path[0] == "messages" else item["message"]
        if len(path) == 2:
            msg["content"] = text
        else:
            msg["content"][path[2]]["text"] = text
    return body


def build_action(direction, payload, verdicts):
    blocked = [v for v in verdicts if v.outcome == "blocked"]
    if blocked:
        names = []
        for v in blocked:
            for n in v.scanners:
                if n not in names:
                    names.append(n)
        msg = "Blocked by F5 AI Guardrails: %s (scan %s)" % (", ".join(names) or "policy", blocked[0].scan_id)
        return {"action": {"body": msg, "status_code": 403, "reason": msg}}
    redactions = {v.path: v.redacted for v in verdicts if v.redacted is not None}
    if redactions:
        return {"action": {"body": apply_redactions(payload, redactions),
                           "reason": "Redacted by F5 AI Guardrails"}}
    return {"action": {"reason": "Cleared by F5 AI Guardrails"}}


# --- F5 client -----------------------------------------------------------

class F5Client:
    def __init__(self, base_url, token, project, timeout=5.0, breaker=10.0):
        self.url = base_url.rstrip("/") + "/backend/v1/scans"
        self.token = token
        self.project = project
        self.timeout = timeout
        # After an F5 failure, skip F5 for `breaker` seconds so a dead tenant
        # does not make every request wait out the timeout.
        self.breaker = breaker
        self._down_until = 0.0

    def scan(self, text, direction, metadata):
        if time.monotonic() < self._down_until:
            return Verdict(path=(), outcome="error")
        req = {"input": text, "scanDirection": direction, "flagOnly": False, "verbose": True}
        if self.project:
            req["project"] = self.project
        if metadata:
            req["externalMetadata"] = metadata
        http_req = urllib.request.Request(
            self.url, data=json.dumps(req).encode(), method="POST",
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(http_req, timeout=self.timeout) as resp:
                data = json.load(resp)
            result = data.get("result") or {}
            names = {}
            cfg = data.get("scanners") or {}
            if isinstance(cfg, dict):
                for key in ("scanners", "forcedScanners"):
                    group = cfg.get(key) or []
                    for s in (group.values() if isinstance(group, dict) else group):
                        if isinstance(s, dict) and s.get("id"):
                            names[s["id"]] = s.get("name") or s["id"]
            hit = [names.get(r.get("scannerId"), r.get("scannerId") or "unknown")
                   for r in result.get("scannerResults") or [] if r.get("outcome") == "failed"]
            redacted = data.get("redactedInput")
            if not isinstance(redacted, str) or redacted == text:
                redacted = None
            outcome = result.get("outcome")
            if outcome not in ("cleared", "flagged", "redacted", "blocked"):
                raise ValueError("unexpected F5 outcome: %r" % (outcome,))
            if outcome == "redacted" and redacted is None:
                raise ValueError("F5 outcome is redacted but redactedInput is unchanged")
            return Verdict(path=(), outcome=outcome, redacted=redacted, scan_id=data.get("id"), scanners=hit)
        except Exception as e:  # network, timeout, HTTP error, bad JSON
            # Open the breaker only when F5 itself is unreachable or failing. A slow or
            # rejected scan of one text (for example a very large one) must not switch
            # scanning off for every other request.
            if isinstance(e, urllib.error.HTTPError):
                down = e.code >= 500
            elif isinstance(e, urllib.error.URLError):
                down = not isinstance(e.reason, TimeoutError)
            else:
                down = False
            if down:
                self._down_until = time.monotonic() + self.breaker
            log({"event": "f5_error", "breaker_opened": down, "input_chars": len(text),
                 "error": "%s: %s" % (type(e).__name__, e)})
            return Verdict(path=(), outcome="error")


class ClearedCache:
    """Remembers texts F5 cleared without changes, so history is not rescanned."""

    def __init__(self, ttl=600, max_items=5000):
        self.ttl, self.max_items = ttl, max_items
        self._d = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _key(direction, text):
        return direction + ":" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()

    def get(self, direction, text):
        k = self._key(direction, text)
        with self._lock:
            exp = self._d.get(k)
            if exp is None:
                return False
            if exp < time.monotonic():
                del self._d[k]
                return False
            self._d.move_to_end(k)
            return True

    def put(self, direction, text):
        with self._lock:
            self._d[self._key(direction, text)] = time.monotonic() + self.ttl
            self._d.move_to_end(self._key(direction, text))
            while len(self._d) > self.max_items:
                self._d.popitem(last=False)


_pool = ThreadPoolExecutor(max_workers=MAX_SCAN_THREADS * 4)


def trace_id_from(traceparent):
    """Trace id from a W3C traceparent header, or None."""
    parts = (traceparent or "").split("-")
    if len(parts) == 4 and len(parts[1]) == 32:
        return parts[1]
    return None


def scan_all(texts, direction, client, cache, meta, deadline=None):
    """Scan (path, text) pairs with F5 under one overall deadline.

    Returns (verdicts, cache_hits). Texts F5 already cleared are skipped. Anything
    unfinished or failed comes back as an `error` verdict.
    """
    todo, hits = [], 0
    for path, text in texts:
        if cache.get(direction, text):
            hits += 1
        else:
            todo.append((path, text))

    def one(item):
        path, text = item
        v = client.scan(text, direction, meta)
        v.path = path
        if v.outcome == "cleared" and v.redacted is None and not v.scanners:
            cache.put(direction, text)
        return v

    futures = [(_pool.submit(one, item), item) for item in todo]
    wait([f for f, _ in futures], timeout=deadline)
    verdicts = []
    for f, (path, _) in futures:
        if f.done() and f.exception() is None:
            verdicts.append(f.result())
        else:
            f.cancel()
            verdicts.append(Verdict(path=path, outcome="error"))
    return verdicts, hits


def evaluate(direction, payload, client, cache, fail_mode, trace_id=None, deadline=None):
    start = time.monotonic()
    texts = extract_texts(direction, payload)
    meta = {"source": "agentgateway"}
    if trace_id:
        meta["trace_id"] = trace_id
    verdicts, hits = scan_all(texts, direction, client, cache, meta, deadline)
    action = build_action(direction, payload, verdicts)
    errors = any(v.outcome == "error" for v in verdicts)
    if "status_code" in action["action"]:
        outcome = "reject"
    elif errors and fail_mode == "closed":
        msg = "F5 AI Guardrails unavailable"
        action = {"action": {"body": msg, "status_code": 503, "reason": msg}}
        outcome = "error_closed"
    elif errors:
        outcome = "error_open"
    elif "body" in action["action"]:
        outcome = "mask"
    else:
        outcome = "pass"
    scanners = []
    for v in verdicts:
        for n in v.scanners:
            if n not in scanners:
                scanners.append(n)
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "direction": direction,
        "trace_id": trace_id,
        "outcome": outcome,
        "scan_ids": [v.scan_id for v in verdicts if v.scan_id],
        "scanners": scanners,
        "texts": len(texts),
        "cache_hits": hits,
        "latency_ms": round((time.monotonic() - start) * 1000),
    }
    return action, record


# --- HTTP server ---------------------------------------------------------

_log_lock = threading.Lock()


def log(record):
    with _log_lock:
        sys.stdout.write(json.dumps(record) + "\n")
        sys.stdout.flush()


def make_server(addr, client, cache, fail_mode, log_payloads=False, deadline=None):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, status, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                self._send(200, b"ok", "text/plain")
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            direction = {"/request": "request", "/response": "response"}.get(self.path.split("?")[0])
            if self.headers.get("Content-Length") is None:
                self.close_connection = True  # unknown body length: do not reuse the connection
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                self.close_connection = True
                return self._send(413, {"error": "bad or too large body"})
            raw = self.rfile.read(n)
            if direction is None:
                return self._send(404, {"error": "not found"})
            try:
                payload = json.loads(raw)
                if not isinstance(payload, dict):
                    raise ValueError("payload is not an object")
            except ValueError as e:
                log({"event": "bad_request", "path": self.path, "error": str(e)})
                return self._send(400, {"error": "invalid JSON"})
            if log_payloads:
                log({"event": "payload", "path": self.path, "headers": dict(self.headers), "payload": payload})
            try:
                action, record = evaluate(direction, payload, client, cache, fail_mode,
                                          trace_id=trace_id_from(self.headers.get("traceparent")),
                                          deadline=deadline)
            except Exception as e:  # never leave the gateway without an answer
                closed = fail_mode == "closed"
                msg = "F5 AI Guardrails unavailable"
                action = ({"action": {"body": msg, "status_code": 503, "reason": msg}} if closed
                          else {"action": {"reason": "Guardrail adapter error, failing open"}})
                record = {"event": "adapter_error", "direction": direction,
                          "outcome": "error_closed" if closed else "error_open",
                          "error": "%s: %s" % (type(e).__name__, e)}
            log(record)
            if log_payloads:
                log({"event": "action", "action": action})
            self._send(200, action)

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(addr, Handler)


def main():
    missing = [k for k in ("F5_AISEC_URL", "F5_AISEC_TOKEN") if not os.environ.get(k)]
    if missing:
        sys.exit("missing environment: " + ", ".join(missing))
    fail_mode = os.environ.get("F5_FAIL_MODE", "open").lower()
    if fail_mode not in ("open", "closed"):
        sys.exit("F5_FAIL_MODE must be open or closed")
    host, _, port = os.environ.get("F5_ADAPTER_BIND", "127.0.0.1:8787").rpartition(":")
    timeout = float(os.environ.get("F5_TIMEOUT", "5"))
    client = F5Client(os.environ["F5_AISEC_URL"], os.environ["F5_AISEC_TOKEN"],
                      os.environ.get("F5_AISEC_PROJECT") or None, timeout=timeout)
    srv = make_server((host, int(port)), client,
                      ClearedCache(ttl=float(os.environ.get("F5_CACHE_TTL", "600"))), fail_mode,
                      log_payloads=os.environ.get("F5_LOG_PAYLOADS") == "1",
                      deadline=timeout + 1)
    log({"event": "start", "bind": "%s:%s" % (host, port), "fail_mode": fail_mode,
         "project": os.environ.get("F5_AISEC_PROJECT") or None})
    srv.serve_forever()


if __name__ == "__main__":
    main()
