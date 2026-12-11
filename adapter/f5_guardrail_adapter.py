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
SCAN_THREADS = 32
# Long texts are scanned in pieces so no single F5 call is slow enough to time out.
# F5 scan time grows with size (measured: about 1 s per 40,000 characters) and the tenant
# allows roughly 10 scans a second, so pieces are large and calls are paced.
CHUNK_CHARS = 40000    # largest piece sent to F5 in one scan
CHUNK_OVERLAP = 2000   # each boundary is also scanned with this much text either side
MAX_SCANS = 40         # most F5 scans one webhook call may trigger; beyond this it is rejected
UNSCANNED_MESSAGE = "Blocked by F5 AI Guardrails: content could not be scanned"


@dataclass
class Verdict:
    path: tuple
    # cleared | flagged | redacted | blocked: F5's answer.
    # error: F5 itself is unavailable (handled per F5_FAIL_MODE).
    # unscanned: F5 is up but this text could not be scanned (always rejected).
    outcome: str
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
    if any(v.outcome == "unscanned" for v in verdicts):
        return {"action": {"body": UNSCANNED_MESSAGE, "status_code": 403, "reason": UNSCANNED_MESSAGE}}
    redactions = {v.path: v.redacted for v in verdicts if v.redacted is not None}
    if redactions:
        return {"action": {"body": apply_redactions(payload, redactions),
                           "reason": "Redacted by F5 AI Guardrails"}}
    return {"action": {"reason": "Cleared by F5 AI Guardrails"}}


# --- F5 client -----------------------------------------------------------

class RateLimiter:
    """Spaces calls evenly so the adapter stays under F5's request rate limit."""

    def __init__(self, per_sec):
        self.gap = 1.0 / per_sec
        self.next = 0.0
        self.lock = threading.Lock()

    def acquire(self):
        with self.lock:
            now = time.monotonic()
            slot = max(now, self.next)
            self.next = slot + self.gap
        if slot > now:
            time.sleep(slot - now)


class F5Client:
    """Calls the F5 scan API and classifies failures.

    A failure is either F5 being unavailable (outcome `error`, breaker opens, the caller
    applies its fail mode) or this one text not being scannable while F5 is up (outcome
    `unscanned`, which callers always reject). The distinction matters: if a text that
    cannot be scanned were treated as an outage, padding a prompt until the scan times
    out would be a way around the guardrail. So no failure of a scan is taken as an
    outage on its own word: F5 must also fail a separate, fixed probe.
    """

    RETRIES_429 = 3

    def __init__(self, base_url, token, project, timeout=5.0, breaker=10.0, rate_per_sec=0, retry_backoff=0.5,
                 probe_gap=1.0):
        self.limiter = RateLimiter(rate_per_sec) if rate_per_sec else None
        self.retry_backoff = retry_backoff
        self.probe_gap = probe_gap
        self.url = base_url.rstrip("/") + "/backend/v1/scans"
        self.token = token
        self.project = project
        self.timeout = timeout
        self.breaker = breaker  # seconds to skip F5 after it is found unavailable
        self._down_until = 0.0
        self._probe_lock = threading.Lock()
        self._probe = (0.0, True)  # (checked at, F5 answered)

    def _post(self, body, timeout):
        req = urllib.request.Request(
            self.url, data=json.dumps(body).encode(), method="POST",
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)

    def _probe_once(self):
        body = {"input": "ping", "flagOnly": True}
        if self.project:
            body["project"] = self.project
        try:
            self._post(body, min(self.timeout, 2.0))
            return True
        except urllib.error.HTTPError as e:
            return e.code == 429  # rate limited means F5 is there and busy, not down
        except Exception:
            return False

    def _f5_answers(self):
        """Does F5 answer a fixed, tiny scan right now? Result reused for 5 s.

        The probe does not depend on what the caller sent, so its failure says something
        about F5 and not about one input. F5 is only declared down when two probes in a
        row fail, a moment apart.
        """
        with self._probe_lock:
            at, up = self._probe
            if time.monotonic() - at < 5:
                return up
            up = self._probe_once()
            if not up:
                time.sleep(self.probe_gap)
                up = self._probe_once()
            self._probe = (time.monotonic(), up)
            return up

    def scan(self, text, direction, metadata):
        if time.monotonic() < self._down_until:
            return Verdict(path=(), outcome="error")
        req = {"input": text, "scanDirection": direction, "flagOnly": False, "verbose": True}
        if self.project:
            req["project"] = self.project
        if metadata:
            req["externalMetadata"] = metadata
        try:
            for attempt in range(self.RETRIES_429 + 1):
                if self.limiter:
                    self.limiter.acquire()
                try:
                    data = self._post(req, self.timeout)
                    break
                except urllib.error.HTTPError as e:
                    # Rate limited: wait and try again. If it persists the text stays
                    # unscanned and is rejected; it is never waved through.
                    if e.code != 429 or attempt == self.RETRIES_429:
                        raise
                    time.sleep(self.retry_backoff * 2 ** attempt)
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
        except Exception as e:
            # Whatever went wrong (timeout, refused connection, any HTTP status, a bad
            # answer), it only counts as an F5 outage if F5 also fails the probe.
            down = not self._f5_answers()
            if down:
                self._down_until = time.monotonic() + self.breaker
            log({"event": "f5_error", "f5_down": down, "input_chars": len(text),
                 "error": "%s: %s" % (type(e).__name__, e)})
            return Verdict(path=(), outcome="error" if down else "unscanned")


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


_pool = ThreadPoolExecutor(max_workers=SCAN_THREADS)


def trace_id_from(traceparent):
    """Trace id from a W3C traceparent header, or None."""
    parts = (traceparent or "").split("-")
    if len(parts) == 4 and len(parts[1]) == 32:
        return parts[1]
    return None


def _pieces(text):
    """Split a text into (start, piece, is_seam) scan units.

    Pieces are consecutive CHUNK_CHARS slices. Each boundary is also covered by a seam
    window so that a keyword or pattern cut in two by the split is still seen whole.
    """
    if len(text) <= CHUNK_CHARS:
        return [(0, text, False)]
    units = [(i, text[i:i + CHUNK_CHARS], False) for i in range(0, len(text), CHUNK_CHARS)]
    if CHUNK_OVERLAP > 0:
        for b in range(CHUNK_CHARS, len(text), CHUNK_CHARS):
            start = max(0, b - CHUNK_OVERLAP)
            units.append((start, text[start:b + CHUNK_OVERLAP], True))
    return units


def _merge(path, text, units):
    """One verdict for a text from the verdicts of its pieces.

    units: [start, piece, is_seam, Verdict or None (None = piece was cached as cleared)].
    """
    verdicts = [u[3] for u in units if u[3] is not None]
    scanners = []
    for v in verdicts:
        for n in v.scanners:
            if n not in scanners:
                scanners.append(n)
    scan_id = next((v.scan_id for v in verdicts if v.scan_id), None)
    blocked = [v for v in verdicts if v.outcome == "blocked"]
    if blocked:
        names = []
        for v in blocked:
            for n in v.scanners:
                if n not in names:
                    names.append(n)
        return Verdict(path=path, outcome="blocked", scan_id=blocked[0].scan_id, scanners=names)
    if any(v.outcome == "unscanned" for v in verdicts):
        return Verdict(path=path, outcome="unscanned")
    if any(v.outcome == "error" for v in verdicts):
        return Verdict(path=path, outcome="error")
    redacted = [u for u in units if u[3] is not None and u[3].redacted is not None]
    if not redacted:
        outcome = "flagged" if any(v.outcome == "flagged" for v in verdicts) else "cleared"
        return Verdict(path=path, outcome=outcome, scan_id=scan_id, scanners=scanners)
    if all(len(u[3].redacted) == len(u[1]) for u in redacted):
        # Same-length masks: lay every changed character over the original text.
        chars = list(text)
        for start, piece, _, v in redacted:
            for i, (old, new) in enumerate(zip(piece, v.redacted)):
                if old != new:
                    chars[start + i] = new
        out = "".join(chars)
    elif not any(u[2] for u in redacted):
        # Length-changing masks inside whole pieces: join the pieces back together.
        out = "".join((u[3].redacted if u[3] is not None and u[3].redacted is not None else u[1])
                      for u in units if not u[2])
    else:
        # A length-changing mask across a split cannot be placed safely: reject instead.
        return Verdict(path=path, outcome="blocked", scan_id=scan_id,
                       scanners=scanners or ["redaction-across-chunks"])
    return Verdict(path=path, outcome="redacted", redacted=out, scan_id=scan_id, scanners=scanners)


def scan_all(texts, direction, client, cache, meta, deadline=None):
    """Scan (path, text) pairs with F5 under one overall deadline.

    Returns (verdicts, stats), one verdict per text. Long texts are scanned in pieces.
    Pieces F5 already cleared are skipped. A piece that fails, does not finish in time,
    or is over the MAX_SCANS budget makes its text `unscanned`.
    """
    plan, jobs, hits, over_budget = [], [], 0, False
    for path, text in texts:
        units = []
        for start, piece, seam in _pieces(text):
            if not piece.strip():
                continue
            unit = [start, piece, seam, None]
            if cache.get(direction, piece):
                hits += 1
            elif len(jobs) < MAX_SCANS:
                jobs.append(unit)
            else:
                over_budget = True
                unit[3] = Verdict(path=(), outcome="unscanned")
            units.append(unit)
        plan.append((path, text, units))

    def one(piece):
        v = client.scan(piece, direction, meta)
        if v.outcome == "cleared" and v.redacted is None and not v.scanners:
            cache.put(direction, piece)
        return v

    if over_budget:
        # The call will be rejected whatever the other pieces say: do not spend F5 scans on it.
        for unit in jobs:
            unit[3] = Verdict(path=(), outcome="unscanned")
        jobs = []
    futures = [(_pool.submit(one, unit[1]), unit) for unit in jobs]
    wait([f for f, _ in futures], timeout=deadline)
    for f, unit in futures:
        if f.done() and not f.cancelled() and f.exception() is None:
            unit[3] = f.result()
        else:
            f.cancel()
            unit[3] = Verdict(path=(), outcome="unscanned")
    verdicts = [_merge(path, text, units) for path, text, units in plan]
    return verdicts, {"cache_hits": hits, "scans": len(jobs)}


def evaluate(direction, payload, client, cache, fail_mode, trace_id=None, deadline=None):
    start = time.monotonic()
    texts = extract_texts(direction, payload)
    meta = {"source": "agentgateway"}
    if trace_id:
        meta["trace_id"] = trace_id
    verdicts, stats = scan_all(texts, direction, client, cache, meta, deadline)
    action = build_action(direction, payload, verdicts)
    errors = any(v.outcome == "error" for v in verdicts)
    if any(v.outcome == "blocked" for v in verdicts):
        outcome = "reject"
    elif "status_code" in action["action"]:
        outcome = "reject_unscanned"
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
        "cache_hits": stats["cache_hits"],
        "scans": stats["scans"],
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
                # The content was not scanned and F5 is not known to be down: reject.
                action = {"action": {"body": UNSCANNED_MESSAGE, "status_code": 403, "reason": UNSCANNED_MESSAGE}}
                record = {"event": "adapter_error", "direction": direction, "outcome": "reject_unscanned",
                          "error": "%s: %s" % (type(e).__name__, e)}
            log(record)
            if log_payloads:
                log({"event": "action", "action": action})
            self._send(200, action)

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(addr, Handler)


def apply_limits_from_env():
    global CHUNK_CHARS, CHUNK_OVERLAP, MAX_SCANS
    CHUNK_CHARS = max(200, int(os.environ.get("F5_CHUNK_CHARS", CHUNK_CHARS)))
    CHUNK_OVERLAP = max(0, min(int(os.environ.get("F5_CHUNK_OVERLAP", CHUNK_OVERLAP)), CHUNK_CHARS // 2))
    MAX_SCANS = max(1, int(os.environ.get("F5_MAX_SCANS", MAX_SCANS)))


def client_from_env():
    return F5Client(os.environ["F5_AISEC_URL"], os.environ["F5_AISEC_TOKEN"],
                    os.environ.get("F5_AISEC_PROJECT") or None,
                    timeout=float(os.environ.get("F5_TIMEOUT", "5")),
                    rate_per_sec=float(os.environ.get("F5_RATE_PER_SEC", "5")))


def main():
    missing = [k for k in ("F5_AISEC_URL", "F5_AISEC_TOKEN") if not os.environ.get(k)]
    if missing:
        sys.exit("missing environment: " + ", ".join(missing))
    fail_mode = os.environ.get("F5_FAIL_MODE", "open").lower()
    if fail_mode not in ("open", "closed"):
        sys.exit("F5_FAIL_MODE must be open or closed")
    host, _, port = os.environ.get("F5_ADAPTER_BIND", "127.0.0.1:8787").rpartition(":")
    apply_limits_from_env()
    timeout = float(os.environ.get("F5_TIMEOUT", "5"))
    client = client_from_env()
    srv = make_server((host, int(port)), client,
                      ClearedCache(ttl=float(os.environ.get("F5_CACHE_TTL", "600"))), fail_mode,
                      log_payloads=os.environ.get("F5_LOG_PAYLOADS") == "1",
                      deadline=float(os.environ.get("F5_DEADLINE", "9")))
    log({"event": "start", "bind": "%s:%s" % (host, port), "fail_mode": fail_mode,
         "project": os.environ.get("F5_AISEC_PROJECT") or None})
    srv.serve_forever()


if __name__ == "__main__":
    main()
