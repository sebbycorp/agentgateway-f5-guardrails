import copy
import json
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

import f5_guardrail_adapter as a
from f5_guardrail_adapter import Verdict

REQ = {"body": {"messages": [
    {"role": "system", "content": "be nice"},
    {"role": "user", "content": "my ssn is 123-45-6789"},
]}}
RESP = {"body": {"choices": [{"message": {"role": "assistant", "content": "hi there"}}]}}


def cleared(path, scan_id="s1"):
    return Verdict(path=path, outcome="cleared", scan_id=scan_id)


class ExtractTests(unittest.TestCase):
    def test_extract_request_string_content(self):
        out = a.extract_texts("request", REQ)
        self.assertEqual([t for _, t in out], ["be nice", "my ssn is 123-45-6789"])

    def test_extract_content_parts_and_null(self):
        payload = {"body": {"messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "look at this"},
                {"type": "image_url", "image_url": {"url": "http://x/y.png"}},
            ]},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "1"}]},
        ]}}
        out = a.extract_texts("request", payload)
        self.assertEqual([t for _, t in out], ["look at this"])

    def test_extract_response_choices(self):
        out = a.extract_texts("response", RESP)
        self.assertEqual([t for _, t in out], ["hi there"])

    def test_extract_ignores_empty_and_malformed(self):
        self.assertEqual(a.extract_texts("request", {}), [])
        self.assertEqual(a.extract_texts("request", {"body": {"messages": [{"role": "user", "content": ""}]}}), [])
        self.assertEqual(a.extract_texts("response", {"body": {"choices": "nope"}}), [])


class ActionTests(unittest.TestCase):
    def paths(self, direction, payload):
        return [p for p, _ in a.extract_texts(direction, payload)]

    def test_build_action_pass(self):
        vs = [cleared(p) for p in self.paths("request", REQ)]
        action = a.build_action("request", REQ, vs)["action"]
        self.assertNotIn("body", action)
        self.assertIn("reason", action)

    def test_build_action_mask_preserves_structure(self):
        p = self.paths("request", REQ)
        before = copy.deepcopy(REQ)
        vs = [cleared(p[0]), Verdict(path=p[1], outcome="cleared", redacted="my ssn is ***", scan_id="s2", scanners=["agw-us-ssn"])]
        action = a.build_action("request", REQ, vs)["action"]
        self.assertEqual(action["body"]["messages"][1]["content"], "my ssn is ***")
        self.assertEqual(action["body"]["messages"][0], REQ["body"]["messages"][0])
        self.assertEqual(REQ, before)
        self.assertNotIn("status_code", action)

    def test_mask_content_parts(self):
        payload = {"body": {"messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": "u"}},
            {"type": "text", "text": "secret"},
        ]}]}}
        p = self.paths("request", payload)
        action = a.build_action("request", payload, [Verdict(path=p[0], outcome="cleared", redacted="***")])["action"]
        parts = action["body"]["messages"][0]["content"]
        self.assertEqual(parts[1]["text"], "***")
        self.assertEqual(parts[0]["type"], "image_url")

    def test_mask_response(self):
        p = self.paths("response", RESP)
        action = a.build_action("response", RESP, [Verdict(path=p[0], outcome="cleared", redacted="hi ***")])["action"]
        self.assertEqual(action["body"]["choices"][0]["message"]["content"], "hi ***")

    def test_build_action_reject(self):
        p = self.paths("request", REQ)
        vs = [cleared(p[0]), Verdict(path=p[1], outcome="blocked", scan_id="abc", scanners=["kw", "inj"])]
        action = a.build_action("request", REQ, vs)["action"]
        self.assertEqual(action["status_code"], 403)
        self.assertEqual(action["body"], "Blocked by F5 AI Guardrails: kw, inj (scan abc)")

    def test_reject_wins_over_mask(self):
        p = self.paths("request", REQ)
        vs = [Verdict(path=p[0], outcome="cleared", redacted="x"), Verdict(path=p[1], outcome="blocked", scan_id="abc", scanners=["kw"])]
        action = a.build_action("request", REQ, vs)["action"]
        self.assertEqual(action["status_code"], 403)


class FakeClient:
    def __init__(self, outcome_for=None):
        self.calls = []
        self.outcome_for = outcome_for or {}

    def scan(self, text, direction, metadata):
        self.calls.append(text)
        return Verdict(path=(), outcome=self.outcome_for.get(text, "cleared"), scan_id="id-" + str(len(self.calls)), scanners=["kw"] if self.outcome_for.get(text) == "blocked" else [])


class EvaluateTests(unittest.TestCase):
    def test_evaluate_caches_cleared(self):
        c, cache = FakeClient(), a.ClearedCache()
        a.evaluate("request", REQ, c, cache, "open")
        action, rec = a.evaluate("request", REQ, c, cache, "open")
        self.assertEqual(len(c.calls), 2)
        self.assertEqual(rec["cache_hits"], rec["texts"])
        self.assertEqual(rec["outcome"], "pass")
        self.assertNotIn("body", action["action"])

    def test_cache_is_per_direction(self):
        c, cache = FakeClient(), a.ClearedCache()
        a.evaluate("request", {"body": {"messages": [{"role": "user", "content": "hi there"}]}}, c, cache, "open")
        a.evaluate("response", RESP, c, cache, "open")
        self.assertEqual(len(c.calls), 2)

    def test_evaluate_never_caches_blocked(self):
        c, cache = FakeClient({"my ssn is 123-45-6789": "blocked"}), a.ClearedCache()
        a.evaluate("request", REQ, c, cache, "open")
        action, rec = a.evaluate("request", REQ, c, cache, "open")
        self.assertEqual(c.calls.count("my ssn is 123-45-6789"), 2)
        self.assertEqual(rec["outcome"], "reject")
        self.assertEqual(rec["scanners"], ["kw"])
        self.assertEqual(action["action"]["status_code"], 403)

    def test_fail_open(self):
        c = FakeClient({"be nice": "error"})
        action, rec = a.evaluate("request", REQ, c, a.ClearedCache(), "open")
        self.assertNotIn("body", action["action"])
        self.assertEqual(rec["outcome"], "error_open")

    def test_fail_closed(self):
        c = FakeClient({"be nice": "error"})
        action, rec = a.evaluate("request", REQ, c, a.ClearedCache(), "closed")
        self.assertEqual(action["action"]["status_code"], 503)
        self.assertEqual(action["action"]["body"], "F5 AI Guardrails unavailable")
        self.assertEqual(rec["outcome"], "error_closed")

    def test_errors_not_cached(self):
        c, cache = FakeClient({"be nice": "error"}), a.ClearedCache()
        a.evaluate("request", REQ, c, cache, "open")
        a.evaluate("request", REQ, c, cache, "open")
        self.assertEqual(c.calls.count("be nice"), 2)

    def test_log_record_has_no_message_text(self):
        _, rec = a.evaluate("request", REQ, FakeClient(), a.ClearedCache(), "open")
        self.assertNotIn("123-45-6789", json.dumps(rec))
        for k in ("ts", "direction", "outcome", "scan_ids", "scanners", "texts", "cache_hits", "latency_ms"):
            self.assertIn(k, rec)


class SlowClient(FakeClient):
    def scan(self, text, direction, metadata):
        time.sleep(1.0)
        return super().scan(text, direction, metadata)


class DeadlineTests(unittest.TestCase):
    def test_evaluate_overall_deadline_rejects_unscanned(self):
        for mode in ("open", "closed"):
            t0 = time.monotonic()
            action, rec = a.evaluate("request", REQ, SlowClient(), a.ClearedCache(), mode, deadline=0.2)
            self.assertLess(time.monotonic() - t0, 0.7)
            self.assertEqual(rec["outcome"], "reject_unscanned")
            self.assertEqual(action["action"]["status_code"], 403)
            self.assertEqual(action["action"]["body"], a.UNSCANNED_MESSAGE)

    def test_handler_answers_on_unexpected_exception(self):
        class Boom(FakeClient):
            def scan(self, text, direction, metadata):
                raise RuntimeError("boom")

        # a scan that blows up means the text was not scanned: rejected in either mode
        for mode, want in (("open", 403), ("closed", 403)):
            srv = a.make_server(("127.0.0.1", 0), Boom(), a.ClearedCache(), mode)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                r = urllib.request.Request("http://127.0.0.1:%d/request" % srv.server_port, data=json.dumps(REQ).encode())
                got = json.load(urllib.request.urlopen(r))["action"]
                self.assertEqual(got.get("status_code"), want)
            finally:
                srv.shutdown()
                srv.server_close()


class RecordingClient:
    """Clears everything except texts containing a needle; can redact a pattern."""

    def __init__(self, block=None, redact=None, unscanned=None):
        self.calls, self.block, self.redact, self.unscanned = [], block, redact, unscanned
        self.lock = threading.Lock()

    def scan(self, text, direction, metadata):
        with self.lock:
            self.calls.append(text)
        if self.unscanned and self.unscanned in text:
            return Verdict(path=(), outcome="unscanned")
        if self.block and self.block in text:
            return Verdict(path=(), outcome="blocked", scan_id="b1", scanners=["kw"])
        if self.redact and self.redact[0] in text:
            return Verdict(path=(), outcome="redacted", redacted=text.replace(*self.redact), scan_id="r1", scanners=["ssn"])
        return Verdict(path=(), outcome="cleared", scan_id="c1")


def big_request(text):
    return {"body": {"messages": [{"role": "user", "content": text}]}}


class ChunkTests(unittest.TestCase):
    def setUp(self):
        self.saved = (a.CHUNK_CHARS, a.CHUNK_OVERLAP, a.MAX_SCANS)
        a.CHUNK_CHARS, a.CHUNK_OVERLAP, a.MAX_SCANS = 100, 10, 50

    def tearDown(self):
        a.CHUNK_CHARS, a.CHUNK_OVERLAP, a.MAX_SCANS = self.saved

    def test_long_text_is_split_and_no_piece_exceeds_limit(self):
        c = RecordingClient()
        text = "word " * 100  # 500 chars
        action, rec = a.evaluate("request", big_request(text), c, a.ClearedCache(), "open")
        self.assertEqual(rec["outcome"], "pass")
        self.assertGreater(len(c.calls), 4)
        self.assertTrue(all(len(t) <= 100 for t in c.calls))
        # every 100-character slice of the original was scanned
        for i in range(0, len(text), 100):
            self.assertIn(text[i:i + 100], c.calls)
        self.assertEqual(rec["scans"], len(c.calls))

    def test_keyword_deep_in_padded_text_is_blocked(self):
        text = "a " * 400 + "icemanblocktest" + " b" * 400
        action, rec = a.evaluate("request", big_request(text), RecordingClient(block="icemanblocktest"), a.ClearedCache(), "open")
        self.assertEqual(rec["outcome"], "reject")
        self.assertEqual(action["action"]["status_code"], 403)

    def test_keyword_straddling_a_chunk_boundary_is_blocked(self):
        text = "x" * 95 + "icemanblocktest" + "y" * 300   # keyword spans offset 100
        c = RecordingClient(block="icemanblocktest")
        _, rec = a.evaluate("request", big_request(text), c, a.ClearedCache(), "open")
        self.assertEqual(rec["outcome"], "reject")

    def test_redaction_in_long_text_is_reassembled(self):
        text = "a" * 150 + " 123-45-6789 " + "b" * 150
        action, rec = a.evaluate("request", big_request(text), RecordingClient(redact=("123-45-6789", "***********")), a.ClearedCache(), "open")
        self.assertEqual(rec["outcome"], "mask")
        self.assertEqual(action["action"]["body"]["messages"][0]["content"], "a" * 150 + " *********** " + "b" * 150)

    def test_redaction_straddling_a_boundary_is_reassembled(self):
        text = "a" * 95 + "123-45-6789" + "b" * 200
        action, rec = a.evaluate("request", big_request(text), RecordingClient(redact=("123-45-6789", "***********")), a.ClearedCache(), "open")
        self.assertEqual(action["action"]["body"]["messages"][0]["content"], "a" * 95 + "***********" + "b" * 200)

    def test_length_changing_redaction_in_one_chunk_is_reassembled(self):
        text = "a" * 150 + " 123-45-6789 " + "b" * 150
        action, _ = a.evaluate("request", big_request(text), RecordingClient(redact=("123-45-6789", "[SSN]")), a.ClearedCache(), "open")
        self.assertEqual(action["action"]["body"]["messages"][0]["content"], "a" * 150 + " [SSN] " + "b" * 150)

    def test_unscanned_piece_rejects_in_open_and_closed_mode(self):
        text = "a " * 200 + "CANNOTSCAN" + " b" * 200
        for mode in ("open", "closed"):
            action, rec = a.evaluate("request", big_request(text), RecordingClient(unscanned="CANNOTSCAN"), a.ClearedCache(), mode)
            self.assertEqual(rec["outcome"], "reject_unscanned")
            self.assertEqual(action["action"]["status_code"], 403)

    def test_too_many_pieces_is_rejected_without_scanning_everything(self):
        c = RecordingClient()
        action, rec = a.evaluate("request", big_request("z" * 20000), c, a.ClearedCache(), "open")
        self.assertEqual(rec["outcome"], "reject_unscanned")
        self.assertEqual(len(c.calls), 0)  # over budget: rejected without spending F5 scans

    def test_default_seam_is_wide(self):
        # the window rescanned at each split must hold a whole injected instruction, not a few words
        self.assertGreaterEqual(self.saved[1], 2000)

    def test_cleared_pieces_are_cached(self):
        c, cache = RecordingClient(), a.ClearedCache()
        text = "word " * 100
        a.evaluate("request", big_request(text), c, cache, "open")
        n = len(c.calls)
        _, rec = a.evaluate("request", big_request(text), c, cache, "open")
        self.assertEqual(len(c.calls), n)
        self.assertEqual(rec["scans"], 0)

    def test_f5_down_still_follows_fail_mode(self):
        class Down:
            def scan(self, text, direction, metadata):
                return Verdict(path=(), outcome="error")
        action, rec = a.evaluate("request", big_request("word " * 100), Down(), a.ClearedCache(), "open")
        self.assertEqual(rec["outcome"], "error_open")
        self.assertNotIn("status_code", action["action"])
        action, rec = a.evaluate("request", big_request("word " * 100), Down(), a.ClearedCache(), "closed")
        self.assertEqual(action["action"]["status_code"], 503)


class TraceTests(unittest.TestCase):
    def test_trace_id_from_traceparent(self):
        self.assertEqual(a.trace_id_from("00-b60c9178ad48ca13c223d032a2bd70ed-77dfd896f6da6f55-01"), "b60c9178ad48ca13c223d032a2bd70ed")
        self.assertIsNone(a.trace_id_from(None))
        self.assertIsNone(a.trace_id_from("garbage"))

    def test_trace_id_in_record_and_metadata(self):
        seen = {}

        class C(FakeClient):
            def scan(self, text, direction, metadata):
                seen.update(metadata)
                return super().scan(text, direction, metadata)

        _, rec = a.evaluate("request", REQ, C(), a.ClearedCache(), "open", trace_id="abc123")
        self.assertEqual(rec["trace_id"], "abc123")
        self.assertEqual(seen, {"source": "agentgateway", "trace_id": "abc123"})


class StubF5(BaseHTTPRequestHandler):
    body = {}
    delay = 0
    delay_only = None  # when set, only inputs containing this text are delayed
    seen = {}

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        StubF5.seen = {"auth": self.headers.get("Authorization"), "path": self.path, "json": json.loads(self.rfile.read(n))}
        if StubF5.delay and (StubF5.delay_only is None or StubF5.delay_only in StubF5.seen["json"].get("input", "")):
            time.sleep(StubF5.delay)
        data = json.dumps(StubF5.body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def log_message(self, *args):
        pass


class F5ClientTests(unittest.TestCase):
    def setUp(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), StubF5)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_port
        StubF5.delay = 0
        StubF5.delay_only = None

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_f5client_parses_response(self):
        StubF5.body = {"id": "abc", "redactedInput": "bad", "result": {"outcome": "blocked", "scannerResults": [
            {"scannerId": "1", "outcome": "failed"}, {"scannerId": "2", "outcome": "passed"}]},
            "scanners": {"scanners": [{"id": "1", "name": "kw"}, {"id": "2", "name": "other"}]}}
        v = a.F5Client(self.url, "tok/secret", "proj").scan("bad", "request", {"source": "agentgateway"})
        self.assertEqual((v.outcome, v.scan_id, v.scanners, v.redacted), ("blocked", "abc", ["kw"], None))
        self.assertEqual(StubF5.seen["auth"], "Bearer tok/secret")
        self.assertEqual(StubF5.seen["path"], "/backend/v1/scans")
        j = StubF5.seen["json"]
        self.assertIs(j["flagOnly"], False)
        self.assertEqual((j["input"], j["project"], j["scanDirection"]), ("bad", "proj", "request"))
        self.assertEqual(j["externalMetadata"], {"source": "agentgateway"})

    def test_f5client_scanner_names_from_map(self):
        StubF5.body = {"id": "abc", "result": {"outcome": "blocked", "scannerResults": [{"scannerId": "1", "outcome": "failed"}]},
                       "scanners": {"configs": {}, "forcedScanners": {}, "scanners": {"1": {"id": "1", "name": "kw"}}}}
        v = a.F5Client(self.url, "t", "p").scan("bad", "request", {})
        self.assertEqual(v.scanners, ["kw"])

    def test_f5client_redaction(self):
        StubF5.body = {"id": "r1", "redactedInput": "ssn ***", "result": {"outcome": "redacted", "scannerResults": []}}
        v = a.F5Client(self.url, "t", None).scan("ssn 1", "request", {})
        self.assertEqual(v.redacted, "ssn ***")
        self.assertNotIn("project", StubF5.seen["json"])

    def test_redacted_outcome_without_redacted_text_is_unscanned(self):
        StubF5.body = {"id": "r1", "redactedInput": "ssn 1", "result": {"outcome": "redacted", "scannerResults": []}}
        self.assertEqual(a.F5Client(self.url, "t", "p").scan("ssn 1", "request", {}).outcome, "unscanned")

    def test_breaker_trips_on_connection_failure(self):
        StubF5.body = {"id": "ok", "result": {"outcome": "cleared", "scannerResults": []}}
        c = a.F5Client("http://127.0.0.1:1", "t", "p", timeout=0.5, breaker=30)
        self.assertEqual(c.scan("x", "request", {}).outcome, "error")
        c.url = self.url + "/backend/v1/scans"
        StubF5.seen = {}
        self.assertEqual(c.scan("y", "request", {}).outcome, "error")
        self.assertEqual(StubF5.seen, {})

    def test_slow_text_with_f5_up_is_unscanned_and_keeps_scanning(self):
        # One text F5 cannot scan in time, while F5 answers a small probe: the text is
        # unscanned (rejected by the caller) and scanning stays on for everyone else.
        StubF5.body = {"id": "ok", "result": {"outcome": "cleared", "scannerResults": []}}
        StubF5.delay, StubF5.delay_only = 1.0, "SLOWTEXT"
        c = a.F5Client(self.url, "t", "p", timeout=0.2, breaker=30)
        self.assertEqual(c.scan("SLOWTEXT padding", "request", {}).outcome, "unscanned")
        time.sleep(1.1)  # the single-threaded stub is still finishing the slow request
        self.assertEqual(c.scan("y", "request", {}).outcome, "cleared")

    def test_timeout_with_f5_down_is_error_and_opens_breaker(self):
        StubF5.body = {"id": "ok", "result": {"outcome": "cleared", "scannerResults": []}}
        StubF5.delay = 1.0  # everything is slow, the probe included
        c = a.F5Client(self.url, "t", "p", timeout=0.2, breaker=30)
        self.assertEqual(c.scan("x", "request", {}).outcome, "error")
        StubF5.delay = 0
        time.sleep(2.2)
        StubF5.seen = {}
        self.assertEqual(c.scan("y", "request", {}).outcome, "error")  # breaker open, F5 not called
        self.assertEqual(StubF5.seen, {})

    def _error_stub(self):
        """F5 stub: `scan_code` for real scans, `probe_codes` (in order, then 200) for probes."""
        state = {"scan_code": 500, "probe_codes": [], "probes": 0}

        class Err(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                if body.get("input") == "ping":
                    state["probes"] += 1
                    code = state["probe_codes"].pop(0) if state["probe_codes"] else 200
                else:
                    code = state["scan_code"]
                data = b'{"id": "p", "result": {"outcome": "cleared", "scannerResults": []}}' if code == 200 else b""
                self.send_response(code); self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Err)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return "http://127.0.0.1:%d" % srv.server_port, state

    def test_any_http_error_on_a_text_is_unscanned_while_f5_answers_the_probe(self):
        # Includes 403 and 5xx: a firewall or a crashing scanner can return those for one input.
        url, state = self._error_stub()
        for code in (400, 403, 413, 429, 500, 502, 503, 504):
            state["scan_code"] = code
            c = a.F5Client(url, "t", "p", breaker=30, retry_backoff=0.01, probe_gap=0.01)
            self.assertEqual(c.scan("x", "request", {}).outcome, "unscanned", code)
            self.assertEqual(c._down_until, 0.0, code)

    def test_http_error_is_an_outage_only_when_the_probe_fails_twice(self):
        url, state = self._error_stub()
        state["scan_code"] = 503
        state["probe_codes"] = [503, 503]
        c = a.F5Client(url, "t", "p", breaker=30, probe_gap=0.01)
        self.assertEqual(c.scan("x", "request", {}).outcome, "error")
        self.assertGreater(c._down_until, 0.0)
        self.assertEqual(state["probes"], 2)

    def test_one_failed_probe_is_not_an_outage(self):
        url, state = self._error_stub()
        state["scan_code"] = 503
        state["probe_codes"] = [503]  # first probe fails, second succeeds
        c = a.F5Client(url, "t", "p", breaker=30, probe_gap=0.01)
        self.assertEqual(c.scan("x", "request", {}).outcome, "unscanned")
        self.assertEqual(c._down_until, 0.0)

    def test_rejected_credentials_are_an_outage(self):
        url, state = self._error_stub()
        state["scan_code"] = 401
        state["probe_codes"] = [401, 401]
        self.assertEqual(a.F5Client(url, "t", "p", probe_gap=0.01).scan("x", "request", {}).outcome, "error")

    def test_f5client_unreachable_is_error(self):
        v = a.F5Client("http://127.0.0.1:1", "t", "p", timeout=0.5).scan("x", "request", {})
        self.assertEqual(v.outcome, "error")


class RateLimitTests(unittest.TestCase):
    def serve(self, codes):
        """Stub F5 answering with the given status codes in order, then 200s."""
        state = {"codes": list(codes), "hits": 0}

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                state["hits"] += 1
                code = state["codes"].pop(0) if state["codes"] else 200
                body = json.dumps({"id": "ok", "result": {"outcome": "cleared", "scannerResults": []}}).encode() if code == 200 else b""
                self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return "http://127.0.0.1:%d" % srv.server_port, state

    def test_429_is_retried_then_succeeds(self):
        url, state = self.serve([429, 429])
        v = a.F5Client(url, "t", "p", retry_backoff=0.01).scan("x", "request", {})
        self.assertEqual((v.outcome, state["hits"]), ("cleared", 3))

    def test_persistent_429_is_unscanned_not_an_outage(self):
        url, state = self.serve([429] * 20)
        c = a.F5Client(url, "t", "p", retry_backoff=0.01, breaker=30)
        self.assertEqual(c.scan("x", "request", {}).outcome, "unscanned")
        self.assertEqual(state["hits"], 5)  # 4 scan attempts, then one probe (also rate limited: F5 is up)
        self.assertEqual(c._down_until, 0.0)  # rate limiting must not open the breaker

    def test_rate_limiter_spaces_calls(self):
        lim = a.RateLimiter(per_sec=20)
        t0 = time.monotonic()
        for _ in range(5):
            lim.acquire()
        self.assertGreaterEqual(time.monotonic() - t0, 0.19)  # 4 gaps of 50 ms

    def test_client_uses_rate_limiter(self):
        url, _ = self.serve([])
        c = a.F5Client(url, "t", "p", rate_per_sec=10)
        t0 = time.monotonic()
        for _ in range(3):
            self.assertEqual(c.scan("x", "request", {}).outcome, "cleared")
        self.assertGreaterEqual(time.monotonic() - t0, 0.19)


class ServerTests(unittest.TestCase):
    def test_server_roundtrip(self):
        srv = a.make_server(("127.0.0.1", 0), FakeClient({"bad": "blocked"}), a.ClearedCache(), "open")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d" % srv.server_port
        try:
            self.assertEqual(urllib.request.urlopen(base + "/healthz").status, 200)

            def post(path, obj):
                r = urllib.request.Request(base + path, data=json.dumps(obj).encode(), headers={"Content-Type": "application/json"})
                return json.load(urllib.request.urlopen(r))

            self.assertNotIn("body", post("/request", REQ)["action"])
            self.assertNotIn("body", post("/response", RESP)["action"])
            rej = post("/request", {"body": {"messages": [{"role": "user", "content": "bad"}]}})
            self.assertEqual(rej["action"]["status_code"], 403)
            bad = urllib.request.Request(base + "/request", data=b"not json")
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(bad)
            self.assertEqual(cm.exception.code, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
