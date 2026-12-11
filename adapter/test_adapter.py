import copy
import json
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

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
    def test_evaluate_overall_deadline(self):
        t0 = time.monotonic()
        action, rec = a.evaluate("request", REQ, SlowClient(), a.ClearedCache(), "closed", deadline=0.2)
        self.assertLess(time.monotonic() - t0, 0.7)
        self.assertEqual(rec["outcome"], "error_closed")
        self.assertEqual(action["action"]["status_code"], 503)

    def test_handler_answers_on_unexpected_exception(self):
        class Boom(FakeClient):
            def scan(self, text, direction, metadata):
                raise RuntimeError("boom")

        for mode, want in (("open", None), ("closed", 503)):
            srv = a.make_server(("127.0.0.1", 0), Boom(), a.ClearedCache(), mode)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                r = urllib.request.Request("http://127.0.0.1:%d/request" % srv.server_port, data=json.dumps(REQ).encode())
                got = json.load(urllib.request.urlopen(r))["action"]
                self.assertEqual(got.get("status_code"), want)
            finally:
                srv.shutdown()
                srv.server_close()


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
    seen = {}

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        StubF5.seen = {"auth": self.headers.get("Authorization"), "path": self.path, "json": json.loads(self.rfile.read(n))}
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
        self.srv = HTTPServer(("127.0.0.1", 0), StubF5)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_port
        StubF5.delay = 0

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

    def test_redacted_outcome_without_redacted_text_is_error(self):
        StubF5.body = {"id": "r1", "redactedInput": "ssn 1", "result": {"outcome": "redacted", "scannerResults": []}}
        self.assertEqual(a.F5Client(self.url, "t", "p").scan("ssn 1", "request", {}).outcome, "error")

    def test_breaker_trips_on_connection_failure(self):
        StubF5.body = {"id": "ok", "result": {"outcome": "cleared", "scannerResults": []}}
        c = a.F5Client("http://127.0.0.1:1", "t", "p", timeout=0.5, breaker=30)
        self.assertEqual(c.scan("x", "request", {}).outcome, "error")
        c.url = self.url + "/backend/v1/scans"
        StubF5.seen = {}
        self.assertEqual(c.scan("y", "request", {}).outcome, "error")
        self.assertEqual(StubF5.seen, {})

    def test_slow_scan_does_not_trip_breaker(self):
        # One slow (for example very large) text must not switch scanning off for everyone.
        StubF5.body = {"id": "ok", "result": {"outcome": "cleared", "scannerResults": []}}
        StubF5.delay = 1.0
        c = a.F5Client(self.url, "t", "p", timeout=0.2, breaker=30)
        self.assertEqual(c.scan("x", "request", {}).outcome, "error")
        StubF5.delay = 0
        time.sleep(1.1)  # the single-threaded stub is still finishing the slow request
        self.assertEqual(c.scan("y", "request", {}).outcome, "cleared")

    def test_f5client_timeout_is_error(self):
        StubF5.delay = 1.0
        v = a.F5Client(self.url, "t", "p", timeout=0.2).scan("x", "request", {})
        self.assertEqual(v.outcome, "error")

    def test_f5client_unreachable_is_error(self):
        v = a.F5Client("http://127.0.0.1:1", "t", "p", timeout=0.5).scan("x", "request", {})
        self.assertEqual(v.outcome, "error")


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
