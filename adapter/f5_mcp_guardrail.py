#!/usr/bin/env python3
"""agentgateway MCP guardrail processor (ExtMcp gRPC) -> F5 AI Guardrails scan API.

The gateway calls CheckRequest before an MCP method reaches the MCP server and
CheckResponse before the result reaches the client. Tool arguments and tool results
are scanned with F5; the answer is pass, a redacted replacement, or a denial.

Protocol: github.com/agentgateway/agentgateway crates/protos/proto/ext_mcp.proto.
The handful of protobuf messages are encoded and decoded by hand, so the only
dependency beyond the standard library is grpcio (apt: python3-grpcio).
"""
import copy
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from f5_guardrail_adapter import (UNSCANNED_MESSAGE, ClearedCache, apply_limits_from_env, client_from_env, log,
                                  scan_all, trace_id_from)

SERVICE = "agentgateway.dev.ext_mcp.ExtMcp"
PERMISSION_DENIED = 1
UNAVAILABLE_REASON = "F5 AI Guardrails unavailable"


# --- minimal protobuf wire codec -----------------------------------------

def encode_varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def decode_varint(buf, pos):
    result = shift = 0
    while True:
        if pos >= len(buf) or shift > 63:
            raise ValueError("truncated or oversized varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def _fields(buf):
    """Yield (field_number, wire_type, value) for each field in a message."""
    pos = 0
    while pos < len(buf):
        key, pos = decode_varint(buf, pos)
        num, wire = key >> 3, key & 7
        if wire == 0:
            val, pos = decode_varint(buf, pos)
        elif wire == 1:
            val, pos = buf[pos:pos + 8], pos + 8
        elif wire == 2:
            n, pos = decode_varint(buf, pos)
            val, pos = buf[pos:pos + n], pos + n
            if len(val) != n:
                raise ValueError("truncated field")
        elif wire == 5:
            val, pos = buf[pos:pos + 4], pos + 4
        else:
            raise ValueError("unsupported wire type %d" % wire)
        if pos > len(buf):
            raise ValueError("truncated message")
        yield num, wire, val


def _ld(num, data):
    return encode_varint((num << 3) | 2) + encode_varint(len(data)) + data


def parse_message(buf):
    """Decode McpRequest or McpResponse (they share field numbers 1, 2 and 4)."""
    out = {"service_names": [], "method": "", "body": None, "headers": {}}
    for num, wire, val in _fields(bytes(buf)):
        if wire != 2:
            continue
        if num == 1:
            out["service_names"].append(val.decode("utf-8", "replace"))
        elif num == 2:
            out["method"] = val.decode("utf-8", "replace")
        elif num == 4:
            out["body"] = json.loads(val) if val else None
        elif num == 5:
            k = v = b""
            for n2, w2, v2 in _fields(val):
                if w2 == 2 and n2 == 1:
                    k = v2
                elif w2 == 2 and n2 == 2:
                    v = v2
            out["headers"][k.decode("utf-8", "replace").lower()] = v.decode("utf-8", "replace")
    return out


def encode_pass():
    return _ld(1, b"")


def encode_mutated(obj):
    return _ld(2, json.dumps(obj).encode())


def encode_error(reason, code=PERMISSION_DENIED):
    return _ld(3, encode_varint(1 << 3) + encode_varint(code) + _ld(2, reason.encode()))


# --- what gets scanned ---------------------------------------------------

def _leaves(obj, path):
    if isinstance(obj, str):
        if obj.strip():
            yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _leaves(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _leaves(v, path + (i,))


# Result fields that hold an identifier or a binary payload rather than prose. A string
# is skipped only when it sits directly under one of these keys; text nested deeper
# (for example an object stored under "data") is still scanned.
SKIP_RESULT_KEYS = {"uri", "mimeType", "type", "name", "blob", "data"}


def collect_texts(phase, body):
    """(path, text) pairs to scan.

    Requests: every string under the tool `arguments`.
    Responses: every string in the result, including embedded resources, `_meta` and
    content shapes this code has never seen. Only identifier and binary fields of the
    content items are skipped; `structuredContent` is scanned in full.
    """
    if not isinstance(body, dict):
        return []
    if phase == "request":
        return list(_leaves(body.get("arguments"), ("arguments",)))
    return [(path, text) for path, text in _leaves(body, ())
            if path[0] == "structuredContent" or path[-1] not in SKIP_RESULT_KEYS]


def _replace(body, redactions):
    body = copy.deepcopy(body)
    for path, text in redactions.items():
        node = body
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = text
    return body


# --- decision ------------------------------------------------------------

def check(phase, buf, client, cache, fail_mode, deadline=None):
    """Return (serialized McpRequestResult/McpResponseResult, log record)."""
    start = time.monotonic()
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": "mcp", "phase": phase}
    try:
        msg = parse_message(buf)
        body = msg["body"]
        tool = body.get("name") if phase == "request" and isinstance(body, dict) else None
        trace_id = trace_id_from(msg["headers"].get("traceparent"))
        record.update(method=msg["method"], tool=tool, servers=msg["service_names"], trace_id=trace_id)
        texts = collect_texts(phase, body)
        meta = {"source": "agentgateway", "mcp_phase": phase, "mcp_method": msg["method"][:200],
                "mcp_server": ",".join(msg["service_names"])[:200]}
        if tool:
            meta["mcp_tool"] = str(tool)[:200]
        if trace_id:
            meta["trace_id"] = trace_id
        # Tool arguments and tool results are both scanned with request-side guardrails:
        # a tool result is input to the model, which is where injected instructions land.
        verdicts, stats = scan_all(texts, "request", client, cache, meta, deadline)
    except Exception as e:
        # Could not read or scan the message and F5 is not known to be down: deny.
        record.update(outcome="reject_unscanned", error="%s: %s" % (type(e).__name__, e))
        return encode_error(UNSCANNED_MESSAGE), record

    scanners = []
    for v in verdicts:
        for n in v.scanners:
            if n not in scanners:
                scanners.append(n)
    blocked = [v for v in verdicts if v.outcome == "blocked"]
    redactions = {v.path: v.redacted for v in verdicts if v.redacted is not None}
    errors = any(v.outcome == "error" for v in verdicts)
    if blocked:
        names = []
        for v in blocked:
            for n in v.scanners:
                if n not in names:
                    names.append(n)
        out = encode_error("Blocked by F5 AI Guardrails: %s (scan %s)" % (", ".join(names) or "policy", blocked[0].scan_id))
        outcome = "reject"
    elif any(v.outcome == "unscanned" for v in verdicts):
        out, outcome = encode_error(UNSCANNED_MESSAGE), "reject_unscanned"
    elif errors and fail_mode == "closed":
        out, outcome = encode_error(UNAVAILABLE_REASON), "error_closed"
    elif redactions:
        out = encode_mutated(_replace(body, redactions))
        outcome = "error_open" if errors else "mask"
    else:
        out, outcome = encode_pass(), ("error_open" if errors else "pass")
    record.update(outcome=outcome, scan_ids=[v.scan_id for v in verdicts if v.scan_id], scanners=scanners,
                  texts=len(texts), cache_hits=stats["cache_hits"], scans=stats["scans"], latency_ms=round((time.monotonic() - start) * 1000))
    return out, record


# --- gRPC server ---------------------------------------------------------

def serve(bind, client, cache, fail_mode, deadline=None):
    import grpc  # imported here so the logic above is testable without grpcio

    def handler(phase):
        def call(request, context):
            out, record = check(phase, request, client, cache, fail_mode, deadline)
            log(record)
            return out
        return grpc.unary_unary_rpc_method_handler(call)  # raw bytes in and out

    server = grpc.server(ThreadPoolExecutor(max_workers=16))
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
        SERVICE, {"CheckRequest": handler("request"), "CheckResponse": handler("response")}),))
    server.add_insecure_port(bind)
    server.start()
    return server


def main():
    missing = [k for k in ("F5_AISEC_URL", "F5_AISEC_TOKEN") if not os.environ.get(k)]
    if missing:
        sys.exit("missing environment: " + ", ".join(missing))
    fail_mode = os.environ.get("F5_FAIL_MODE", "open").lower()
    if fail_mode not in ("open", "closed"):
        sys.exit("F5_FAIL_MODE must be open or closed")
    bind = os.environ.get("F5_MCP_BIND", "127.0.0.1:8788")
    apply_limits_from_env()
    client = client_from_env()
    server = serve(bind, client, ClearedCache(ttl=float(os.environ.get("F5_CACHE_TTL", "600"))),
                   fail_mode, deadline=float(os.environ.get("F5_DEADLINE", "9")))
    log({"event": "start", "kind": "mcp", "bind": bind, "fail_mode": fail_mode,
         "project": os.environ.get("F5_AISEC_PROJECT") or None})
    server.wait_for_termination()


if __name__ == "__main__":
    main()
