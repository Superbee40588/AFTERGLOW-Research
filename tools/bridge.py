#!/usr/bin/env python3
"""AFTERGLOW local test bridge.

A bounded, authenticated conduit between a PS4 test client and the lab. It
never executes console code and never exposes kernel operations to browser
JavaScript: it only registers a console's identification, lists approved
non-destructive tests, and accepts validated result JSON.

Security properties:
  * bearer token required on every request (generated per session);
  * binds one address/port, default 127.0.0.1:9032;
  * request body capped (64 KiB), rate limited, JSON only;
  * console identification accepts model + firmware + client version only -
    serial numbers, MAC addresses and other identifiers are rejected;
  * results are validated against the lab schema and stored as JSONL;
  * CORS is restricted to the lab origins.

Usage: python bridge.py [--host H] [--port P] [--token T]
"""
import argparse, json, os, re, secrets, sys, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_ORIGINS = {"http://127.0.0.1:9031", "http://localhost:9031",
                   "https://superbee40588.github.io"}
TESTS = ["N01", "N02", "N03", "N04"]
VERDICTS = {"PASS", "FAIL", "PROCESS_CRASH", "KERNEL_PANIC", "TIMEOUT", "INCONCLUSIVE", "NOT_EXECUTED"}
CONSOLE_FIELDS = {"model", "firmware", "clientVersion"}
MAX_BODY = 64 * 1024
RATE = 20            # requests per minute per token
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGDIR = os.path.join(BASE, "bridge")
os.makedirs(LOGDIR, exist_ok=True)
LOG = os.path.join(LOGDIR, "bridge-%s.jsonl" % time.strftime("%Y%m"))

STATE = {"token": None, "started": time.time(), "console": None, "results": []}
LOCK = threading.Lock()
HITS = []

def log(rec):
    rec["time"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    with LOCK:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

def rate_ok():
    now = time.time()
    with LOCK:
        HITS[:] = [h for h in HITS if now - h < 60]
        if len(HITS) >= RATE:
            return False
        HITS.append(now)
    return True

class H(BaseHTTPRequestHandler):
    server_version = "AFTERGLOW-bridge/1.0"
    protocol_version = "HTTP/1.1"

    def _cors(self):
        origin = self.headers.get("Origin", "")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        h = self.headers.get("Authorization", "")
        return h == "Bearer " + STATE["token"]

    def _origin(self):
        """Where the request came from. Loopback is a local client - it can
        never be evidence of PS4 hardware. A LAN client is still only
        client-reported: no console-held key proves the device."""
        ip = self.client_address[0]
        if ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            return "local-simulated"
        return "lan-client-unverified"

    def _body(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n <= 0 or n > MAX_BODY:
            return None
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return None

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        if not rate_ok():
            return self._json({"error": "rate limited"}, 429)
        if not self._auth():
            return self._json({"error": "unauthorized"}, 401)
        if self.path == "/session":
            return self._json({"session": STATE["started"], "console": STATE["console"],
                               "tests": TESTS, "results": len(STATE["results"]),
                               "origin": self._origin()})
        if self.path == "/tests":
            return self._json({"tests": TESTS})
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not rate_ok():
            return self._json({"error": "rate limited"}, 429)
        if not self._auth():
            return self._json({"error": "unauthorized"}, 401)
        b = self._body()
        if b is None:
            return self._json({"error": "body must be JSON, 1..65536 bytes"}, 400)
        if self.path == "/hello":
            extra = set(b) - CONSOLE_FIELDS
            if extra:
                return self._json({"error": "only model, firmware and clientVersion are accepted; "
                                            "remove: " + ", ".join(sorted(extra))}, 400)
            STATE["console"] = {"model": str(b.get("model", ""))[:64],
                                "firmware": str(b.get("firmware", ""))[:64],
                                "clientVersion": str(b.get("clientVersion", ""))[:64],
                                "origin": self._origin()}
            log({"event": "hello", "console": STATE["console"], "from": self.client_address[0]})
            return self._json({"ok": True, "origin": self._origin(),
                               "compatible": STATE["console"]["firmware"].startswith("14.04")})
        if self.path == "/result":
            need = ["testId", "primitive", "verdict", "method", "timestamp"]
            miss = [k for k in need if k not in b]
            if miss:
                return self._json({"error": "missing fields: " + ", ".join(miss)}, 400)
            if b["verdict"] not in VERDICTS:
                return self._json({"error": "verdict not allowed"}, 400)
            if b["method"] != "ps4-client":
                return self._json({"error": "method must be ps4-client"}, 400)
            if not isinstance(b["testId"], str) or len(b["testId"]) > 80:
                return self._json({"error": "bad testId"}, 400)
            clean = {k: str(b.get(k, ""))[:400] for k in
                     ("testId", "primitive", "verdict", "method", "timestamp", "actual")}
            clean["origin"] = self._origin()
            STATE["results"].append(clean)
            log({"event": "result", "result": clean, "from": self.client_address[0]})
            return self._json({"ok": True, "stored": len(STATE["results"]), "origin": self._origin()})
        return self._json({"error": "not found"}, 404)

    def log_message(self, fmt, *args):
        pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9032)
    ap.add_argument("--token", default=None)
    a = ap.parse_args()
    STATE["token"] = a.token or secrets.token_urlsafe(24)
    srv = ThreadingHTTPServer((a.host, a.port), H)
    print("bridge listening on http://%s:%d" % (a.host, a.port))
    print("session token: " + STATE["token"])
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
