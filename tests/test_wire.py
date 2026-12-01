"""Wire test for listen.py: bare list and the stage-2 coverage envelope.

Runs a real listener on a free port in a throwaway directory, so the repo loot/
is never touched. No mocks, no external deps.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

EXPIRY_CASES = (
    ("e0", "expirationDate", 0),
    ("ebad", "expirationDate", "abc"),
    ("eneg", "expirationDate", -1),
    ("e31", "expirationDate", 2 ** 31),
    ("e53", "expirationDate", 2 ** 53),
    ("eexp", "expires", "1700000000"),
)


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestWire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="ckwire")
        shutil.copy(os.path.join(ROOT, "listen.py"), cls.tmp)
        shutil.copytree(os.path.join(ROOT, "cklog"), os.path.join(cls.tmp, "cklog"))
        for name in ("c2auth.py",):
            src = os.path.join(ROOT, name)
            if os.path.isfile(src):
                shutil.copy(src, cls.tmp)
        cls.port = free_port()
        cls.log_path = os.path.join(cls.tmp, "listener.log")
        cls.log_file = open(cls.log_path, "wb")
        cls.proc = subprocess.Popen(
            [sys.executable, "-u", "listen.py", str(cls.port), "--bind", "127.0.0.1"],
            cwd=cls.tmp, stdout=cls.log_file, stderr=cls.log_file)
        cls.base = "http://127.0.0.1:%d" % cls.port
        for _ in range(100):
            try:
                urllib.request.urlopen(cls.base + "/health", timeout=1).read()
                return
            except Exception:
                time.sleep(0.05)
        cls.proc.terminate()
        raise RuntimeError("listener did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        cls.log_file.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def log_text(self):
        with open(self.log_path, encoding="utf-8", errors="replace") as f:
            return f.read()

    def post(self, obj):
        req = urllib.request.Request(
            self.base + "/", data=json.dumps(obj).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "X-CookieLog-Host": "TESTHOST"})
        return urllib.request.urlopen(req, timeout=5).read()

    def post_raw(self, body, claim_len=None):
        n = len(body) if claim_len is None else claim_len
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        s.sendall(("POST / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                   "Content-Type: application/json\r\nContent-Length: %d\r\n"
                   "X-CookieLog-Host: TESTHOST\r\nConnection: close\r\n\r\n"
                   % (self.port, n)).encode())
        s.sendall(body)
        s.shutdown(socket.SHUT_WR)
        resp = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            resp += chunk
        s.close()
        return int(resp.split(b" ", 2)[1]), resp

    def get(self, path):
        return json.loads(urllib.request.urlopen(self.base + path, timeout=5).read())

    def test_bare_list_then_envelope(self):
        cookie = {"domain": ".example.com", "name": "sid", "path": "/",
                  "value": "v1", "browser": "firefox", "profile": "p1"}
        self.assertEqual(self.post([cookie]), b"ok")
        health = self.get("/health")
        self.assertEqual(health["records"], 1)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "loot", "coverage.jsonl")))

        env = {
            "records": [dict(cookie, name="sid2", value="v2")],
            "coverage": {"run": "r1", "sources": [
                {"kind": "firefox", "browser": "firefox", "profile": "p1",
                 "path": "cookies.sqlite", "rows": 10, "decrypted": 9,
                 "failed": 1, "skipped": ""},
                {"kind": "chromium", "browser": "chrome", "profile": "Default",
                 "path": "Cookies", "rows": 0, "skipped": "no-key"},
            ]},
        }
        self.assertEqual(self.post(env), b"ok")
        health = self.get("/health")
        self.assertEqual(health["records"], 2)
        self.assertEqual(health["coverage"], 1)

        rows = self.get("/coverage")
        self.assertEqual(len(rows), 1)
        m = rows[0]
        self.assertEqual(m["host"], "TESTHOST")     # Header fills the missing host
        self.assertEqual(m["run"], "r1")
        self.assertEqual(m["totals"]["rows"], 10)
        self.assertEqual(m["totals"]["decrypted"], 9)
        self.assertEqual(m["totals"]["skipped_sources"], 1)

    def test_invalid_utf8_rejected(self):
        before = self.get("/health")["records"]
        status, resp = self.post_raw(b'[{"name":"edge","value":"\xff"}]')
        self.assertEqual(status, 400)
        self.assertIn(b"bad json", resp)
        self.assertEqual(self.get("/health")["records"], before)

    def test_unnamed_rows_logged(self):
        before = self.get("/health")["records"]
        self.assertEqual(self.post([{"value": "x"},
                                    {"name": "named_edge", "value": "v"}]), b"ok")
        self.assertEqual(self.get("/health")["records"], before + 1)
        self.assertIn("dropped 1 unnamed or non-object row", self.log_text())

    def test_expiry_edges(self):
        rows = [{"domain": ".edge.test", "name": name, "path": "/", "value": name,
                 "browser": "firefox", "profile": "p1", field: value}
                for name, field, value in EXPIRY_CASES]
        self.assertEqual(self.post(rows), b"ok")
        by_name = {c["name"]: c for c in self.get("/all")}
        for name, field, value in EXPIRY_CASES:
            self.assertIn(name, by_name)
            self.assertEqual(by_name[name][field], value)
        session_names = {c["name"] for c in self.get("/session")}
        self.assertEqual({n for n, _, _ in EXPIRY_CASES} & session_names, {"e0", "ebad"})
        with open(os.path.join(self.tmp, "loot", "all_cookies.txt"), encoding="utf-8") as f:
            txt = f.read()
        for line, expected in (("e0", "0"), ("ebad", "0"), ("eneg", "-1"),
                               ("e31", "2147483648"), ("e53", "9007199254740992"),
                               ("eexp", "1700000000")):
            self.assertIn("\t%s\t%s\t%s" % (expected, line, line), txt)

    def test_large_value_roundtrip(self):
        before = self.get("/health")["records"]
        value = "A" * 4096
        self.assertEqual(self.post([{"domain": ".bulk.test", "name": "big_value",
                                     "path": "/", "value": value, "browser": "firefox",
                                     "profile": "p1"}]), b"ok")
        self.assertEqual(self.get("/health")["records"], before + 1)
        rows = [c for c in self.get("/all") if c["name"] == "big_value"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["value"], value)

    def test_ten_thousand_rows(self):
        before = self.get("/health")["records"]
        rows = [{"domain": ".bulk.test", "name": "bulk%05d" % i, "path": "/",
                 "value": "v", "browser": "firefox", "profile": "p1"}
                for i in range(10000)]
        self.assertEqual(self.post(rows), b"ok")
        self.assertEqual(self.get("/health")["records"], before + len(rows))


if __name__ == "__main__":
    unittest.main()
