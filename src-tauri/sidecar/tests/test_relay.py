"""Relay transport tests using synthetic opaque records and a temporary database."""

import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("rumble_relay", ROOT / "relay/server.py")
relay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(relay)
TOKEN = "a" * 64
BLOB = b"age-encryption.org/v1\n" + b"synthetic opaque ciphertext" * 8


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.server = relay.make_server(
            ("127.0.0.1", 0), Path(self.directory.name) / "relay.db", TOKEN,
            max_record=1024, max_total=2048, max_records=2,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.directory.cleanup()

    def request(self, method, path, data=None, token=TOKEN):
        request = Request(self.url + path, data=data, method=method, headers={
            "Authorization": f"Bearer {token}", "Content-Type": "application/octet-stream",
        })
        try:
            with urlopen(request, timeout=2) as response:
                return response.status, response.read()
        except HTTPError as error:
            return error.code, error.read()

    def push(self, blob=BLOB):
        digest = hashlib.sha256(blob).hexdigest()
        return digest, self.request("PUT", "/v1/records/" + digest, blob)

    def test_push_pull_and_idempotence(self):
        digest, result = self.push()
        self.assertEqual(result[0], 201)
        self.assertEqual(self.push()[1][0], 204)
        self.assertEqual(self.request("GET", "/v1/records/" + digest), (200, BLOB))
        status, body = self.request("GET", "/v1/records")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"records": [digest], "next": None})
        # The database survives reopening the server; no plaintext metadata is stored.
        store = relay.Store(Path(self.directory.name) / "relay.db", 1024, 2048, 2)
        self.assertEqual(store.pull(digest), BLOB)

    def test_tampering_is_rejected_without_replacing_record(self):
        digest, _ = self.push()
        status, _ = self.request("PUT", "/v1/records/" + digest, BLOB + b"changed")
        self.assertEqual(status, 422)
        self.assertEqual(self.request("GET", "/v1/records/" + digest), (200, BLOB))

    def test_caps_reject_oversize_and_full_store(self):
        self.assertEqual(self.push(BLOB + b"x" * 1024)[1][0], 413)
        self.assertEqual(self.push()[1][0], 201)
        self.assertEqual(self.push(BLOB + b"2")[1][0], 201)
        self.assertEqual(self.push(BLOB + b"3")[1][0], 507)
        self.assertEqual(self.push()[1][0], 204)

    def test_total_bytes_cap(self):
        self.server.store.max_total = len(BLOB)
        self.assertEqual(self.push()[1][0], 201)
        self.assertEqual(self.push(BLOB + b"2")[1][0], 507)

    def test_auth_applies_to_push_pull_and_listing(self):
        digest, _ = self.push()
        for method, path, data in [
            ("PUT", "/v1/records/" + digest, BLOB),
            ("GET", "/v1/records/" + digest, None),
            ("GET", "/v1/records", None),
        ]:
            self.assertEqual(self.request(method, path, data, token="wrong")[0], 401)

    def test_plaintext_and_invalid_ids_are_rejected(self):
        self.assertEqual(self.push(b"confidential document")[1][0], 422)
        self.assertEqual(self.request("GET", "/v1/records/invalid")[0], 400)
        self.assertEqual(self.request("GET", "/v1/records/" + "0" * 64)[0], 404)

    def test_listing_cursor_and_limit_are_bounded(self):
        ids = sorted([self.push()[0], self.push(BLOB + b"2")[0]])
        status, data = self.request("GET", "/v1/records?limit=1")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"records": ids[:1], "next": ids[0]})
        status, data = self.request("GET", "/v1/records?limit=1&after=" + ids[0])
        self.assertEqual(json.loads(data), {"records": ids[1:], "next": None})
        self.assertEqual(self.request("GET", "/v1/records?limit=100000")[0], 400)

    def test_corrupted_storage_is_not_returned(self):
        digest, _ = self.push()
        with sqlite3.connect(Path(self.directory.name) / "relay.db") as connection:
            connection.execute("UPDATE records SET blob = ? WHERE digest = ?", (BLOB + b"changed", digest))
        self.assertEqual(self.request("GET", "/v1/records/" + digest)[0], 422)

    def test_missing_server_token_is_refused(self):
        with self.assertRaises(ValueError):
            relay.make_server(("127.0.0.1", 0), Path(self.directory.name) / "other.db", "")

    def test_server_default_rate_limits(self):
        self.assertEqual(self.server.ip_limit.limit, 60)
        self.assertEqual(self.server.team_limit.limit, 600)

    def test_ip_rate_limit_precedes_auth_and_ignores_forwarded_headers(self):
        now = [120.0]
        self.server.ip_limit = relay.RateLimit(2, clock=lambda: now[0])
        self.assertEqual(self.request("GET", "/v1/records", token="wrong")[0], 401)
        self.assertEqual(self.request("GET", "/v1/records")[0], 200)
        request = Request(self.url + "/v1/records", headers={
            "Authorization": f"Bearer {TOKEN}", "X-Forwarded-For": "different-peer",
        })
        with self.assertRaises(HTTPError) as caught:
            urlopen(request, timeout=2)
        self.assertEqual(caught.exception.code, 429)
        self.assertEqual(caught.exception.headers["Retry-After"], "60")
        caught.exception.close()
        now[0] = 180.0
        self.assertEqual(self.request("GET", "/v1/records")[0], 200)

    def test_team_rate_limit_covers_push_pull_and_listing(self):
        now = [120.0]
        self.server.team_limit = relay.RateLimit(1, clock=lambda: now[0])
        digest, response = self.push()
        self.assertEqual(response[0], 201)
        for method, path, data in [
            ("PUT", "/v1/records/" + digest, BLOB),
            ("GET", "/v1/records/" + digest, None),
            ("GET", "/v1/records", None),
        ]:
            # A fresh peer budget cannot reset the shared authenticated team budget.
            self.server.ip_limit = relay.RateLimit(60, clock=lambda: now[0])
            self.assertEqual(self.request(method, path, data)[0], 429)
        now[0] = 180.0
        self.assertEqual(self.request("GET", "/v1/records/" + digest), (200, BLOB))
        now[0] = 240.0
        self.assertEqual(self.request("GET", "/v1/records", token="wrong")[0], 401)
        self.assertEqual(self.request("GET", "/v1/records")[0], 200)

    def test_rate_limit_is_atomic_and_bounds_peer_state(self):
        from concurrent.futures import ThreadPoolExecutor

        now = [120.0]
        limiter = relay.RateLimit(5, max_keys=2, clock=lambda: now[0])
        def attempt(_):
            try:
                limiter.admit("peer-a")
                return True
            except relay.Rejected as error:
                self.assertEqual(error.status, 429)
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(20))), 5)
        limiter.admit("peer-b")
        with self.assertRaises(relay.Rejected) as caught:
            limiter.admit("peer-c")
        self.assertEqual(caught.exception.status, 429)
        self.assertEqual(len(limiter.counts), 2)
        now[0] = 180.0
        limiter.admit("peer-c")
        self.assertEqual(limiter.counts, {"peer-c": 1})

    def test_openapi_matches_routes(self):
        spec = json.loads((ROOT / "relay/openapi.json").read_text())
        self.assertIn("get", spec["paths"]["/v1/records"])
        self.assertEqual(set(spec["paths"]["/v1/records/{digest}"]), {"parameters", "get", "put"})


if __name__ == "__main__":
    unittest.main()
