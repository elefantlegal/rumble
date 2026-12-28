"""Rumble Relay: one team's authenticated, immutable encrypted record store.

Run behind an HTTPS reverse proxy. RUMBLE_RELAY_TOKEN is a 64-character hex
capability supplied only in the process environment; no encryption keys are held
here. A separate deployment and token are required for each team.
"""

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

MAX_RECORD = 8 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MAX_RECORDS = 4096
MAX_PAGE = 128
AGE_MAGIC = b"age-encryption.org/v1\n"
HEX_ID = re.compile(r"[0-9a-f]{64}\Z")


class Rejected(Exception):
    def __init__(self, status):
        self.status = status


def valid_record(digest, blob):
    # Format checking prevents accidental plaintext uploads, not a proof that a
    # sender encrypted. Only end-to-end age decryption verifies authenticity.
    return blob.startswith(AGE_MAGIC) and hmac.compare_digest(
        hashlib.sha256(blob).hexdigest(), digest
    )


class RateLimit:
    """Thread-safe fixed 60-second windows, with bounded per-peer state."""

    def __init__(self, limit, max_keys=4096, clock=time.monotonic):
        self.limit = limit
        self.max_keys = max_keys
        self.clock = clock
        self.window = None
        self.counts = {}
        self.lock = threading.Lock()

    def admit(self, key):
        with self.lock:
            window = int(self.clock() // 60)
            if window != self.window:
                self.counts.clear()
                self.window = window
            count = self.counts.get(key, 0)
            if count >= self.limit:
                raise Rejected(429)
            if key not in self.counts and len(self.counts) >= self.max_keys:
                raise Rejected(429)
            self.counts[key] = count + 1


class Store:
    def __init__(self, path, max_record=MAX_RECORD, max_total=MAX_TOTAL, max_records=MAX_RECORDS):
        self.path = path
        self.max_record = max_record
        self.max_total = max_total
        self.max_records = max_records
        path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(path) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS records (digest TEXT PRIMARY KEY, blob BLOB NOT NULL)"
            )

    def push(self, digest, blob):
        if len(blob) > self.max_record:
            raise Rejected(413)
        if not valid_record(digest, blob):
            raise Rejected(422)
        with sqlite3.connect(self.path) as connection:
            # Admission and insertion share a write transaction across processes.
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM records WHERE digest = ?", (digest,)).fetchone():
                return False
            count, size = connection.execute(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(blob)), 0) FROM records"
            ).fetchone()
            if count >= self.max_records or size + len(blob) > self.max_total:
                raise Rejected(507)
            connection.execute("INSERT INTO records VALUES (?, ?)", (digest, blob))
        return True

    def pull(self, digest):
        with sqlite3.connect(self.path) as connection:
            row = connection.execute("SELECT blob FROM records WHERE digest = ?", (digest,)).fetchone()
        if row is None:
            raise Rejected(404)
        if len(row[0]) > self.max_record or not valid_record(digest, row[0]):
            raise Rejected(422)
        return row[0]

    def listing(self, after, limit):
        with sqlite3.connect(self.path) as connection:
            rows = connection.execute(
                "SELECT digest FROM records WHERE digest > ? ORDER BY digest LIMIT ?",
                (after, limit + 1),
            ).fetchall()
        ids = [row[0] for row in rows[:limit]]
        return {"records": ids, "next": ids[-1] if len(rows) > limit else None}


class Handler(BaseHTTPRequestHandler):
    server_version = "RumbleRelay"
    sys_version = ""

    def log_message(self, *_args):
        # Request paths, credentials and bodies must never enter access logs.
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def answer(self, status, body=b"", content_type="application/octet-stream"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if status == 429:
            self.send_header("Retry-After", "60")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(body)

    def dispatch(self):
        try:
            # Only the socket peer is trusted; forwarding headers are client input.
            self.server.ip_limit.admit(self.client_address[0])
            authorization = self.headers.get_all("Authorization", [])
            expected = f"Bearer {self.server.token}".encode()
            if len(authorization) != 1 or not hmac.compare_digest(
                authorization[0].encode("utf-8"), expected
            ):
                raise Rejected(401)
            # One deployment/token is one team, shared across all peer addresses.
            self.server.team_limit.admit("team")
            url = urlsplit(self.path)
            if url.scheme or url.netloc or url.fragment:
                raise Rejected(400)
            if url.path == "/v1/records" and self.command == "GET":
                query = parse_qs(url.query, keep_blank_values=True)
                if set(query) - {"after", "limit"} or any(len(v) != 1 for v in query.values()):
                    raise Rejected(400)
                after = query.get("after", [""])[0]
                limit = int(query.get("limit", [str(MAX_PAGE)])[0])
                if (after and not HEX_ID.fullmatch(after)) or not 1 <= limit <= MAX_PAGE:
                    raise Rejected(400)
                body = json.dumps(self.server.store.listing(after, limit)).encode()
                self.answer(200, body, "application/json")
                return
            prefix = "/v1/records/"
            if not url.path.startswith(prefix):
                raise Rejected(404)
            digest = url.path[len(prefix):]
            if not HEX_ID.fullmatch(digest) or url.query:
                raise Rejected(400)
            if self.command == "GET":
                self.answer(200, self.server.store.pull(digest))
                return
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or self.headers.get("Transfer-Encoding") is not None:
                raise Rejected(411)
            if not lengths[0].isascii() or not lengths[0].isdecimal():
                raise Rejected(400)
            length = int(lengths[0])
            if length > self.server.store.max_record:
                raise Rejected(413)
            if self.headers.get("Content-Type") != "application/octet-stream":
                raise Rejected(415)
            blob = self.rfile.read(length)
            if len(blob) != length:
                raise Rejected(400)
            created = self.server.store.push(digest, blob)
            self.answer(201 if created else 204)
        except Rejected as error:
            self.answer(error.status)
        except ValueError:
            self.answer(400)
        except sqlite3.Error:
            self.answer(503)
        except (TimeoutError, ConnectionError):
            self.close_connection = True

    do_GET = dispatch
    do_PUT = dispatch


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, store, token):
        self.store = store
        self.token = token
        self.ip_limit = RateLimit(60)
        self.team_limit = RateLimit(600, max_keys=1)
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Avoid traceback dumps containing request-derived details.
        pass


def make_server(address, database, token, **caps):
    if not HEX_ID.fullmatch(token):
        raise ValueError("RUMBLE_RELAY_TOKEN must contain 64 lowercase hex characters")
    return Server(address, Store(database, **caps), token)


def main():
    os.umask(0o077)
    token = os.environ.pop("RUMBLE_RELAY_TOKEN", "")
    # Container port must only be published on loopback, behind an HTTPS proxy.
    server = make_server(("0.0.0.0", 8080), Path("/data/relay.db"), token)
    with server:
        server.serve_forever()


if __name__ == "__main__":
    main()
