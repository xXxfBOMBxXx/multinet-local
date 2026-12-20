#!/usr/bin/env python3
"""Lab origin server: Range-capable, deterministic content, per-uplink throttling.

Runs inside a network namespace. Clients are told apart by source subnet, which is how the
lab emulates two uplinks of different capacity without root on the host:

    192.168.11.0/24 -> WAN1 (default 8 MiB/s, shared by all connections of that uplink)
    192.168.22.0/24 -> WAN2 (default 24 MiB/s)

Endpoints:
    /lab/file.bin?size=N        honours Range (ETag "mnlab-N")
    /lab/norange.bin?size=N     ignores Range, always answers 200 with the whole body

Content is derived from sha256("mnlab:<block>:<word>") so the expected digest of any file can
be recomputed independently (see `expected_sha256`).
"""
import hashlib
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MIB = 1 << 20
BLOCK = MIB
CHUNK = 64 * 1024
RATES = {"192.168.11.": 8 * MIB, "192.168.22.": 24 * MIB}
# The lab must stay light: it runs on the user's machine, possibly with no swap and little
# free memory (an early version cached the whole file and helped push a 12 GiB machine into OOM).
CACHE_BLOCKS = 32
_cache = {}
_cache_lock = threading.Lock()


def block(index, cache=True):
    """1 MiB block `index` of the deterministic lab content.

    The server keeps a small cache of recent blocks; a caller that streams the whole file
    once (`expected_sha256`) passes `cache=False` so its memory stays flat.
    """
    with _cache_lock:
        b = _cache.get(index)
    if b is None:
        out = bytearray()
        word = 0
        while len(out) < BLOCK:
            out += hashlib.sha256(b"mnlab:%d:%d" % (index, word)).digest()
            word += 1
        b = bytes(out[:BLOCK])
        if cache:
            with _cache_lock:
                if len(_cache) >= CACHE_BLOCKS:
                    _cache.clear()
                _cache[index] = b
    return b


def expected_sha256(size):
    h = hashlib.sha256()
    done = 0
    i = 0
    while done < size:
        b = block(i, cache=False)[: min(BLOCK, size - done)]
        h.update(b)
        done += len(b)
        i += 1
    return h.hexdigest()


class Bucket:
    def __init__(self, rate):
        self.rate = float(rate)
        self.tokens = float(rate)
        self.lock = threading.Lock()
        self.t = time.monotonic()

    def take(self, n):
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.rate, self.tokens + (now - self.t) * self.rate)
                self.t = now
                if self.tokens >= n:
                    self.tokens -= n
                    return
                wait = (n - self.tokens) / self.rate
            time.sleep(min(wait, 0.02))


_buckets = {}
_buckets_lock = threading.Lock()


def bucket_for(ip):
    rate = next((r for net, r in RATES.items() if ip.startswith(net)), 100 * MIB)
    with _buckets_lock:
        b = _buckets.get(rate)
        if b is None:
            b = _buckets[rate] = Bucket(rate)
        return b


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (time.strftime("%H:%M:%S"), fmt % args))
        sys.stderr.flush()

    def _params(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        try:
            size = int(q.get("size", ["0"])[0])
        except ValueError:
            size = 0
        return url.path, size

    def do_HEAD(self):
        self._serve(head=True)

    def do_GET(self):
        self._serve(head=False)

    def _serve(self, head):
        path, size = self._params()
        if size <= 0 or size > 2 * 1024 * MIB:
            self.send_error(400, "size query parameter (bytes) required, up to 2 GiB")
            return
        rng = self.headers.get("Range")
        partial = False
        start, end = 0, size - 1
        if path == "/lab/file.bin" and rng:
            try:
                unit, spec = rng.split("=", 1)
                if unit.strip() != "bytes":
                    raise ValueError
                s, _, e = spec.partition("-")
                if s == "":
                    start, end = max(0, size - int(e)), size - 1
                else:
                    start, end = int(s), (int(e) if e else size - 1)
                if start >= size or end >= size or start > end:
                    raise ValueError
                partial = True
            except ValueError:
                self.send_error(416, "bad range")
                return
        length = end - start + 1
        self.send_response(206 if partial else 200)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", '"mnlab-%d"' % size)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(length))
        if partial:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
        self.end_headers()
        if head:
            return
        bkt = bucket_for(self.client_address[0])
        sent = 0
        try:
            pos = start
            while pos <= end:
                data = block(pos // BLOCK)
                off = pos % BLOCK
                piece = data[off: off + min(CHUNK, end - pos + 1)]
                bkt.take(len(piece))
                self.wfile.write(piece)
                pos += len(piece)
                sent += len(piece)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.log_message("%s %s -> %s %d/%d bytes", self.client_address[0], rng or "-", 206 if partial else 200, sent, length)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    for arg in sys.argv[2:]:
        net, mib = arg.split("=")
        RATES[net] = int(float(mib) * MIB)
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    srv.daemon_threads = True
    sys.stderr.write("lab server on :%d rates=%s\n" % (port, RATES))
    srv.serve_forever()
