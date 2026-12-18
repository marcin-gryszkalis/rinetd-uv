"""
Flow control (SAST-2026-12 H1): rinetd stops reading from one side while max_pending_buffers
buffers wait to be sent to the other side, so a receiver slower than its sender cannot make it
buffer without limit; max_memory closes the connection holding the most data when all
connections together hold more.
"""
import hashlib
import json
import socket
import subprocess
import threading
import time

import pytest

from .utils import get_free_port, wait_for_port

MiB = 1024 * 1024

# Period of the test stream: a prime, so that it never lines up with buffer sizes and a
# reordered or repeated buffer cannot match by accident
PERIOD = 1_000_003
PATTERN = hashlib.shake_256(b"rinetd flow control").digest(PERIOD)
PATTERN2 = PATTERN + PATTERN


def pattern_bytes(pos, size):
    out = bytearray()
    while size > 0:
        off = pos % PERIOD
        n = min(size, PERIOD - off)
        out += PATTERN[off:off + n]
        pos += n
        size -= n
    return bytes(out)


def check_pattern(pos, chunk):
    """chunk must be the stream bytes at pos (chunks are shorter than PERIOD)"""
    off = pos % PERIOD
    return chunk == PATTERN2[off:off + len(chunk)]


def rss_kib(pid):
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout
    return int(out.strip())


class Backend(threading.Thread):
    """TCP backend running handler(conn) for every connection, in a thread of its own"""

    def __init__(self, handler):
        super().__init__(daemon=True)
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        self.stopped = threading.Event()

    def run(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            self.handler(conn, self.stopped)
        except OSError:
            pass

    def stop(self):
        self.stopped.set()
        self.sock.close()
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass


def stream_out(total):
    """Backend handler: send total bytes of the test stream, then close"""
    def handler(conn, stopped):
        pos = 0
        while pos < total and not stopped.is_set():
            n = min(256 * 1024, total - pos)
            conn.sendall(pattern_bytes(pos, n))
            pos += n
        conn.shutdown(socket.SHUT_WR)
        while not stopped.is_set() and conn.recv(65536):
            pass
        conn.close()
    return handler


def never_read(conn, stopped):
    stopped.wait()


def echo(conn, stopped):
    while True:
        data = conn.recv(65536)
        if not data:
            break
        conn.sendall(data)
    conn.shutdown(socket.SHUT_WR)
    conn.close()


class Rinetd:
    def __init__(self, rinetd_path, tmp_path, global_opts, rule_opts, backend_port, port=None):
        self.port = port or get_free_port()
        self.tmp_path = tmp_path
        self.status_file = tmp_path / "status.json"
        self.log_file = tmp_path / "connections.log"
        g = "".join(f"  {k}: {v}\n" for k, v in global_opts.items())
        r = "".join(f"    {k}: {v}\n" for k, v in rule_opts.items())
        self.config = tmp_path / "rinetd.yaml"
        self.config.write_text(
            "global:\n"
            f'  log_file: "{self.log_file}"\n'
            "  status:\n"
            "    enabled: true\n"
            f'    file: "{self.status_file}"\n'
            "    interval: 1\n"
            "    format: json\n"
            f"{g}"
            "rules:\n"
            "  - name: flow\n"
            f'    bind: "127.0.0.1:{self.port}/tcp"\n'
            f'    connect: "127.0.0.1:{backend_port}/tcp"\n'
            f"{r}")
        self.err = tmp_path / "rinetd.err"
        self.err_f = open(self.err, "w")
        self.proc = subprocess.Popen([rinetd_path, "-f", "-c", str(self.config)],
                                     stdout=subprocess.DEVNULL, stderr=self.err_f)
        assert wait_for_port(self.port), self.stderr()

    def stderr(self):
        return self.err.read_text(errors="replace")

    def rss(self):
        return rss_kib(self.proc.pid) * 1024

    def status(self):
        """Wait for a status file written after now and return its flow_control section"""
        start = time.time()
        while True:
            try:
                if self.status_file.stat().st_mtime > start:
                    return json.loads(self.status_file.read_text())["flow_control"]
            except (FileNotFoundError, ValueError):
                pass
            assert time.time() - start < 5, "no status file written"
            time.sleep(0.1)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.err_f.close()


@pytest.fixture
def start(rinetd_path, tmp_path):
    started = []

    def _start(handler, global_opts=None, rule_opts=None):
        backend = Backend(handler)
        backend.start()
        started.append(backend)
        r = Rinetd(rinetd_path, tmp_path, global_opts or {}, rule_opts or {}, backend.port)
        started.append(r)
        return r

    yield _start
    for obj in reversed(started):
        obj.stop()


def non_reading_client(port):
    """A client that does not read (until the test says so)"""
    return socket.create_connection(("127.0.0.1", port), timeout=10)


def read_and_check(sock, total, pause=0.0, chunk=65536):
    """Read the test stream until EOF; returns the number of bytes, all checked against the pattern"""
    pos = 0
    while True:
        data = sock.recv(chunk)
        if not data:
            return pos
        assert check_pattern(pos, data), f"stream corrupted at byte {pos}"
        pos += len(data)
        assert pos <= total
        if pause:
            time.sleep(pause)


def wait_rss_above(r, limit, timeout):
    deadline = time.time() + timeout
    while r.rss() <= limit and time.time() < deadline:
        time.sleep(0.1)
    return r.rss()


def test_non_reading_client_does_not_grow_memory(start):
    """The SAST case: a 512 MiB download to a client that does not read. Before: 400+ MiB of RSS in a second."""
    r = start(stream_out(512 * MiB))
    client = non_reading_client(r.port)
    try:
        rss = wait_rss_above(r, 64 * MiB, 3)
        assert rss < 64 * MiB, f"rinetd holds {rss // MiB} MiB for a client that does not read"
        fc = r.status()
        assert fc["paused_streams"] >= 1 and fc["pauses"] >= 1, fc
        # 16 buffers of 64 KiB, plus what can be in flight in one loop iteration
        assert fc["pending_bytes"] <= 4 * MiB, fc
        assert fc["max_pending_buffers"] == 16

        # Reading resumes once the client reads, and nothing is lost or reordered
        client.settimeout(10)
        pos = 0
        while pos < 32 * MiB:
            data = client.recv(65536)
            assert data and check_pattern(pos, data), f"stream corrupted at byte {pos}"
            pos += len(data)
    finally:
        client.close()


def test_backend_that_does_not_read_stops_the_client(start):
    """Upload direction: the backend does not read; the client's sends block instead of rinetd buffering"""
    r = start(never_read)
    client = socket.create_connection(("127.0.0.1", r.port))
    sent = [0]

    def send():
        try:
            while sent[0] < 512 * MiB:
                sent[0] += client.send(pattern_bytes(sent[0], 256 * 1024))
        except OSError:
            pass

    t = threading.Thread(target=send, daemon=True)
    t.start()
    try:
        time.sleep(2)
        rss = r.rss()
        assert rss < 64 * MiB, f"rinetd holds {rss // MiB} MiB for a backend that does not read"
        assert sent[0] < 64 * MiB, f"the client could send {sent[0] // MiB} MiB to a backend that does not read"
        assert r.status()["paused_streams"] >= 1
    finally:
        # shutdown() wakes the sending thread, close() alone would leave it blocked
        client.shutdown(socket.SHUT_RDWR)
        client.close()
        t.join(timeout=5)


def test_slow_reader_gets_everything(start):
    """A client slower than the backend: reading stops and starts many times; the data must arrive complete and in order"""
    total = 64 * MiB
    r = start(stream_out(total), {"max_pending_buffers": 2})
    with socket.create_connection(("127.0.0.1", r.port), timeout=30) as client:
        # At most 4 reads of 64 KiB per 2 ms: well below what the backend sends on loopback
        assert read_and_check(client, total, pause=0.0005) == total
    fc = r.status()
    assert fc["pauses"] > 10, fc
    assert fc["paused_streams"] == 0 and fc["pending_bytes"] == 0, fc


def test_both_directions_with_half_close(start):
    """Echo through rinetd with both directions limited; the client half-closes after sending"""
    total = 32 * MiB
    r = start(echo, {"max_pending_buffers": 2})
    client = socket.create_connection(("127.0.0.1", r.port), timeout=30)

    def send():
        pos = 0
        while pos < total:
            n = min(65536, total - pos)
            client.sendall(pattern_bytes(pos, n))
            pos += n
        client.shutdown(socket.SHUT_WR)

    t = threading.Thread(target=send, daemon=True)
    t.start()
    try:
        assert read_and_check(client, total, pause=0.0005) == total
        t.join(timeout=10)
    finally:
        client.close()
    assert r.status()["pauses"] > 0


@pytest.mark.parametrize("limit", [16, 0], ids=["default", "unlimited"])
def test_response_after_client_half_close_is_complete(start, limit):
    """The client half-closes right after its request and reads the response slowly; the backend sends it and
    closes. Both EOFs arrive while most of the response still waits for the client: closing then cut it off."""
    total = 32 * MiB

    def respond(conn, stopped):
        while conn.recv(65536):
            pass
        stream_out(total)(conn, stopped)

    r = start(respond, {"max_pending_buffers": limit})
    with socket.create_connection(("127.0.0.1", r.port), timeout=30) as client:
        client.sendall(b"request")
        client.shutdown(socket.SHUT_WR)
        assert read_and_check(client, total, pause=0.0005) == total


def test_zero_means_no_limit(start):
    """max_pending_buffers: 0 restores the behaviour before 3.0 (and is warned about)"""
    r = start(stream_out(128 * MiB), {"max_pending_buffers": 0})
    client = non_reading_client(r.port)
    try:
        rss = wait_rss_above(r, 80 * MiB, 10)
        assert rss > 80 * MiB, "without a limit rinetd should buffer the download"
        assert r.status()["pauses"] == 0
    finally:
        client.close()
    assert "buffered without limit" in r.stderr()


def test_rule_limit_overrides_global(start):
    r = start(stream_out(512 * MiB), {"max_pending_buffers": 0}, {"max_pending_buffers": 4})
    client = non_reading_client(r.port)
    try:
        time.sleep(2)
        assert r.rss() < 64 * MiB
        assert r.status()["paused_streams"] >= 1
    finally:
        client.close()


def test_max_memory_closes_the_largest_connection(start):
    """Without per-connection limit, max_memory closes the connection that holds the data; others keep working"""
    backends = {}

    def handler(conn, stopped):
        # The first byte the client sends picks the backend behaviour
        kind = conn.recv(1)
        if kind == b"d":
            stream_out(512 * MiB)(conn, stopped)
        else:
            conn.sendall(kind)
            echo(conn, stopped)
    r = start(handler, {"max_pending_buffers": 0, "max_memory": "16M"})

    small = socket.create_connection(("127.0.0.1", r.port), timeout=5)
    small.sendall(b"e")
    assert small.recv(1) == b"e"

    big = non_reading_client(r.port)
    big.sendall(b"d")
    try:
        deadline = time.time() + 10
        while "done-memory-limit" not in (r.log_file.read_text() if r.log_file.exists() else ""):
            assert time.time() < deadline, f"no connection closed by max_memory:\n{r.stderr()}"
            time.sleep(0.1)
        assert "more than max_memory" in r.stderr()
        assert r.rss() < 128 * MiB

        # The connection holding nothing is untouched
        small.sendall(b"still here")
        assert small.recv(64) == b"still here"
        fc = r.status()
        assert fc["memory_limit_closed"] == 1, fc
        assert fc["max_memory"] == 16 * MiB
        assert fc["pending_bytes_peak"] > 16 * MiB, fc
        assert r.log_file.read_text().count("done-memory-limit") == 1
    finally:
        small.close()
        big.close()


def pump(conn, stopped):
    """Backend handler: send as fast as the connection takes it, until the test stops"""
    chunk = bytes(256 * 1024)
    while not stopped.is_set():
        conn.sendall(chunk)


def sink(counter):
    """Backend handler: read until EOF, adding the bytes to counter[0]"""
    def handler(conn, stopped):
        buf = bytearray(256 * 1024)
        while not stopped.is_set():
            n = conn.recv_into(buf)
            if not n:
                break
            counter[0] += n
    return handler


@pytest.mark.parametrize("direction", ["download", "upload"])
@pytest.mark.parametrize("buffer_size", [4096, 16384, 32768])
def test_small_buffer_keeps_throughput(start, buffer_size, direction):
    """
    Socket buffers sized from a small buffer_size gave a TCP window below one loopback segment (about 64 KiB): the
    sender waited for timers, and a transfer fell to 0.1 MiB/s (download) or 3-30 MiB/s (upload), since 2.x. A small
    buffer may cost throughput, it must not stop the transfer: the limit is far below the fixed rate (200-900 MiB/s)
    and above the stalled one. Systems whose loopback has a smaller MTU never stalled and pass either way.
    """
    received = [0]
    r = start(pump if direction == "download" else sink(received), {"buffer_size": buffer_size})
    duration = 2.0
    chunk = bytearray(256 * 1024)
    with socket.create_connection(("127.0.0.1", r.port), timeout=5) as c:
        c.settimeout(0.5)       # a stalled transfer must not hold the test beyond its duration
        t0 = time.monotonic()
        end = t0 + duration
        try:
            while time.monotonic() < end:
                if direction == "download":
                    n = c.recv_into(chunk)
                    assert n, "rinetd closed the connection"
                    received[0] += n
                else:
                    c.send(chunk)
        except socket.timeout:
            pass
        # Counted where the data arrives: in an upload, what the client sent may still be in its socket buffer
        done = received[0]
        elapsed = time.monotonic() - t0
    rate = done / elapsed / MiB
    assert rate >= 30, f"buffer_size {buffer_size}: {direction} at {rate:.1f} MiB/s"


class TestConfiguration:
    def _check(self, rinetd_path, tmp_path, global_opts, rule_opts=""):
        config = tmp_path / "check.yaml"
        config.write_text(("global:\n" + global_opts if global_opts else "") + "rules:\n  - name: r\n"
                          '    bind: "127.0.0.1:1/tcp"\n    connect: "127.0.0.1:2/tcp"\n' + rule_opts)
        return subprocess.run([rinetd_path, "-t", "-c", str(config)], capture_output=True, text=True, timeout=30)

    @pytest.mark.parametrize("opts", [
        "  max_memory: 0\n", "  max_memory: 1048576\n", "  max_memory: 512M\n", "  max_memory: 2g\n",
        "  max_memory: 64K\n", "  max_pending_buffers: 1\n", "  max_pending_buffers: 1048576\n",
    ])
    def test_accepted(self, rinetd_path, tmp_path, opts):
        r = self._check(rinetd_path, tmp_path, opts)
        assert r.returncode == 0, r.stderr

    @pytest.mark.parametrize("opts", [
        "  max_memory: -1\n", "  max_memory: 12X\n", "  max_memory: 1.5G\n", '  max_memory: ""\n',
        "  max_memory: M\n", "  max_memory: 99999999T\n", "  max_memory: 16 M\n",
        "  max_pending_buffers: -1\n", "  max_pending_buffers: 1048577\n", "  max_pending_buffers: many\n",
    ])
    def test_rejected(self, rinetd_path, tmp_path, opts):
        r = self._check(rinetd_path, tmp_path, opts)
        assert r.returncode == 1, r.stderr
        assert "is not usable" in r.stderr

    def test_rule_value_rejected(self, rinetd_path, tmp_path):
        r = self._check(rinetd_path, tmp_path, "", "    max_pending_buffers: -1\n")
        assert r.returncode == 1, r.stderr

    def test_default_is_quiet(self, rinetd_path, tmp_path):
        r = self._check(rinetd_path, tmp_path, "  max_memory: 1G\n")
        assert r.returncode == 0 and "max_pending_buffers" not in r.stderr and "max_memory" not in r.stderr, r.stderr

    def test_unbounded_is_warned(self, rinetd_path, tmp_path):
        r = self._check(rinetd_path, tmp_path, "  max_pending_buffers: 0\n")
        assert r.returncode == 0 and "buffered without limit" in r.stderr, r.stderr

        r = self._check(rinetd_path, tmp_path, "", "    max_pending_buffers: 0\n")
        assert r.returncode == 0 and "rule 'r': max_pending_buffers is 0" in r.stderr, r.stderr

        # max_memory bounds it: no warning
        r = self._check(rinetd_path, tmp_path, "  max_pending_buffers: 0\n  max_memory: 1G\n")
        assert r.returncode == 0 and "without limit" not in r.stderr, r.stderr

    def test_max_memory_below_one_connection_is_warned(self, rinetd_path, tmp_path):
        r = self._check(rinetd_path, tmp_path, "  max_memory: 1M\n")
        assert r.returncode == 0 and "connections are closed before flow control stops them" in r.stderr, r.stderr
