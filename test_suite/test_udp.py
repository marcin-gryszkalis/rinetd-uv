"""
UDP session socket: only the backend may answer (SAST-2026-12 H5), and backend errors are
reported once per session. The listener port cannot be taken over by another socket (M6). A datagram
longer than buffer_size is dropped, not forwarded cut short (L11).
"""
import errno
import socket
import time

import pytest

from .utils import get_free_port


def _udp_socket(port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(2)
    return s


def _recv_or_none(sock, timeout):
    sock.settimeout(timeout)
    try:
        return sock.recv(65535)
    except socket.timeout:
        return None


def test_reply_from_other_source_dropped(rinetd):
    """A datagram sent to the session's port by anyone but the backend never reaches the client."""
    backend = _udp_socket()
    client = _udp_socket()
    attacker = _udp_socket()
    try:
        port = get_free_port()
        rinetd([f"127.0.0.1 {port}/udp 127.0.0.1 {backend.getsockname()[1]}/udp"])
        time.sleep(0.3)

        client.sendto(b"query", ("127.0.0.1", port))
        data, session = backend.recvfrom(65535)
        assert data == b"query"

        # The session port is known to anyone who can see or guess it
        attacker.sendto(b"FORGED-REPLY", session)
        time.sleep(0.2)
        backend.sendto(b"real-reply", session)

        assert _recv_or_none(client, 2) == b"real-reply"
        assert _recv_or_none(client, 0.5) is None
    finally:
        for s in (backend, client, attacker):
            s.close()


def test_exchange_through_connected_socket(rinetd):
    """The connected session socket still carries a whole exchange in both directions."""
    backend = _udp_socket()
    client = _udp_socket()
    try:
        port = get_free_port()
        rinetd([f"127.0.0.1 {port}/udp 127.0.0.1 {backend.getsockname()[1]}/udp"])
        time.sleep(0.3)

        for i in range(5):
            client.sendto(b"q%d" % i, ("127.0.0.1", port))
            data, session = backend.recvfrom(65535)
            assert data == b"q%d" % i
            backend.sendto(b"r%d" % i, session)
            assert _recv_or_none(client, 2) == b"r%d" % i
    finally:
        backend.close()
        client.close()


@pytest.mark.expect_rinetd_errors
def test_dead_backend_reported_once_and_session_survives(rinetd):
    """ICMP port unreachable is logged once per session; the session works once the backend is up."""
    backend_port = get_free_port()
    client = _udp_socket()
    try:
        port = get_free_port()
        proc = rinetd([f"127.0.0.1 {port}/udp 127.0.0.1 {backend_port}/udp"])
        time.sleep(0.3)

        for i in range(20):
            client.sendto(b"lost%d" % i, ("127.0.0.1", port))
            time.sleep(0.02)
        time.sleep(0.3)

        _, err = proc.read_output()
        reports = [l for l in err.splitlines() if "UDP send to backend failed" in l
                   or "UDP backend receive failed" in l]
        assert len(reports) == 1, err

        backend = _udp_socket(backend_port)
        try:
            client.sendto(b"again", ("127.0.0.1", port))
            data, session = backend.recvfrom(65535)
            assert data == b"again"
            backend.sendto(b"back", session)
            assert _recv_or_none(client, 2) == b"back"
        finally:
            backend.close()
    finally:
        client.close()


@pytest.mark.parametrize("hijack_ip", ["127.0.0.1", "0.0.0.0"])
def test_listener_port_cannot_be_taken_over(rinetd, hijack_ip):
    """
    A local process setting SO_REUSEADDR must not be able to bind the listener's port (SAST-2026-12 M6). With
    SO_REUSEADDR on both sockets Linux allows the bind and the newest (or more specific) socket receives the clients'
    datagrams. The wildcard variant covers a socket that would overlap the listener without the same address.
    """
    backend = _udp_socket()
    client = _udp_socket()
    try:
        port = get_free_port()
        rinetd([f"127.0.0.1 {port}/udp 127.0.0.1 {backend.getsockname()[1]}/udp"])
        time.sleep(0.3)

        hijacker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            hijacker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError) as exc:
                hijacker.bind((hijack_ip, port))
            assert exc.value.errno == errno.EADDRINUSE
        finally:
            hijacker.close()

        client.sendto(b"still-ours", ("127.0.0.1", port))
        backend.settimeout(2)
        data, _ = backend.recvfrom(65535)
        assert data == b"still-ours"
    finally:
        backend.close()
        client.close()


class OversizedProxy:
    """rinetd with a small buffer_size forwarding a UDP port to a backend socket the test answers from"""

    BUFFER = 1024

    def __init__(self, rinetd_path, tmp_path):
        import subprocess
        self.backend = _udp_socket()
        self.client = _udp_socket()
        self.port = get_free_port()
        self.status_file = tmp_path / "status.json"
        self.err = tmp_path / "rinetd.err"
        config = tmp_path / "rinetd.yaml"
        config.write_text(f"""global:
  buffer_size: {self.BUFFER}
  status:
    enabled: true
    file: "{self.status_file}"
    interval: 1
    format: json
rules:
  - name: small
    bind: "127.0.0.1:{self.port}/udp"
    connect: "127.0.0.1:{self.backend.getsockname()[1]}/udp"
""")
        self.err_f = open(self.err, "w")
        self.proc = subprocess.Popen([rinetd_path, "-f", "-c", str(config)],
                                     stdout=subprocess.DEVNULL, stderr=self.err_f)
        deadline = time.time() + 5
        while "starting redirections" not in self.stderr():
            assert self.proc.poll() is None and time.time() < deadline, self.stderr()
            time.sleep(0.05)

    def stderr(self):
        return self.err.read_text(errors="replace")

    def send(self, size, tag=b"x"):
        self.client.sendto(tag * size, ("127.0.0.1", self.port))

    def status(self):
        """Status file written after now"""
        import json
        start = time.time()
        while True:
            try:
                if self.status_file.stat().st_mtime > start:
                    return json.loads(self.status_file.read_text())
            except (FileNotFoundError, ValueError):
                pass
            assert time.time() - start < 5, "no status file written"
            time.sleep(0.1)

    def warnings(self):
        return [l for l in self.stderr().splitlines() if "longer than buffer_size" in l]

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=10)
        self.err_f.close()
        self.backend.close()
        self.client.close()


@pytest.fixture
def oversized(rinetd_path, tmp_path):
    p = OversizedProxy(rinetd_path, tmp_path)
    yield p
    p.stop()


class TestOversizedDatagrams:
    """SAST-2026-12 L11: a datagram longer than buffer_size used to be forwarded cut short, as if complete"""

    def test_from_client_dropped_not_truncated(self, oversized):
        p = oversized
        p.send(2 * p.BUFFER, b"L")
        assert _recv_or_none(p.backend, 0.5) is None, "a cut datagram must not reach the backend"
        p.send(p.BUFFER, b"F")              # exactly buffer_size fits
        assert _recv_or_none(p.backend, 2) == b"F" * p.BUFFER

        (line,) = p.warnings()
        assert "rule 'small'" in line and f"port {p.client.getsockname()[1]}" in line, line
        assert p.status()["errors"]["udp_oversized"] == 1

    def test_from_client_opens_no_session(self, oversized):
        p = oversized
        p.send(2 * p.BUFFER)
        time.sleep(0.3)
        s = p.status()
        assert s["errors"]["udp_oversized"] == 1
        assert s["connections"]["total_udp"] == 0, s["connections"]

    def test_from_backend_dropped_not_truncated(self, oversized):
        p = oversized
        p.send(10, b"q")
        _, session = p.backend.recvfrom(65535)
        p.backend.sendto(b"L" * (2 * p.BUFFER), session)
        assert _recv_or_none(p.client, 0.5) is None, "a cut reply must not reach the client"
        p.backend.sendto(b"ok", session)
        assert _recv_or_none(p.client, 2) == b"ok"

        (line,) = p.warnings()
        assert "from backend" in line, line
        assert p.status()["errors"]["udp_oversized"] == 1

    def test_report_is_rate_limited(self, oversized):
        """Any client can send long datagrams: one line, the rest only counted"""
        p = oversized
        for _ in range(50):
            p.send(2 * p.BUFFER)
            # The listener's receive buffer is sized from buffer_size: a burst would be dropped by the kernel
            time.sleep(0.005)
        p.send(10, b"q")                     # processed after the 50, in order
        assert _recv_or_none(p.backend, 2) == b"q" * 10
        assert len(p.warnings()) == 1, p.warnings()
        assert 1 < p.status()["errors"]["udp_oversized"] <= 50


class TestOversizedConfigWarning:
    def _check(self, rinetd_path, tmp_path, buffer_size, proto):
        import subprocess
        config = tmp_path / "check.yaml"
        config.write_text(f"""global:
  buffer_size: {buffer_size}
rules:
  - name: r
    bind: "127.0.0.1:{get_free_port()}/{proto}"
    connect: "127.0.0.1:9/{proto}"
""")
        r = subprocess.run([rinetd_path, "-t", "-c", str(config)], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        return "less than the largest UDP datagram" in r.stderr

    def test_small_buffer_with_udp_rule_warns(self, rinetd_path, tmp_path):
        assert self._check(rinetd_path, tmp_path, 4096, "udp")

    def test_small_buffer_tcp_only_is_quiet(self, rinetd_path, tmp_path):
        assert not self._check(rinetd_path, tmp_path, 4096, "tcp")

    def test_default_buffer_is_quiet(self, rinetd_path, tmp_path):
        assert not self._check(rinetd_path, tmp_path, 65536, "udp")
