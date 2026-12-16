"""
UDP replies that wait in the listener's send queue after their session is closed.

Replies to clients are sent through the listener's socket, which every session shares. When the kernel
cannot take a reply at once (send buffer full: EAGAIN), libuv keeps it queued and finishes it later -
possibly after the session was evicted, timed out or dropped by a reload. The completion callback used
the session and wrote to freed memory. Now a session stays allocated until its last send finished.

The shim udp_send_shim.c makes the listener's sends fail while a file exists, which holds replies in the
queue without needing a congested network. Use an ASan build to see violations directly; MALLOC_PERTURB_
makes a plain build fail visibly when freed memory is used.
"""
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

import pytest

from .utils import get_free_port

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_SESSIONS = 100          # the smallest max_udp_connections accepted


@pytest.fixture(scope="module")
def send_shim(tmp_path_factory):
    if not sys.platform.startswith("linux"):
        pytest.skip("LD_PRELOAD send shim is only built on Linux")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        pytest.skip("no C compiler for the send shim")
    out = tmp_path_factory.mktemp("shim") / "udp_send_shim.so"
    res = subprocess.run([cc, "-shared", "-fPIC", "-o", str(out), os.path.join(HERE, "udp_send_shim.c"), "-ldl"],
                         capture_output=True, text=True)
    if res.returncode != 0:
        pytest.skip(f"cannot build send shim: {res.stderr}")
    return str(out)


def _udp(timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(timeout)
    return s


class Proxy:
    """rinetd forwarding a UDP port to a backend socket the test answers from by hand"""

    def __init__(self, rinetd_path, tmp_path, shim, timeout=30):
        self.backend = _udp()
        self.port = get_free_port()
        self.block_file = tmp_path / "block-sends"
        self.config = tmp_path / "rinetd.yaml"
        self.config.write_text(f"""global:
  max_udp_connections: {MAX_SESSIONS}
rules:
  - name: udp
    bind: "127.0.0.1:{self.port}/udp"
    connect: "127.0.0.1:{self.backend.getsockname()[1]}/udp"
    timeout: {timeout}
""")
        preload = shim + (":" + os.environ["LD_PRELOAD"] if os.environ.get("LD_PRELOAD") else "")
        env = dict(os.environ, LD_PRELOAD=preload, RINETD_TEST_SEND_FILE=str(self.block_file),
                   RINETD_TEST_SEND_PORT=str(self.port), MALLOC_PERTURB_="165")
        # ASan refuses to start when a preloaded library comes before its runtime
        env["ASAN_OPTIONS"] = ":".join(filter(None, [os.environ.get("ASAN_OPTIONS"), "verify_asan_link_order=0"]))
        self.err = tmp_path / "rinetd.err"
        self.err_f = open(self.err, "w")
        self.proc = subprocess.Popen([rinetd_path, "-f", "-c", str(self.config)],
                                     stdout=subprocess.DEVNULL, stderr=self.err_f, env=env)
        self.clients = []
        deadline = time.time() + 5
        while "starting redirections" not in self.stderr():
            assert self.proc.poll() is None, self.stderr()
            assert time.time() < deadline, self.stderr()
            time.sleep(0.05)

    def stderr(self):
        return self.err.read_text(errors="replace")

    def open_session(self):
        """New client whose datagram reached the backend; returns (client, session's backend-side address)"""
        c = _udp()
        self.clients.append(c)
        c.sendto(b"hello", ("127.0.0.1", self.port))
        data, addr = self.backend.recvfrom(100)
        assert data == b"hello"
        return c, addr

    def block(self, mode="eagain"):
        self.block_file.write_text(mode)

    def unblock(self):
        self.block_file.unlink()

    def alive(self):
        return self.proc.poll() is None

    def stop(self):
        code = None
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                code = self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.err_f.close()
        for c in self.clients:
            c.close()
        self.backend.close()
        return code


@pytest.fixture
def make_proxy(rinetd_path, tmp_path, send_shim):
    proxies = []

    def make(**kw):
        p = Proxy(rinetd_path, tmp_path, send_shim, **kw)
        proxies.append(p)
        return p
    yield make
    for p in proxies:
        p.stop()


def _stuck_reply(proxy):
    """The oldest of MAX_SESSIONS sessions gets a reply that the listener cannot send yet"""
    victim, victim_addr = proxy.open_session()
    for _ in range(MAX_SESSIONS - 1):
        proxy.open_session()
    proxy.block()
    proxy.backend.sendto(b"stuck reply", victim_addr)
    time.sleep(0.3)
    with pytest.raises(socket.timeout):
        victim.settimeout(0.2)
        victim.recv(100)
    victim.settimeout(2)
    return victim


def _works(proxy):
    c, addr = proxy.open_session()
    proxy.backend.sendto(b"answer", addr)
    assert c.recv(100) == b"answer"


def test_reply_queued_for_evicted_session_is_delivered(make_proxy):
    proxy = make_proxy()
    victim = _stuck_reply(proxy)

    proxy.open_session()           # one session too many: the victim's, the oldest, is evicted
    time.sleep(0.3)
    proxy.unblock()

    assert victim.recv(100) == b"stuck reply"
    assert proxy.alive(), proxy.stderr()
    _works(proxy)


def test_reply_queued_for_timed_out_session_is_delivered(make_proxy):
    proxy = make_proxy(timeout=1)
    victim = _stuck_reply(proxy)

    time.sleep(2.5)                # all sessions time out while the reply waits
    proxy.unblock()

    assert victim.recv(100) == b"stuck reply"
    assert proxy.alive(), proxy.stderr()
    _works(proxy)


def test_failed_send_for_evicted_session_is_logged_with_its_client(make_proxy):
    """The error is reported through the closed session, which must still be intact"""
    proxy = make_proxy()
    victim = _stuck_reply(proxy)
    proxy.open_session()
    time.sleep(0.3)

    proxy.block("eperm")           # the queued reply is retried and now fails
    deadline = time.time() + 5
    while "UDP send error" not in proxy.stderr():
        assert proxy.alive(), proxy.stderr()
        assert time.time() < deadline, proxy.stderr()
        time.sleep(0.05)
    proxy.unblock()

    line = next(l for l in proxy.stderr().splitlines() if "UDP send error" in l)
    assert f"127.0.0.1:{victim.getsockname()[1]}" in line, line
    assert proxy.alive(), proxy.stderr()
    _works(proxy)


@pytest.mark.reload
def test_reload_with_reply_queued(make_proxy):
    proxy = make_proxy()
    _stuck_reply(proxy)

    seen = proxy.stderr().count("configuration reloaded")
    proxy.proc.send_signal(signal.SIGHUP)
    deadline = time.time() + 10
    while proxy.stderr().count("configuration reloaded") == seen:
        assert proxy.alive(), proxy.stderr()
        assert time.time() < deadline, proxy.stderr()
        time.sleep(0.05)
    proxy.unblock()
    time.sleep(0.3)

    assert proxy.alive(), proxy.stderr()
    _works(proxy)


def test_shutdown_with_reply_queued(make_proxy):
    proxy = make_proxy()
    _stuck_reply(proxy)
    proxy.open_session()
    time.sleep(0.3)

    assert proxy.stop() == 0, proxy.stderr()
