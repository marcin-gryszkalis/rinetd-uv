"""
Backend connect accounting (SAST-2026-12 L6): a failed connect to a Unix-socket backend counts towards the backend's
health and ends its active connection; status counters go by the client's protocol whatever the backend's is; the
connect timeout covers a Unix listener with a TCP backend.
"""
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time

import pytest

from .servers import TcpEchoServer, UnixEchoServer
from .test_connect_timeout import NON_ROUTABLE_HOST, NON_ROUTABLE_PORT, is_non_routable
from .utils import get_free_port, wait_for_port


@pytest.fixture
def short_dir():
    # sun_path is ~108 bytes: pytest's tmp_path can be longer
    d = tempfile.mkdtemp(prefix="rinetd-l6-", dir="/tmp")
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def start(rinetd_path, tmp_path):
    procs = []

    def _start(global_yaml, rules_yaml):
        config = tmp_path / "rinetd.yaml"
        config.write_text(f"global:\n{global_yaml}rules:\n{rules_yaml}")
        p = subprocess.Popen([rinetd_path, "-f", "-c", str(config)], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        procs.append(p)
        return p

    yield _start
    for p in procs:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def status_yaml(path):
    return f'  status:\n    enabled: true\n    file: "{path}"\n    interval: 1\n    format: json\n'


def wait_status(path, predicate, timeout=6):
    """The status written after predicate holds (or the last one, for the assertion message)"""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = json.loads(path.read_text())
            if predicate(last):
                return last
        except (OSError, ValueError):
            pass
        time.sleep(0.2)
    return last


def echo_once(connect):
    """True if one byte makes the round trip through rinetd-uv"""
    try:
        with connect() as s:
            s.settimeout(5)
            s.sendall(b"x")
            return s.recv(1) == b"x"
    except OSError:
        return False


def unix_client(path):
    def connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        return s
    return connect


def wait_for_unix(path, timeout=5):
    deadline = time.time() + timeout
    while not os.path.exists(path):
        assert time.time() < deadline, f"{path} not bound"
        time.sleep(0.05)


def test_dead_unix_backend_fails_over(start, tmp_path, short_dir):
    """
    A Unix-socket backend whose socket is gone used to stay healthy and keep its failed connections active: round robin
    sent every other connection to it for good, and the status showed them as open.
    """
    echo = TcpEchoServer()
    echo.start()
    echo.wait_ready()
    try:
        port = get_free_port()
        status = tmp_path / "status.json"
        start(status_yaml(status),
              f'  - name: lb\n    bind: "127.0.0.1:{port}/tcp"\n    connect:\n'
              f'      - dest: "unix:{short_dir}/dead.sock"\n'
              f'      - dest: "127.0.0.1:{echo.actual_port}"\n'
              f'    load_balancing:\n      algorithm: roundrobin\n      health_threshold: 2\n'
              f'      recovery_timeout: 60\n')
        assert wait_for_port(port)

        results = [echo_once(lambda: socket.create_connection(("127.0.0.1", port), timeout=5)) for _ in range(12)]
        assert results.count(False) <= 2, f"dead backend still chosen after the health threshold: {results}"

        def settled(s):
            return s["errors"]["connect"] >= 2 and s["rules"][0]["connections_active"] == 0
        s = wait_status(status, settled)
        assert s and settled(s), s
        dead, alive = s["rules"][0]["backends"]
        assert dead["healthy"] is False
        assert dead["connections_active"] == 0 and alive["connections_active"] == 0
    finally:
        echo.stop()


@pytest.mark.parametrize("client", ["unix", "tcp"])
def test_status_counts_by_client_protocol(start, tmp_path, short_dir, client):
    """
    Opening a connection was counted by the backend's protocol and closing it by the client's: with a Unix client and a
    TCP backend (or the reverse) the active counter of one protocol only ever grew.
    """
    status = tmp_path / "status.json"
    if client == "unix":
        backend = TcpEchoServer()
        listen = f"{short_dir}/in.sock"
        rule = f'  - name: x\n    bind: "unix:{listen}"\n    connect: "127.0.0.1:{{port}}/tcp"\n'
    else:
        backend = UnixEchoServer(f"{short_dir}/echo.sock")
        port = get_free_port()
        rule = f'  - name: x\n    bind: "127.0.0.1:{port}/tcp"\n    connect: "unix:{short_dir}/echo.sock"\n'
    backend.start()
    backend.wait_ready()
    try:
        if client == "unix":
            start(status_yaml(status), rule.format(port=backend.actual_port))
            wait_for_unix(listen)
            connect = unix_client(listen)
        else:
            start(status_yaml(status), rule)
            assert wait_for_port(port)
            connect = lambda: socket.create_connection(("127.0.0.1", port), timeout=5)    # noqa: E731

        for _ in range(3):
            assert echo_once(connect)

        # wait_for_port()'s probe is a connection too
        def settled(s):
            return s["connections"]["total"] >= 3 and s["connections"]["active"] == 0
        s = wait_status(status, settled)
        c = s["connections"]
        assert settled(s), json.dumps(c)
        assert c["active_tcp"] == 0 and c["active_unix"] == 0, json.dumps(c)
        assert c[f"total_{client}"] == c["total"], json.dumps(c)
    finally:
        backend.stop()


def test_unix_listener_connect_timeout(start, tmp_path, short_dir):
    """connect_timeout was armed for TCP listeners only: a Unix client waited for the OS connect timeout (minutes)"""
    if not is_non_routable(NON_ROUTABLE_HOST, int(NON_ROUTABLE_PORT), probe_timeout=2):
        pytest.skip(f"{NON_ROUTABLE_HOST} is reachable on this system (not silently dropped)")
    status = tmp_path / "status.json"
    listen = f"{short_dir}/in.sock"
    start(status_yaml(status) + "  connect_timeout: 2\n",
          f'  - name: x\n    bind: "unix:{listen}"\n    connect: "{NON_ROUTABLE_HOST}:{NON_ROUTABLE_PORT}/tcp"\n')
    wait_for_unix(listen)

    start_time = time.monotonic()
    with unix_client(listen)() as s:
        s.settimeout(15)
        try:
            assert s.recv(1) == b""
        except ConnectionResetError:
            pass
    elapsed = time.monotonic() - start_time
    assert 1.5 <= elapsed < 8, f"closed after {elapsed:.1f}s, connect_timeout is 2s"

    s = wait_status(status, lambda s: s["errors"]["connect"] == 1)
    assert s["errors"]["connect"] == 1, s["errors"]
