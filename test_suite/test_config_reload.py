"""
SIGHUP with a configuration that cannot be used (SAST-2026-12 M4): the new file is loaded and
checked while the current configuration keeps running, and rejected as a whole if anything is
wrong. A listener that cannot be bound after the switch is logged; the other rules keep working.
-t checks a file the same way without starting.
"""
import signal
import socket
import subprocess
import time

import pytest

from .utils import get_free_port, wait_for_port


def _rule(name, port, echo_port, extra=""):
    return f"""  - name: {name}
    bind: "127.0.0.1:{port}/tcp"
    connect: "127.0.0.1:{echo_port}/tcp"
{extra}"""


def _config(*rules):
    return "rules:\n" + "".join(rules)


def _echo(port):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
        s.sendall(b"ping")
        return s.recv(4) == b"ping"


def _refused(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return False
    except OSError:
        return True


class Rinetd:
    def __init__(self, rinetd_path, tmp_path, content):
        self.config = tmp_path / "rinetd.yaml"
        self.err = tmp_path / "rinetd.err"
        self.config.write_text(content)
        self.err_f = open(self.err, "w")
        self.proc = subprocess.Popen([rinetd_path, "-f", "-c", str(self.config)],
                                     stdout=subprocess.DEVNULL, stderr=self.err_f)

    def reload(self, content, expect):
        """Write the new configuration, send SIGHUP and wait for the log line that ends the reload"""
        seen = self.stderr().count(expect)
        self.config.write_text(content)
        self.proc.send_signal(signal.SIGHUP)
        deadline = time.time() + 10
        while self.stderr().count(expect) == seen:
            assert self.proc.poll() is None, f"rinetd exited on reload:\n{self.stderr()}"
            assert time.time() < deadline, f"reload did not log '{expect}':\n{self.stderr()}"
            time.sleep(0.05)
        time.sleep(0.2)
        assert self.proc.poll() is None, f"rinetd exited on reload:\n{self.stderr()}"

    def stderr(self):
        return self.err.read_text(errors="replace")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.err_f.close()


REJECTED = "configuration not reloaded"
RELOADED = "configuration reloaded"


@pytest.fixture
def running(rinetd_path, tmp_path, tcp_echo_server):
    """rinetd forwarding port p1 to the echo server; yields (rinetd, p1, echo port)"""
    p1 = get_free_port()
    r = Rinetd(rinetd_path, tmp_path, _config(_rule("first", p1, tcp_echo_server.actual_port)))
    try:
        assert wait_for_port(p1), r.stderr()
        assert _echo(p1)
        yield r, p1, tcp_echo_server.actual_port
    finally:
        r.stop()


@pytest.mark.reload
@pytest.mark.parametrize("broken", [
    pytest.param("rules:\n  - name: [\n", id="yaml-syntax"),
    pytest.param(None, id="unresolvable-backend"),
    pytest.param(None, id="acl-admits-nobody"),
    pytest.param(None, id="missing-include"),
    pytest.param(None, id="name-too-long"),
])
def test_rejected_reload_keeps_current_configuration(running, broken, request):
    r, p1, echo = running
    p2 = get_free_port()
    case = request.node.callspec.id
    if case == "unresolvable-backend":
        # Trailing dot: no resolver search domain may turn the name into one that exists
        broken = _config(_rule("first", p1, echo), '  - name: second\n    bind: "127.0.0.1:%d/tcp"\n'
                         '    connect: "no-such-host.invalid.:80/tcp"\n' % p2)
    elif case == "acl-admits-nobody":
        broken = _config(_rule("first", p1, echo, '    access:\n      allow: "10.0.0.0/8"\n'
                                                  '      deny: "0.0.0.0/0"\n'), _rule("second", p2, echo))
    elif case == "missing-include":
        broken = 'include: "/nonexistent-rinetd-test-dir/rules.yaml"\n' + _config(_rule("first", p1, echo))
    elif case == "name-too-long":
        broken = _config(_rule("first", p1, echo), _rule("x" * 300, p2, echo))

    r.reload(broken, REJECTED)

    assert _echo(p1), "the running rule must keep forwarding"
    assert _refused(p2), "nothing from the rejected file may be installed"

    # A good file afterwards is installed as usual
    r.reload(_config(_rule("first", p1, echo), _rule("second", p2, echo)), RELOADED)
    assert wait_for_port(p2)
    assert _echo(p1) and _echo(p2)


@pytest.mark.reload
def test_listener_that_cannot_bind_stays_down_others_run(running):
    """The port of a new rule is taken by another socket: that listener fails, the others work"""
    r, p1, echo = running
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    p2 = blocker.getsockname()[1]
    p3 = get_free_port()
    try:
        r.reload(_config(_rule("first", p1, echo), _rule("second", p2, echo), _rule("third", p3, echo)),
                 "could not be started")
        assert "1 of 3 listener(s)" in r.stderr()
        assert _echo(p1)
        assert wait_for_port(p3) and _echo(p3)
    finally:
        blocker.close()

    # Once the port is free, the next reload starts it
    r.reload(_config(_rule("first", p1, echo), _rule("second", p2, echo), _rule("third", p3, echo)), RELOADED)
    assert wait_for_port(p2) and _echo(p2)
    assert _echo(p1) and _echo(p3)


@pytest.mark.reload
def test_rejected_reload_then_shutdown(running):
    """SIGTERM right after a rejected reload ends the process normally"""
    r, p1, echo = running
    r.reload("rules: [\n", REJECTED)
    r.proc.send_signal(signal.SIGTERM)
    assert r.proc.wait(timeout=5) == 0


class TestCheckOption:
    """-t loads the configuration like a start or reload would and exits; nothing is bound or written"""

    def _run(self, rinetd_path, config):
        # No -f on purpose: -t must answer before daemonizing
        return subprocess.run([rinetd_path, "-t", "-c", str(config)], capture_output=True, text=True, timeout=30)

    def test_usable_configuration(self, rinetd_path, tmp_path, tcp_echo_server):
        port = get_free_port()
        pid_file = tmp_path / "rinetd.pid"
        log_file = tmp_path / "rinetd.log"
        config = tmp_path / "check.yaml"
        config.write_text(f'global:\n  pid_file: "{pid_file}"\n  log_file: "{log_file}"\n'
                          + _config(_rule("first", port, tcp_echo_server.actual_port)))
        r = self._run(rinetd_path, config)
        assert r.returncode == 0, r.stderr
        assert "is usable" in r.stderr
        assert _refused(port), "-t must not bind"
        assert not pid_file.exists() and not log_file.exists(), "-t must not write files"

    @pytest.mark.parametrize("content", [
        pytest.param("rules:\n  - name: [\n", id="yaml-syntax"),
        pytest.param(_config('  - name: dns\n    bind: "127.0.0.1:1/tcp"\n    connect: "no-such-host.invalid.:80/tcp"\n'),
                     id="unresolvable-backend"),
        pytest.param(_config(_rule("acl", 1, 2, '    access:\n      allow: "10.0.0.0/8"\n      deny: "0.0.0.0/0"\n')),
                     id="acl-admits-nobody"),
    ])
    def test_unusable_configuration(self, rinetd_path, tmp_path, content):
        config = tmp_path / "check.yaml"
        config.write_text(content)
        r = self._run(rinetd_path, config)
        assert r.returncode == 1, r.stderr
        assert "is not usable" in r.stderr
