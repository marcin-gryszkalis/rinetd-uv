"""
Daemon mode (no -f), SAST-2026-12 I3: the configuration is loaded before forking, so a bad one fails the command itself
(it exited 0 and the error went to syslog), and a relative -c path is taken from the caller's directory (the daemon
looked for it in /, also at reload and for relative include patterns).
"""
import os
import signal
import subprocess
import sys
import time

import pytest

from .utils import get_free_port, wait_for_port

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no daemon mode")


def rule(name, port):
    return f'  - name: {name}\n    bind: "127.0.0.1:{port}/tcp"\n    connect: "127.0.0.1:{get_free_port()}/tcp"\n'


def wait_for(predicate, timeout=10):
    deadline = time.time() + timeout
    while not predicate():
        if time.time() > deadline:
            return False
        time.sleep(0.05)
    return True


@pytest.fixture
def daemon(rinetd_path, tmp_path):
    """Run rinetd-uv without -f from tmp_path; the daemon is stopped through its PID file"""
    pid_file = tmp_path / "rinetd.pid"
    started = []

    def _run(config_name):
        r = subprocess.run([rinetd_path, "-c", config_name], cwd=tmp_path, capture_output=True, text=True, timeout=30)
        started.append(r)
        return r

    _run.pid_file = pid_file
    yield _run
    if started and pid_file.exists():
        try:
            pid = int(pid_file.read_text())
            os.kill(pid, signal.SIGTERM)
            wait_for(lambda: not pid_file.exists())
        except (ValueError, ProcessLookupError):
            pass


def test_bad_configuration_fails_the_command(daemon, tmp_path):
    (tmp_path / "bad.yaml").write_text(f'global:\n  pid_file: "{daemon.pid_file}"\nrules:\n  - name: r\n'
                                       '    bind: "127.0.0.1:1/tcp"\n    connect: [unclosed\n')
    r = daemon("bad.yaml")
    assert r.returncode == 1, r.stderr
    assert "Failed to parse YAML configuration" in r.stderr
    assert not daemon.pid_file.exists(), "no daemon may be left running"


def test_missing_configuration_fails_the_command(daemon, tmp_path):
    r = daemon("missing.yaml")
    assert r.returncode == 1, r.stderr
    assert str(tmp_path / "missing.yaml") in r.stderr, "the path is reported as it was resolved"


def test_relative_path_used_at_start_reload_and_include(daemon, tmp_path):
    first, second = get_free_port(), get_free_port()
    (tmp_path / "inc").mkdir()
    (tmp_path / "inc" / "a.yaml").write_text("rules:\n" + rule("included", first))
    main = tmp_path / "main.yaml"
    main.write_text(f'global:\n  pid_file: "{daemon.pid_file}"\ninclude:\n  - "inc/*.yaml"\n')

    r = daemon("main.yaml")
    assert r.returncode == 0, r.stderr
    assert wait_for(daemon.pid_file.exists), "daemon did not write its PID file"
    assert wait_for_port(first), "rule from the relative include pattern not listening"
    pid = int(daemon.pid_file.read_text())
    if sys.platform.startswith("linux"):
        assert os.readlink(f"/proc/{pid}/cwd") == "/"

    (tmp_path / "inc" / "b.yaml").write_text("rules:\n" + rule("added", second))
    os.kill(pid, signal.SIGHUP)
    assert wait_for_port(second), "reload did not find main.yaml or its include pattern"

    os.kill(pid, signal.SIGTERM)
    assert wait_for(lambda: not daemon.pid_file.exists()), "daemon did not stop"
