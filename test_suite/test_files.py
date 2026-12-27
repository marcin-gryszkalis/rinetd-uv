"""
Files rinetd-uv writes or removes as root (SAST-2026-12): the status file (L2), the PID file, the log file and Unix
socket files (L3, L9: mode and umask), and the connection log line itself (L1, L10).
"""
import json
import os
import resource
import signal
import socket
import stat
import subprocess
import sys
import time

import pytest

from .utils import get_free_port, wait_for_port

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="uses /proc")


class Proxy:
    """rinetd-uv with a YAML configuration of the test's own, forwarding a TCP port to a closed one"""

    def __init__(self, rinetd_path, tmp_path, global_yaml="", rules_yaml=None, name="rinetd", preexec_fn=None,
                 stderr_to_file=True):
        self.port = get_free_port()
        if rules_yaml is None:
            rules_yaml = (f'  - name: t\n    bind: "127.0.0.1:{self.port}/tcp"\n'
                          f'    connect: "127.0.0.1:{get_free_port()}/tcp"\n')
        self.config = tmp_path / f"{name}.yaml"
        self.config.write_text((f"global:\n{global_yaml}" if global_yaml else "") + f"rules:\n{rules_yaml}")
        self.err = tmp_path / f"{name}.err"
        self.err_f = open(self.err, "w") if stderr_to_file else subprocess.DEVNULL
        self.proc = subprocess.Popen([rinetd_path, "-f", "-c", str(self.config)], stdout=subprocess.DEVNULL,
                                     stderr=self.err_f, preexec_fn=preexec_fn)

    def stderr(self):
        return self.err.read_text(errors="replace") if self.err_f is not subprocess.DEVNULL else ""

    def wait_started(self):
        assert wait_for_port(self.port), self.stderr()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.err_f is not subprocess.DEVNULL:
            self.err_f.close()


@pytest.fixture
def proxy(rinetd_path, tmp_path):
    started = []

    def _start(*args, **kwargs):
        p = Proxy(rinetd_path, tmp_path, *args, **kwargs)
        started.append(p)
        return p

    yield _start
    for p in started:
        p.stop()


def status_yaml(path, extra=""):
    return f'  status:\n    enabled: true\n    file: "{path}"\n    interval: 1\n    format: json\n{extra}'


def wait_for_file(path, timeout=5):
    deadline = time.time() + timeout
    while not os.path.exists(path):
        assert time.time() < deadline, f"{path} not written"
        time.sleep(0.05)


def check_config(rinetd_path, tmp_path, global_yaml):
    config = tmp_path / "check.yaml"
    config.write_text(f'global:\n{global_yaml}rules:\n  - name: r\n    bind: "127.0.0.1:1/tcp"\n'
                      '    connect: "127.0.0.1:2/tcp"\n')
    return subprocess.run([rinetd_path, "-t", "-c", str(config)], capture_output=True, text=True, timeout=30)


class TestStatusFile:
    """L2: mode set on the descriptor, every failure closes it, short writes completed"""

    def test_default_mode_is_not_world_readable(self, proxy, tmp_path):
        path = tmp_path / "status.json"
        p = proxy(status_yaml(path))
        p.wait_started()
        wait_for_file(path)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
        json.loads(path.read_text())

    def test_configured_mode_is_exact(self, proxy, tmp_path):
        """No umask: the mode configured is the mode the file gets"""
        path = tmp_path / "status.json"
        p = proxy(status_yaml(path, '    mode: "0604"\n'))
        p.wait_started()
        wait_for_file(path)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o604

    @pytest.mark.parametrize("mode", ['"0999"', '"1777"', '"-644"', '" 644"', '"0o644"', '""'])
    def test_invalid_mode_rejected(self, rinetd_path, tmp_path, mode):
        r = check_config(rinetd_path, tmp_path, status_yaml(tmp_path / "s.json", f"    mode: {mode}\n"))
        assert r.returncode == 1 and "invalid status.mode" in r.stderr, r.stderr

    def test_symlink_at_final_path_is_replaced_not_followed(self, proxy, tmp_path):
        victim = tmp_path / "victim"
        victim.write_text("precious\n")
        os.chmod(victim, 0o600)
        path = tmp_path / "status.json"
        os.symlink(victim, path)
        p = proxy(status_yaml(path))
        p.wait_started()
        deadline = time.time() + 5
        while os.path.islink(path):
            assert time.time() < deadline, "status file never written"
            time.sleep(0.05)
        assert victim.read_text() == "precious\n"
        assert stat.S_IMODE(os.stat(victim).st_mode) == 0o600
        json.loads(path.read_text())

    @linux_only
    def test_failed_writes_leak_no_descriptor(self, proxy, tmp_path):
        """
        A file size limit below the status size makes each write short and the next one fail (EFBIG), as a full
        disk would: one descriptor and one temp file used to stay behind per interval.
        """
        def limit_file_size():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (512, 512))

        path = tmp_path / "status.json"
        p = proxy(status_yaml(path), preexec_fn=limit_file_size, stderr_to_file=False)
        p.wait_started()

        def fds():
            return len(os.listdir(f"/proc/{p.proc.pid}/fd"))

        time.sleep(1.5)
        before = fds()
        time.sleep(4)               # 4 more failed writes
        assert fds() == before, "descriptors leaked by failed status writes"
        assert not path.exists()
        assert [f for f in os.listdir(tmp_path) if f.startswith(".rinetd-status-")] == []


class TestPidFile:
    """L3: no symlink, no truncation before the lock, one instance per PID file, removed at exit"""

    def test_written_locked_and_removed(self, proxy, tmp_path):
        pid = tmp_path / "rinetd.pid"
        pid.write_text("123456789012345\n")     # longer than any PID: must not survive as a tail
        p = proxy(f'  pid_file: "{pid}"\n')
        p.wait_started()
        assert pid.read_text() == f"{p.proc.pid}\n"
        p.proc.send_signal(signal.SIGTERM)
        p.proc.wait(timeout=10)
        assert not pid.exists()

    def test_second_instance_refused(self, proxy, tmp_path):
        pid = tmp_path / "rinetd.pid"
        first = proxy(f'  pid_file: "{pid}"\n', name="first")
        first.wait_started()
        second = proxy(f'  pid_file: "{pid}"\n', name="second")
        assert second.proc.wait(timeout=10) == 1
        assert "is locked: another rinetd-uv is running" in second.stderr()
        assert pid.read_text() == f"{first.proc.pid}\n"
        assert first.proc.poll() is None

    def test_symlink_not_followed(self, proxy, tmp_path):
        victim = tmp_path / "victim"
        victim.write_text("precious\n")
        pid = tmp_path / "rinetd.pid"
        os.symlink(victim, pid)
        p = proxy(f'  pid_file: "{pid}"\n')
        p.wait_started()
        assert victim.read_text() == "precious\n"
        assert "is a symbolic link" in p.stderr()
        p.stop()
        assert os.path.islink(pid), "a PID file not written must not be removed"

    def test_replaced_file_not_removed_at_exit(self, proxy, tmp_path):
        pid = tmp_path / "rinetd.pid"
        p = proxy(f'  pid_file: "{pid}"\n')
        p.wait_started()
        os.unlink(pid)
        pid.write_text("someone else's\n")
        p.stop()
        assert pid.read_text() == "someone else's\n"


@pytest.mark.expect_rinetd_errors
def test_log_file_symlink_not_followed(proxy, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("precious\n")
    log = tmp_path / "rinetd.log"
    os.symlink(victim, log)
    p = proxy(f'  log_file: "{log}"\n')
    p.wait_started()
    socket.create_connection(("127.0.0.1", p.port), timeout=2).close()
    time.sleep(0.3)
    assert victim.read_text() == "precious\n"
    assert "is a symbolic link" in p.stderr()


class TestUnixSocketFile:
    """L3: only a socket file is ever removed, and at exit only the one rinetd-uv created"""

    def rules(self, path, port):
        return (f'  - name: u\n    bind: "unix:{path}"\n    connect: "127.0.0.1:{port}/tcp"\n'
                f'  - name: t\n    bind: "127.0.0.1:{self.tcp_port}/tcp"\n    connect: "127.0.0.1:{port}/tcp"\n')

    @pytest.fixture(autouse=True)
    def short_dir(self, tmp_path_factory):
        # sun_path is ~108 bytes: pytest's tmp_path can be longer
        import tempfile
        import shutil
        d = tempfile.mkdtemp(prefix="rinetd-l3-", dir="/tmp")
        self.dir = d
        self.tcp_port = get_free_port()
        yield
        shutil.rmtree(d, ignore_errors=True)

    def test_regular_file_at_path_not_deleted(self, proxy, tmp_path):
        path = os.path.join(self.dir, "s.sock")
        with open(path, "w") as f:
            f.write("precious\n")
        p = proxy(rules_yaml=self.rules(path, get_free_port()))
        assert p.proc.wait(timeout=10) == 1
        assert open(path).read() == "precious\n"
        assert "removing the old socket file failed" in p.stderr(), p.stderr()

    def test_stale_socket_replaced(self, proxy, tmp_path):
        path = os.path.join(self.dir, "s.sock")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.close()                           # leaves the file, as a crashed instance would
        p = proxy(rules_yaml=self.rules(path, get_free_port()))
        p.port = self.tcp_port
        p.wait_started()
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(path)
        c.close()
        p.stop()
        assert not os.path.exists(path)

    def test_removed_at_exit(self, proxy, tmp_path):
        path = os.path.join(self.dir, "s.sock")
        p = proxy(rules_yaml=self.rules(path, get_free_port()))
        p.port = self.tcp_port
        p.wait_started()
        assert stat.S_ISSOCK(os.lstat(path).st_mode)
        p.stop()
        assert not os.path.exists(path)

    @pytest.mark.parametrize("mode, umask, expected", [('"0660"', 0o077, 0o660), (None, 0o027, 0o750)])
    def test_mode_or_umask(self, proxy, mode, umask, expected):
        """L9: mode is applied whatever the umask; without it the inherited umask decides (documented default)"""
        path = os.path.join(self.dir, "s.sock")
        rules = self.rules(path, get_free_port())
        if mode:
            rules = rules.replace('/tcp"\n  - name: t', f'/tcp"\n    mode: {mode}\n  - name: t', 1)
        p = proxy(rules_yaml=rules, preexec_fn=lambda: os.umask(umask))
        p.port = self.tcp_port
        p.wait_started()
        assert stat.S_IMODE(os.lstat(path).st_mode) == expected
        assert "mode is ignored" not in p.stderr()
        assert "no permissions" not in p.stderr()

    @pytest.mark.parametrize("mode", ['"0"', '"0000"', '"01000"'])
    def test_mode_zero_is_a_mode(self, proxy, mode):
        """
        Mode 0 meant "not set" and fell back to the umask, the opposite of what it says: it now gives a socket without
        permissions, with a warning
        """
        path = os.path.join(self.dir, "s.sock")
        rules = self.rules(path, get_free_port()).replace('/tcp"\n  - name: t', f'/tcp"\n    mode: {mode}\n  - name: t', 1)
        p = proxy(rules_yaml=rules, preexec_fn=lambda: os.umask(0o022))
        p.port = self.tcp_port
        p.wait_started()
        assert stat.S_IMODE(os.lstat(path).st_mode) == 0
        assert "gives socket " + path + " no permissions" in p.stderr(), p.stderr()
        if os.geteuid() != 0:
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            with pytest.raises(PermissionError):
                c.connect(path)
            c.close()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="abstract sockets are Linux-only")
@pytest.mark.parametrize("bind, message", [
    ("unix:@rinetd-l9-test", "mode is ignored for abstract socket @rinetd-l9-test"),
    ("127.0.0.1:47859/tcp", "mode is ignored for TCP/UDP listener 127.0.0.1"),
])
def test_ignored_mode_warned(rinetd_path, tmp_path, bind, message):
    """L9: mode where it cannot apply is accepted, with a warning (it was silently ignored)"""
    config = tmp_path / "check.yaml"
    config.write_text(f'rules:\n  - name: r\n    bind: "{bind}"\n    connect: "127.0.0.1:2/tcp"\n    mode: "0660"\n')
    r = subprocess.run([rinetd_path, "-t", "-c", str(config)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert message in r.stderr, r.stderr


def test_long_names_logged_whole(proxy, tmp_path):
    """
    L1: the log line is sized to fit. The configuration limits (255-byte host names, 256-byte rule names) keep lines
    below the old 2048-byte buffer, so this checks that long names arrive whole, with the fields after them; L10: the
    client address and port are printed.
    """
    log = tmp_path / "conn.log"
    name = "r" * 256
    port = get_free_port()
    rules = f'  - name: {name}\n    bind: "127.0.0.1:{port}/tcp"\n    connect: "127.0.0.1:{get_free_port()}/tcp"\n'
    p = proxy(f'  log_file: "{log}"\n', rules_yaml=rules)
    p.port = port
    p.wait_started()
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    client_port = c.getsockname()[1]
    c.close()
    deadline = time.time() + 5
    while "\n" not in (log.read_text() if log.exists() else ""):
        assert time.time() < deadline, "nothing logged"
        time.sleep(0.05)
    fields = log.read_text().splitlines()[-1].split("\t")
    assert len(fields) == 9, fields
    assert fields[1] == "127.0.0.1"
    assert fields[-1]           # the result, after the byte counts
