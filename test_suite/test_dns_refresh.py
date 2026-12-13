"""
DNS refresh tests (SAST-2026-12 H6 and M5).

A small LD_PRELOAD shim (dns_shim.c) replaces getaddrinfo() for names listed in
a file that the test rewrites while rinetd runs, so "DNS changes" are under the
test's control. Backends are tiny TCP servers on 127.0.0.2-127.0.0.5 that answer
every connection with their own address, which tells the test where rinetd sent
it.

- M5: backends are re-resolved (per-backend, per-rule and global interval,
  0 disables, failure-triggered refresh); multi-IP names add and remove
  implicit backends.
- H6: a reload or shutdown while a refresh lookup is in flight must not touch
  freed memory (use an ASan build to see violations; here the daemon must keep
  working and exit cleanly).
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

from .utils import get_free_port, wait_for_port

HERE = os.path.dirname(os.path.abspath(__file__))
ADDRS = ["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"]


@pytest.fixture(scope="module")
def dns_shim(tmp_path_factory):
    if not sys.platform.startswith("linux"):
        pytest.skip("LD_PRELOAD resolver shim is only built on Linux")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        pytest.skip("no C compiler for the resolver shim")
    out = tmp_path_factory.mktemp("shim") / "dns_shim.so"
    res = subprocess.run([cc, "-shared", "-fPIC", "-o", str(out), os.path.join(HERE, "dns_shim.c"), "-ldl"],
                         capture_output=True, text=True)
    if res.returncode != 0:
        pytest.skip(f"cannot build resolver shim: {res.stderr}")
    return str(out)


class IdServer:
    """Accepts TCP connections on (addr, port) and answers with addr."""

    def __init__(self, addr, port):
        self.addr = addr
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((addr, port))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            with conn:
                try:
                    conn.sendall(self.addr.encode())
                except OSError:
                    pass

    def close(self):
        self.running = False
        self.thread.join(timeout=2)
        self.sock.close()


@pytest.fixture
def id_servers():
    port = get_free_port()
    servers = []
    try:
        for addr in ADDRS:
            servers.append(IdServer(addr, port))
    except OSError as e:
        for s in servers:
            s.close()
        pytest.skip(f"cannot bind {ADDRS} (loopback aliases needed): {e}")
    yield port
    for s in servers:
        s.close()


class Rinetd:
    def __init__(self, rinetd_path, shim, tmp_path, config, dns, suffix="yaml", delay=None):
        self.tmp = tmp_path
        self.dns_file = tmp_path / "dns.txt"
        self.status_file = tmp_path / "status.json"
        self.set_dns(dns)
        cfg = tmp_path / f"rinetd.{suffix}"
        cfg.write_text(config.replace("@STATUS@", str(self.status_file)))
        env = dict(os.environ, LD_PRELOAD=shim, RINETD_TEST_DNS_FILE=str(self.dns_file),
                   ASAN_OPTIONS=(os.environ.get("ASAN_OPTIONS", "") + ":verify_asan_link_order=0").lstrip(":"))
        if delay:
            env["RINETD_TEST_DNS_DELAY"] = str(delay)
        self.out_path = tmp_path / "rinetd.out"
        self.out = open(self.out_path, "w")
        self.proc = subprocess.Popen([rinetd_path, "-f", "-d", "-c", str(cfg)], env=env,
                                     stdout=self.out, stderr=subprocess.STDOUT)

    def set_dns(self, lines):
        tmp = self.dns_file.with_suffix(".new")
        tmp.write_text("\n".join(lines) + "\n")
        os.replace(tmp, self.dns_file)

    def output(self):
        self.out.flush()
        return self.out_path.read_text()

    def backends(self):
        try:
            status = json.loads(self.status_file.read_text())
        except (OSError, ValueError):
            return None
        return status["rules"][0]["backends"]

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.out.close()


@pytest.fixture
def start(rinetd_path, dns_shim, tmp_path):
    procs = []

    def _start(config, dns, **kw):
        r = Rinetd(rinetd_path, dns_shim, tmp_path, config, dns, **kw)
        procs.append(r)
        return r

    yield _start
    for r in procs:
        r.stop()


def who(port):
    """Address of the backend that answered a connection through rinetd, or None."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.settimeout(2)
            data = s.recv(64)
            return data.decode() or None
    except OSError:
        return None


def wait_until(predicate, timeout=8.0, interval=0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


def yaml_rule(listen, backend_port, name="b.test", rule_opts="", backend_opts="", global_opts=""):
    return f"""global:
  status:
    enabled: true
    file: @STATUS@
    interval: 1
    format: json
{global_opts}
rules:
  - name: dns
    bind: "127.0.0.1:{listen}/tcp"
{rule_opts}    connect:
      - dest: "{name}:{backend_port}"
{backend_opts}"""


# =============================================================================
# M5: YAML DNS refresh
# =============================================================================

class TestYamlRefresh:

    def test_explicit_backend_follows_dns(self, start, id_servers):
        listen = get_free_port()
        r = start(yaml_rule(listen, id_servers, backend_opts="        dns_refresh: 1\n"), ["b.test 127.0.0.2"])
        assert wait_for_port(listen)
        assert who(listen) == "127.0.0.2"
        r.set_dns(["b.test 127.0.0.3"])
        assert wait_until(lambda: who(listen) == "127.0.0.3"), r.output()
        assert "now resolves to 127.0.0.3 (was 127.0.0.2)" in r.output()

    def test_dns_refresh_zero_disables(self, start, id_servers):
        listen = get_free_port()
        r = start(yaml_rule(listen, id_servers, backend_opts="        dns_refresh: 0\n",
                            global_opts="  dns_refresh: 1\n"), ["b.test 127.0.0.2"])
        assert wait_for_port(listen)
        r.set_dns(["b.test 127.0.0.3"])
        time.sleep(3)
        assert who(listen) == "127.0.0.2"

    def test_rule_level_dns_refresh(self, start, id_servers):
        listen = get_free_port()
        r = start(yaml_rule(listen, id_servers, rule_opts="    dns_refresh: 1\n",
                            global_opts="  dns_refresh: 3600\n"), ["b.test 127.0.0.2"])
        assert wait_for_port(listen)
        r.set_dns(["b.test 127.0.0.3"])
        assert wait_until(lambda: who(listen) == "127.0.0.3"), r.output()

    def test_backend_option_overrides_rule(self, start, id_servers):
        listen = get_free_port()
        r = start(yaml_rule(listen, id_servers, rule_opts="    dns_refresh: 1\n",
                            backend_opts="        dns_refresh: 0\n"), ["b.test 127.0.0.2"])
        assert wait_for_port(listen)
        r.set_dns(["b.test 127.0.0.3"])
        time.sleep(3)
        assert who(listen) == "127.0.0.2"

    def test_failure_triggers_refresh(self, start, id_servers):
        """With a long interval, reaching the health threshold re-resolves the name at once."""
        listen = get_free_port()
        cfg = yaml_rule(listen, id_servers, backend_opts="        dns_refresh: 3600\n")
        cfg += "    load_balancing:\n      health_threshold: 1\n"
        r = start(cfg, ["b.test 127.0.0.9"])          # nothing listens there
        assert wait_for_port(listen)
        r.set_dns(["b.test 127.0.0.2"])
        assert who(listen) is None                    # refused -> unhealthy -> refresh
        assert wait_until(lambda: who(listen) == "127.0.0.2"), r.output()

    def test_multi_ip_group_follows_dns(self, start, id_servers):
        listen = get_free_port()
        r = start(yaml_rule(listen, id_servers, name="g.test", backend_opts="        dns_refresh: 1\n"),
                  ["g.test 127.0.0.2 127.0.0.3"])
        assert wait_for_port(listen)

        def active():
            b = r.backends()
            return b and sorted(x["host"] for x in b if not x["dns_removed"])

        assert wait_until(lambda: active() == ["127.0.0.2", "127.0.0.3"]), r.backends()

        # 127.0.0.2 leaves DNS, 127.0.0.4 joins: .2 must never be used again
        r.set_dns(["g.test 127.0.0.3 127.0.0.4"])
        assert wait_until(lambda: active() == ["127.0.0.3", "127.0.0.4"]), (r.backends(), r.output())
        seen = {who(listen) for _ in range(12)}
        assert seen == {"127.0.0.3", "127.0.0.4"}, seen

        # grow beyond the original number of backends
        r.set_dns(["g.test 127.0.0.2 127.0.0.3 127.0.0.4 127.0.0.5"])
        assert wait_until(lambda: active() == ADDRS), (r.backends(), r.output())
        seen = {who(listen) for _ in range(16)}
        assert seen == set(ADDRS), seen
        assert "DNS refresh: adding implicit backend" in r.output()

    def test_group_keeps_backends_without_usable_answer(self, start, id_servers):
        """An answer without IPv4 addresses (ipv4 filter) is not treated as 'all backends gone'."""
        listen = get_free_port()
        r = start(yaml_rule(listen, id_servers, name="g.test", backend_opts="        dns_refresh: 1\n"),
                  ["g.test 127.0.0.2 127.0.0.3"])
        assert wait_for_port(listen)
        r.set_dns(["g.test ::1"])
        assert wait_until(lambda: "returned no usable address" in r.output()), r.output()
        assert {who(listen) for _ in range(6)} == {"127.0.0.2", "127.0.0.3"}


# =============================================================================
# H6: reload / shutdown while a refresh lookup is in flight
# =============================================================================

class TestLookupInFlight:

    def _config(self, listen, port):
        return yaml_rule(listen, port, backend_opts="        dns_refresh: 1\n")

    def test_reload_during_lookup(self, start, id_servers):
        listen = get_free_port()
        r = start(self._config(listen, id_servers), ["b.test 127.0.0.2"], delay=3)
        assert wait_for_port(listen)
        time.sleep(1.6)                            # a refresh is now sleeping in the thread pool
        r.proc.send_signal(signal.SIGHUP)
        time.sleep(4)                              # ... and finishes after the reload
        assert r.proc.poll() is None, r.output()
        assert "result discarded" in r.output(), r.output()
        assert who(listen) == "127.0.0.2"

    def test_shutdown_during_lookup(self, start, id_servers):
        listen = get_free_port()
        r = start(self._config(listen, id_servers), ["b.test 127.0.0.2"], delay=3)
        assert wait_for_port(listen)
        time.sleep(1.6)
        r.proc.send_signal(signal.SIGTERM)
        assert r.proc.wait(timeout=15) == 0, r.output()
        assert "graceful shutdown complete" in r.output()


# =============================================================================
# YAML key order must not matter (backends are resolved after parsing)
# =============================================================================

def _rule_block(listen, target, udp=False, connect_first=False, extra=""):
    bind = f'    bind: "127.0.0.1:{listen}/{"udp" if udp else "tcp"}"\n'
    connect = f'    connect: "{target}"\n'
    body = (connect + bind) if connect_first else (bind + connect)
    return f"rules:\n  - name: dns\n{body}{extra}"


def _global_block(settings):
    return ("global:\n  status:\n    enabled: true\n    file: @STATUS@\n    interval: 1\n    format: json\n"
            + "".join(f"  {k}: {v}\n" for k, v in settings.items()))


@pytest.mark.parametrize("global_last", [False, True], ids=["global-first", "global-last"])
class TestYamlKeyOrder:

    def _config(self, global_last, settings, rules):
        g = _global_block(settings)
        return rules + g if global_last else g + rules

    def test_multi_ip_expand_false_respected(self, start, global_last):
        listen = get_free_port()
        r = start(self._config(global_last, {"dns_multi_ip_expand": "false"}, _rule_block(listen, "m.test:80")),
                  ["m.test 127.0.0.2 127.0.0.3"])
        assert wait_for_port(listen)
        assert wait_until(lambda: r.backends() is not None)
        assert len(r.backends()) == 1, r.backends()

    def test_multi_ip_proto_used_at_load_and_refresh(self, start, global_last):
        """The family filter that built the backends is the one later refreshes apply."""
        listen = get_free_port()
        rules = _rule_block(listen, "m.test:80", extra="    dns_refresh: 1\n")
        r = start(self._config(global_last, {"dns_multi_ip_proto": "ipv6"}, rules),
                  ["m.test 127.0.0.2 2001:db8::2 2001:db8::3"])
        assert wait_for_port(listen)

        def hosts():
            b = r.backends()
            return b and sorted(x["host"] for x in b if not x["dns_removed"])

        assert wait_until(lambda: hosts() == ["2001:db8::2", "2001:db8::3"]), (r.backends(), r.output())
        time.sleep(2.5)                                   # a couple of refreshes later
        assert hosts() == ["2001:db8::2", "2001:db8::3"], r.backends()
        assert "no usable address" not in r.output()


class TestYamlBackendProtocol:

    def test_udp_backend_resolved_as_udp_with_connect_before_bind(self, rinetd_path, tmp_path):
        """Backends take the rule's protocol even when 'connect' precedes 'bind'.

        'syslog' is a UDP-only service name: resolving it as TCP fails at start-up."""
        if not socket.getservbyname("syslog", "udp"):
            pytest.skip("no syslog/udp service entry")
        try:
            socket.getservbyname("syslog", "tcp")
            pytest.skip("syslog is also defined for TCP here")
        except OSError:
            pass
        cfg = tmp_path / "udp.yaml"
        cfg.write_text(_rule_block(get_free_port(), "127.0.0.1:syslog", udp=True, connect_first=True))
        proc = subprocess.Popen([rinetd_path, "-f", "-c", str(cfg)], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        try:
            out, _ = proc.communicate(timeout=2)
            pytest.fail(f"configuration rejected:\n{out}")
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.communicate()


# =============================================================================
# UDP session socket is connected to its backend (SAST-2026-12 H5)
# =============================================================================

class TestUdpSessionReconnect:

    def test_session_follows_dns_change(self, start):
        """A running session reconnects to the new address; the old backend can no longer answer it."""
        port = get_free_port()
        socks = []
        try:
            for addr in ("127.0.0.2", "127.0.0.3"):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                socks.append(s)
                s.bind((addr, port))
                s.settimeout(3)
        except OSError as e:
            for s in socks:
                s.close()
            pytest.skip(f"cannot bind loopback aliases: {e}")
        old, new = socks
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(2)
        try:
            listen = get_free_port()
            cfg = yaml_rule(listen, port, backend_opts="        dns_refresh: 1\n").replace(
                f"127.0.0.1:{listen}/tcp", f"127.0.0.1:{listen}/udp")
            r = start(cfg, ["b.test 127.0.0.2"])
            time.sleep(0.5)

            client.sendto(b"one", ("127.0.0.1", listen))
            data, old_session = old.recvfrom(64)
            assert data == b"one"

            r.set_dns(["b.test 127.0.0.3"])
            assert wait_until(lambda: "now resolves to 127.0.0.3" in r.output()), r.output()

            client.sendto(b"two", ("127.0.0.1", listen))
            data, new_session = new.recvfrom(64)
            assert data == b"two"

            old.sendto(b"stale", old_session)
            new.sendto(b"fresh", new_session)
            assert client.recv(64) == b"fresh"
            client.settimeout(0.5)
            with pytest.raises(socket.timeout):
                client.recv(64)
        finally:
            for s in socks + [client]:
                s.close()


# =============================================================================
# Address-family filter for single-address names (SAST-2026-12 I9)
# =============================================================================

class TestFamilyFilter:
    """dns_multi_ip_proto (default ipv4) selects the address of every backend host name
    while multi-IP handling is on, also when only one address passes it."""

    def _hosts(self, r):
        b = r.backends()
        return b and [x["host"] for x in b if not x["dns_removed"]]

    def test_single_matching_address_used(self, start, id_servers):
        listen = get_free_port()
        r = start(yaml_rule(listen, id_servers, name="s.test"), ["s.test 2001:db8::5 127.0.0.2"])
        assert wait_for_port(listen)
        assert wait_until(lambda: self._hosts(r) == ["127.0.0.2"]), r.backends()
        assert who(listen) == "127.0.0.2"

    def test_name_without_selected_family_rejected(self, rinetd_path, dns_shim, tmp_path):
        r = Rinetd(rinetd_path, dns_shim, tmp_path, yaml_rule(get_free_port(), 80, name="s.test"), ["s.test 2001:db8::5"])
        try:
            assert r.proc.wait(timeout=5) != 0
            assert "s.test has no IPv4 address" in r.output(), r.output()
        finally:
            r.stop()

    def test_literal_address_not_filtered(self, start):
        listen = get_free_port()
        r = start(yaml_rule(listen, 80, name="[2001:db8::7]"), [])
        assert wait_for_port(listen)
        assert wait_until(lambda: self._hosts(r) == ["2001:db8::7"]), (r.backends(), r.output())

    def test_expansion_off_uses_first_address(self, start):
        listen = get_free_port()
        r = start(yaml_rule(listen, 80, name="s.test", global_opts="  dns_multi_ip_expand: false\n"),
                  ["s.test 2001:db8::5 127.0.0.2"])
        assert wait_for_port(listen)
        assert wait_until(lambda: self._hosts(r) == ["2001:db8::5"]), r.backends()

    def test_refresh_keeps_filter(self, start, id_servers):
        listen = get_free_port()
        r = start(yaml_rule(listen, id_servers, name="s.test", backend_opts="        dns_refresh: 1\n"),
                  ["s.test 127.0.0.2"])
        assert wait_for_port(listen)
        r.set_dns(["s.test 2001:db8::9 127.0.0.3"])           # IPv6 first: must be skipped
        assert wait_until(lambda: who(listen) == "127.0.0.3"), r.output()
        r.set_dns(["s.test 2001:db8::9"])                     # no IPv4 left: keep the current address
        assert wait_until(lambda: "returned no usable address, keeping" in r.output()), r.output()
        assert who(listen) == "127.0.0.3"
