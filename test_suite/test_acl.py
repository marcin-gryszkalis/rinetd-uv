"""
Access-control tests: binary address matching and strict parsing of access rules.

Covers SAST-2026-12 findings:
- H2: YAML parser silently dropping access entries / rules on unexpected structure
- H4: textual matching (IPv4-mapped clients of dual-stack listeners, IPv6 spellings, CIDR)
- M2: '?' at the end of a pattern matching past the end of the address

The '*'/'?' wildcards are no longer supported (only exact addresses and CIDR);
they must be rejected at load time with a migration hint.
"""
import socket
import subprocess

import pytest

from .utils import create_rinetd_conf, get_free_port, ipv6_available, wait_for_port


def _echo_ok(port, host="127.0.0.1", family=socket.AF_INET):
    """True if a connection through rinetd reaches the echo server."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect((host, port))
            s.sendall(b"ping")
            return s.recv(4) == b"ping"
    except OSError:
        return False


def _start_fails(rinetd_path, config_file):
    """Run rinetd and return (failed_to_start, output)."""
    proc = subprocess.Popen([rinetd_path, "-f", "-c", str(config_file)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        out, _ = proc.communicate(timeout=3)
        return proc.returncode != 0, out
    except subprocess.TimeoutExpired:
        proc.terminate()
        out, _ = proc.communicate()
        return False, out


def _dual_stack_default():
    """True if an IPv6 socket bound to '::' accepts IPv4 clients by default."""
    if not ipv6_available():
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as srv:
            srv.bind(("::", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
    except OSError:
        return False


@pytest.fixture
def rinetd_yaml(rinetd_path, tmp_path):
    """Start rinetd with YAML content; returns the process."""
    procs = []

    def _run(content):
        n = len(procs)
        cfg = tmp_path / f"acl{n}.yaml"
        cfg.write_text(content)
        out = open(tmp_path / f"acl{n}.out", "w")
        proc = subprocess.Popen([rinetd_path, "-f", "-c", str(cfg)], stdout=out, stderr=subprocess.STDOUT)
        procs.append((proc, out))
        return proc

    yield _run

    for proc, out in procs:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        out.close()


def _yaml_rule(port, echo_port, access=""):
    return f"""rules:
  - name: acl
    bind: "127.0.0.1:{port}/tcp"
    connect: "127.0.0.1:{echo_port}/tcp"
{access}"""


# =============================================================================
# Patterns (rules written in the compact line form, converted to YAML by the fixture)
# =============================================================================

class TestPatterns:

    def test_cidr_deny(self, rinetd, tcp_echo_server):
        port = get_free_port()
        rinetd([f"127.0.0.1 {port} 127.0.0.1 {tcp_echo_server.actual_port}", "deny 127.0.0.0/8"])
        assert wait_for_port(port)
        assert not _echo_ok(port)

    def test_cidr_allow(self, rinetd, tcp_echo_server):
        port_in = get_free_port()
        port_out = get_free_port()
        rinetd([
            f"127.0.0.1 {port_in} 127.0.0.1 {tcp_echo_server.actual_port}",
            "allow 127.0.0.0/8",
            f"127.0.0.1 {port_out} 127.0.0.1 {tcp_echo_server.actual_port}",
            "allow 10.0.0.0/8",
        ])
        assert wait_for_port(port_in) and wait_for_port(port_out)
        assert _echo_ok(port_in)
        assert not _echo_ok(port_out)

    def test_mapped_ipv6_pattern_is_ipv4(self, rinetd, tcp_echo_server):
        """::ffff:a.b.c.d is the IPv4 address a.b.c.d, also for native IPv4 clients."""
        port = get_free_port()
        rinetd([f"127.0.0.1 {port} 127.0.0.1 {tcp_echo_server.actual_port}", "deny ::ffff:127.0.0.1"])
        assert wait_for_port(port)
        assert not _echo_ok(port)

    @pytest.mark.parametrize("line", [
        "deny 10.0.0.0/33",
        "deny 10.1.2.3/8",
        "deny 1.2.3",
        "deny 300.1.1.1",
        "deny 2001:db8::/129",
        "deny 1::2::3",
        "deny fe80::1%lo",
    ])
    def test_invalid_pattern_rejected(self, rinetd_path, tcp_echo_server, line):
        port = get_free_port()
        conf = create_rinetd_conf([f"127.0.0.1 {port} 127.0.0.1 {tcp_echo_server.actual_port}", line])
        failed, out = _start_fails(rinetd_path, conf)
        assert failed, f"'{line}' should be rejected:\n{out}"
        # characters outside the pattern grammar (e.g. '%') fail as a syntax error before compilation
        assert "pattern" in out or "invalid syntax" in out, out

    @pytest.mark.parametrize("line,hint", [
        ("allow *", "0.0.0.0/0"),
        ("deny *", "::/0"),
        ("allow 127.0.0.*", "127.0.0.0/24"),
        ("allow 10.*", "10.0.0.0/8"),
        ("allow 192.168.*.*", "192.168.0.0/16"),
        ("allow fe80:*", "fe80::/16"),
        ("allow 127.0.0.1?", "CIDR"),
        ("allow 127.0.0.?", "CIDR"),
        ("deny 1*.2.*", "CIDR"),
        ("deny 2001:618:*:e43f", "CIDR"),
    ])
    def test_wildcards_rejected_with_hint(self, rinetd_path, tcp_echo_server, line, hint):
        """Wildcards were removed; a config that still uses them must not start (fail closed)."""
        port = get_free_port()
        conf = create_rinetd_conf([f"127.0.0.1 {port} 127.0.0.1 {tcp_echo_server.actual_port}", line])
        failed, out = _start_fails(rinetd_path, conf)
        assert failed, f"'{line}' should be rejected:\n{out}"
        assert "no longer supported" in out and hint in out, out


@pytest.mark.ipv6
class TestIPv6:

    def test_ipv4_client_on_dual_stack_listener_denied(self, rinetd, tcp_echo_server):
        """IPv4 clients of a '::' listener arrive as ::ffff:a.b.c.d; IPv4 deny rules must still apply (H4)."""
        if not _dual_stack_default():
            pytest.skip("IPv6 sockets are not dual-stack by default on this system")
        port = get_free_port()
        rinetd([f":: {port} 127.0.0.1 {tcp_echo_server.actual_port}", "deny 127.0.0.1"])
        assert wait_for_port(port)
        assert not _echo_ok(port)

    def test_ipv4_client_on_dual_stack_listener_allowed(self, rinetd, tcp_echo_server):
        if not _dual_stack_default():
            pytest.skip("IPv6 sockets are not dual-stack by default on this system")
        port = get_free_port()
        rinetd([f":: {port} 127.0.0.1 {tcp_echo_server.actual_port}", "allow 127.0.0.0/8"])
        assert wait_for_port(port)
        assert _echo_ok(port)

    def test_ipv6_pattern_does_not_match_ipv4_client_on_dual_stack(self, rinetd, tcp_echo_server):
        """An IPv4 client is matched as IPv4 whichever listener accepted it, so ::/0 does not cover it."""
        if not _dual_stack_default():
            pytest.skip("IPv6 sockets are not dual-stack by default on this system")
        port = get_free_port()
        rinetd([f":: {port} 127.0.0.1 {tcp_echo_server.actual_port}", "deny ::/0"])
        assert wait_for_port(port)
        assert _echo_ok(port)

    def test_ipv6_allow_list_rejects_ipv4_client_on_dual_stack(self, rinetd, tcp_echo_server):
        if not _dual_stack_default():
            pytest.skip("IPv6 sockets are not dual-stack by default on this system")
        port = get_free_port()
        rinetd([f":: {port} 127.0.0.1 {tcp_echo_server.actual_port}", "allow ::/0"])
        assert wait_for_port(port)
        assert not _echo_ok(port)

    @pytest.mark.parametrize("pattern", ["0:0:0:0:0:0:0:1", "::0001", "::1/128", "[::1]", "::/0"])
    def test_ipv6_spellings_deny(self, rinetd, tcp_echo_server, pattern):
        if not ipv6_available():
            pytest.skip("IPv6 not available")
        port = get_free_port(ipv6=True)
        rinetd([f"::1 {port} 127.0.0.1 {tcp_echo_server.actual_port}", f"deny {pattern}"])
        assert wait_for_port(port, host="::1")
        assert not _echo_ok(port, host="::1", family=socket.AF_INET6)

    def test_ipv4_pattern_does_not_match_ipv6_client(self, rinetd, tcp_echo_server):
        if not ipv6_available():
            pytest.skip("IPv6 not available")
        port = get_free_port(ipv6=True)
        rinetd([f"::1 {port} 127.0.0.1 {tcp_echo_server.actual_port}", "deny 0.0.0.0/0"])
        assert wait_for_port(port, host="::1")
        assert _echo_ok(port, host="::1", family=socket.AF_INET6)


# =============================================================================
# YAML configuration
# =============================================================================

class TestYamlAccess:

    def test_scalar_allow_is_enforced(self, rinetd_yaml, tcp_echo_server):
        port = get_free_port()
        rinetd_yaml(_yaml_rule(port, tcp_echo_server.actual_port, '    access:\n      allow: "10.9.9.9"\n'))
        assert wait_for_port(port)
        assert not _echo_ok(port)

    def test_scalar_deny_is_enforced(self, rinetd_yaml, tcp_echo_server):
        port = get_free_port()
        rinetd_yaml(_yaml_rule(port, tcp_echo_server.actual_port, '    access:\n      deny: "127.0.0.1"\n'))
        assert wait_for_port(port)
        assert not _echo_ok(port)

    def test_global_scalar_deny_keeps_rules(self, rinetd_yaml, tcp_echo_server):
        port = get_free_port()
        rinetd_yaml('global:\n  access:\n    deny: "127.0.0.1"\n' + _yaml_rule(port, tcp_echo_server.actual_port))
        assert wait_for_port(port), "rules after a scalar global deny must still be loaded"
        assert not _echo_ok(port)

    def test_cidr_deny(self, rinetd_yaml, tcp_echo_server):
        port = get_free_port()
        rinetd_yaml(_yaml_rule(port, tcp_echo_server.actual_port, '    access:\n      deny: ["127.0.0.0/8"]\n'))
        assert wait_for_port(port)
        assert not _echo_ok(port)

    def test_allow_list(self, rinetd_yaml, tcp_echo_server):
        port = get_free_port()
        rinetd_yaml(_yaml_rule(port, tcp_echo_server.actual_port,
                               '    access:\n      allow:\n        - "10.0.0.0/8"\n        - "127.0.0.1"\n'))
        assert wait_for_port(port)
        assert _echo_ok(port)

    def test_null_access_block_accepted(self, rinetd_yaml, tcp_echo_server):
        port = get_free_port()
        rinetd_yaml(_yaml_rule(port, tcp_echo_server.actual_port, "    access:\n"))
        assert wait_for_port(port)
        assert _echo_ok(port)

    def test_unknown_scalar_option_is_only_a_warning(self, rinetd_yaml, tcp_echo_server):
        port = get_free_port()
        rinetd_yaml(_yaml_rule(port, tcp_echo_server.actual_port, "    future_option: 5\n"))
        assert wait_for_port(port)
        assert _echo_ok(port)

    @pytest.mark.parametrize("name,fragment", [
        ("unknown mapping before access", '    extra:\n      foo: bar\n    access:\n      deny: ["127.0.0.1"]\n'),
        ("access as a list", '    access:\n      - deny: "127.0.0.1"\n'),
        ("misspelt access key", '    access:\n      allwo: ["127.0.0.1"]\n'),
        ("access as a scalar", '    access: "127.0.0.1"\n'),
        ("misspelt access block", '    acess:\n      deny: ["127.0.0.1"]\n'),
        ("invalid CIDR", '    access:\n      deny: ["127.0.0.0/33"]\n'),
        ("host name pattern", '    access:\n      deny: ["evil.example.com"]\n'),
        ("empty pattern", '    access:\n      deny: [""]\n'),
        ("wildcard", '    access:\n      deny: ["127.0.0.*"]\n'),
        ("bare star", '    access:\n      deny: ["*"]\n'),
        ("host bits set", '    access:\n      allow: ["127.0.0.1/8"]\n'),
    ])
    def test_invalid_rule_access_rejected(self, rinetd_path, tcp_echo_server, tmp_path, name, fragment):
        cfg = tmp_path / "bad.yaml"
        cfg.write_text(_yaml_rule(get_free_port(), tcp_echo_server.actual_port, fragment))
        failed, out = _start_fails(rinetd_path, cfg)
        assert failed, f"{name}: configuration should be rejected:\n{out}"
        assert "YAML config error" in out, out

    @pytest.mark.parametrize("name,content", [
        ("unknown global mapping", 'global:\n  tuning:\n    x: 1\n  access:\n    deny: ["127.0.0.1"]\n'),
        ("misspelt global access key", 'global:\n  access:\n    dney: ["127.0.0.1"]\n'),
        ("alias", 'global:\n  access:\n    deny: &d ["127.0.0.1"]\n    allow: *d\n'),
        ("rule fragment at top level", 'connect:\n  - dest: "127.0.0.1:9"\n'),
        ("rules as a mapping", 'rules:\n  name: x\n'),
    ])
    def test_invalid_structure_rejected(self, rinetd_path, tcp_echo_server, tmp_path, name, content):
        cfg = tmp_path / "bad.yaml"
        body = content
        if "rules" not in content:
            body += _yaml_rule(get_free_port(), tcp_echo_server.actual_port)
        cfg.write_text(body)
        failed, out = _start_fails(rinetd_path, cfg)
        assert failed, f"{name}: configuration should be rejected:\n{out}"
        assert "YAML config error" in out, out


# =============================================================================
# Load-time analysis: allow rules overridden by deny rules, rules without effect
# =============================================================================

class TestAclAnalysis:
    """Deny rules always take precedence over allow rules, so a catch-all deny next to an
    allow list locks everyone out; such a scope is a configuration error. Single rules
    that cannot change any decision only produce a warning."""

    def _conf(self, tcp_echo_server, *lines, global_lines=()):
        port = get_free_port()
        return create_rinetd_conf([*global_lines, f"127.0.0.1 {port} 127.0.0.1 {tcp_echo_server.actual_port}",
                                   *lines])

    @pytest.mark.parametrize("name,global_lines,lines,reason", [
        ("catch-all deny", (), ("allow 127.0.0.1", "deny 0.0.0.0/0"), "overridden by deny 0.0.0.0/0"),
        ("global catch-all deny", ("deny 0.0.0.0/0",), ("allow 127.0.0.1",), "overridden by global deny 0.0.0.0/0"),
        ("outside global allow", ("allow 10.0.0.0/8",), ("allow 127.0.0.1",), "global allow rules"),
        ("ipv6 allow, ipv4-only global allow", ("allow 10.0.0.0/8",), ("allow 2001:db8::/32",), "global allow rules"),
        ("denies together", (), ("allow 10.0.0.0/24", "deny 10.0.0.0/25", "deny 10.0.0.128/25"), "denied"),
        ("global scope", ("allow 10.0.0.0/8", "deny 0.0.0.0/0"), (), "global access rules"),
    ])
    def test_scope_admitting_nobody_rejected(self, rinetd_path, tcp_echo_server, name, global_lines, lines, reason):
        conf = self._conf(tcp_echo_server, *lines, global_lines=global_lines)
        failed, out = _start_fails(rinetd_path, conf)
        assert failed, f"{name}: configuration should be rejected:\n{out}"
        assert "no client can connect" in out and reason in out, out

    def test_yaml_catch_all_deny_rejected(self, rinetd_path, tcp_echo_server, tmp_path):
        cfg = tmp_path / "acl.yaml"
        cfg.write_text(_yaml_rule(get_free_port(), tcp_echo_server.actual_port,
                                  '    access:\n      allow: ["127.0.0.1"]\n      deny: ["0.0.0.0/0", "::/0"]\n'))
        failed, out = _start_fails(rinetd_path, cfg)
        assert failed, out
        assert "rule 'acl': no client can connect" in out, out

    def test_deny_only_rule_is_allowed(self, rinetd_path, tcp_echo_server):
        """Denying everything without any allow rule is an explicit way to disable a rule."""
        conf = self._conf(tcp_echo_server, "deny 0.0.0.0/0", "deny ::/0")
        failed, out = _start_fails(rinetd_path, conf)
        assert not failed, out
        assert "has no effect" not in out, out

    @pytest.mark.parametrize("name,global_lines,lines,warning", [
        ("overridden allow", (), ("allow 127.0.0.1", "allow 10.0.0.0/8", "deny 10.0.0.0/8"),
         "allow 10.0.0.0/8 has no effect: it is overridden by deny 10.0.0.0/8"),
        ("ipv4 deny of both families", (), ("allow 127.0.0.1", "allow ::1", "deny ::/0"),
         "allow ::1 has no effect: it is overridden by deny ::/0"),
        ("redundant allow", (), ("allow 127.0.0.0/8", "allow 127.0.0.1"),
         "allow 127.0.0.1 has no effect: it is already covered by allow 127.0.0.0/8"),
        ("duplicate deny", (), ("deny 10.0.0.1", "deny 10.0.0.1"),
         "deny 10.0.0.1 has no effect: it is already covered by deny 10.0.0.1"),
        ("deny covered by global deny", ("deny 10.0.0.0/8",), ("deny 10.0.0.1",),
         "already covered by global deny 10.0.0.0/8"),
        ("unreachable deny", (), ("allow 127.0.0.1", "deny 10.0.0.1"),
         "deny 10.0.0.1 has no effect: it matches no client admitted by the allow rules"),
        ("deny outside global allow", ("allow 127.0.0.0/8", "deny 10.0.0.1"), (),
         "global access rules: deny 10.0.0.1 has no effect"),
    ])
    def test_rule_without_effect_warns(self, rinetd_path, tcp_echo_server, name, global_lines, lines, warning):
        conf = self._conf(tcp_echo_server, *lines, global_lines=global_lines)
        failed, out = _start_fails(rinetd_path, conf)
        assert not failed, f"{name}: should only warn:\n{out}"
        assert warning in out, out
        assert out.count("has no effect") == 1, out

    def test_meaningful_rules_do_not_warn(self, rinetd_path, tcp_echo_server):
        conf = self._conf(tcp_echo_server, "allow 127.0.0.0/8", "allow 2001:db8::/32", "deny 127.0.0.5",
                          "deny 2001:db8:bad::/48", global_lines=("allow 127.0.0.0/8", "allow 2001:db8::/32",
                                                                   "deny 127.0.0.9"))
        failed, out = _start_fails(rinetd_path, conf)
        assert not failed, out
        assert "has no effect" not in out and "no client can connect" not in out, out
