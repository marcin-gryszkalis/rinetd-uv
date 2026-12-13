import pytest
import socket
import os
import time
import signal
import subprocess
from .utils import get_free_port, wait_for_port, create_rinetd_conf

def test_allow_rule(rinetd, tcp_echo_server):
    """Test 'allow' rule."""
    rinetd_port = get_free_port()
    
    rules = [
        "allow 127.0.0.1",
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    # Should succeed
    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"

def test_deny_rule(rinetd, tcp_echo_server):
    """Test 'deny' rule."""
    rinetd_port = get_free_port()
    
    rules = [
        "deny 127.0.0.1",
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    # Should fail (connection closed by peer)
    try:
        with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
            # Some implementations might accept then close, or just close.
            # If we can send and recv, it failed.
            s.send(b"test")
            data = s.recv(4)
            assert data == b"", "Connection should have been closed"
    except (ConnectionResetError, ConnectionAbortedError, socket.timeout, OSError):
        # This is expected
        pass

def test_logfile(rinetd, tcp_echo_server, tmp_path):
    """Test logfile creation."""
    rinetd_port = get_free_port()
    logfile = str(tmp_path / "rinetd.log")
    
    rules = [
        f"logfile \"{logfile}\"",
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    # Make a connection to generate log
    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        s.recv(4)
        
    # Wait for log flush (rinetd might buffer)
    time.sleep(1)
    
    assert os.path.exists(logfile)
    with open(logfile, 'r') as f:
        content = f.read()
        assert "127.0.0.1" in content # Client IP should be logged

def test_bind_options(rinetd, tcp_echo_server):
    """Test bind options parsing (timeout, etc)."""
    rinetd_port = get_free_port()
    
    # Test with timeout option
    rules = [
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port} [timeout=5]"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    # Just verify it works
    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"

def test_pidfile(rinetd, tcp_echo_server, tmp_path):
    """Test pidfile creation."""
    rinetd_port = get_free_port()
    pidfile = str(tmp_path / "rinetd.pid")
    
    rules = [
        f"pidfile \"{pidfile}\"",
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    assert os.path.exists(pidfile)
    with open(pidfile, 'r') as f:
        pid = int(f.read().strip())
        assert pid > 0

def test_logcommon(rinetd, tcp_echo_server, tmp_path):
    """Test logcommon directive."""
    rinetd_port = get_free_port()
    logfile = str(tmp_path / "rinetd.log")
    
    rules = [
        "logcommon",
        f"logfile \"{logfile}\"",
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        s.recv(4)
        
    time.sleep(1)
    
    assert os.path.exists(logfile)
    with open(logfile, 'r') as f:
        content = f.read()
        # Common log format usually starts with client IP and has [date]
        assert "127.0.0.1" in content
        assert "[" in content and "]" in content

def test_buffersize(rinetd, tcp_echo_server):
    """Test buffersize directive."""
    rinetd_port = get_free_port()
    
    rules = [
        "buffersize 16384",
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    # Verify it still works
    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"

def test_keepalive(rinetd, tcp_echo_server):
    """Test keepalive option."""
    rinetd_port = get_free_port()
    
    rules = [
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port} [keepalive=on]"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"

# === YAML include ===
# The main file lists patterns under 'include'; included files may contain only 'rules'.

def _rule_yaml(name, port, echo):
    return (f"rules:\n  - name: {name}\n    bind: \"127.0.0.1:{port}/tcp\"\n"
            f"    connect: \"{echo.host}:{echo.actual_port}\"\n")


@pytest.fixture
def yaml_main(rinetd_path, tmp_path):
    """Write a main YAML file (plus other files) and start rinetd on it."""
    procs = []

    def _start(main_text, files=None):
        for rel, text in (files or {}).items():
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        main = tmp_path / "main.yaml"
        main.write_text(main_text)
        proc = subprocess.Popen([rinetd_path, "-f", "-c", str(main)], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        procs.append(proc)
        return proc

    yield _start
    for proc in procs:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def _echo_ok(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=2) as s:
            s.send(b"test")
            return s.recv(4) == b"test"
    except OSError:
        return False


def _fails(proc):
    try:
        out, _ = proc.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        proc.terminate()
        out, _ = proc.communicate()
        return False, out
    return proc.returncode != 0, out


def test_include_single_file(yaml_main, tcp_echo_server):
    port = get_free_port()
    yaml_main('include: "extra.yaml"\n', {"extra.yaml": _rule_yaml("extra", port, tcp_echo_server)})
    assert wait_for_port(port)
    assert _echo_ok(port)


def test_include_wildcard_and_main_rules(yaml_main, tcp_echo_server):
    ports = [get_free_port() for _ in range(3)]
    files = {f"rules.d/{i}0-r.yaml": _rule_yaml(f"r{i}", ports[i], tcp_echo_server) for i in (1, 2)}
    files["rules.d/README"] = "not yaml, not matched\n"
    main = 'include:\n  - "rules.d/*.yaml"\n' + _rule_yaml("main", ports[0], tcp_echo_server)
    proc = yaml_main(main, files)
    for port in ports:
        assert wait_for_port(port), f"port {port} should be open"
        assert _echo_ok(port)
    assert proc.poll() is None


def test_include_relative_to_main_file(yaml_main, tcp_echo_server, tmp_path):
    """Relative patterns are resolved against the main file's directory, not the working directory."""
    port = get_free_port()
    yaml_main('include: "sub/child.yaml"\n', {"sub/child.yaml": _rule_yaml("child", port, tcp_echo_server)})
    assert wait_for_port(port)


def test_include_access_rules_apply(yaml_main, tcp_echo_server):
    port = get_free_port()
    rule = _rule_yaml("denied", port, tcp_echo_server) + '    access:\n      deny: ["127.0.0.1"]\n'
    yaml_main('include: "d.yaml"\n', {"d.yaml": rule})
    assert wait_for_port(port)
    assert not _echo_ok(port)


def test_include_reload_picks_up_new_file(yaml_main, tcp_echo_server, tmp_path):
    port1, port2 = get_free_port(), get_free_port()
    proc = yaml_main('include: "conf.d/*.yaml"\n', {"conf.d/a.yaml": _rule_yaml("a", port1, tcp_echo_server)})
    assert wait_for_port(port1)
    (tmp_path / "conf.d" / "b.yaml").write_text(_rule_yaml("b", port2, tcp_echo_server))
    proc.send_signal(signal.SIGHUP)
    assert wait_for_port(port2), "rule from a file added before SIGHUP should be loaded"
    assert _echo_ok(port1) and _echo_ok(port2)


def test_include_wildcard_without_match_warns(yaml_main, tcp_echo_server):
    port = get_free_port()
    proc = yaml_main('include: "none.d/*.yaml"\n' + _rule_yaml("main", port, tcp_echo_server))
    assert wait_for_port(port), "an empty drop-in directory is not an error"
    proc.terminate()
    out, _ = proc.communicate(timeout=5)
    assert "include pattern matches no files" in out


@pytest.mark.parametrize("name,main,files,message", [
    ("missing named file", 'include: "missing.yaml"\n', {}, "included file not found"),
    ("global in included file", 'include: "g.yaml"\n', {"g.yaml": "global:\n  buffer_size: 4096\n"},
     "'global' is allowed only in the main configuration file"),
    ("nested include", 'include: "n.yaml"\n', {"n.yaml": 'include: "x.yaml"\n'},
     "'include' is allowed only in the main configuration file"),
    ("unknown key in included file", 'include: "u.yaml"\n', {"u.yaml": "future_option: 1\n"},
     "is allowed only in the main configuration file"),
    ("same file twice", 'include: ["a.yaml", "*.yaml"]\n',
     {"a.yaml": "rules:\n  - name: a\n    bind: \"127.0.0.1:1/tcp\"\n    connect: \"127.0.0.1:2\"\n"},
     "included more than once"),
    ("includes itself", 'include: "main.yaml"\n', {}, "included more than once"),
])
def test_include_rejected(yaml_main, name, main, files, message):
    failed, out = _fails(yaml_main(main, files))
    assert failed, f"{name}: configuration should be rejected:\n{out}"
    assert message in out, out


def test_legacy_conf_file_rejected_with_hint(rinetd_path, tmp_path):
    """rinetd-uv 3.0 reads only YAML; a pre-3.0 .conf file gets a conversion hint."""
    conf = tmp_path / "old.conf"
    conf.write_text("0.0.0.0 8080 127.0.0.1 80\n")
    proc = subprocess.Popen([rinetd_path, "-f", "-c", str(conf)], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    failed, out = _fails(proc)
    assert failed, out
    assert "no longer supported" in out and "conf2yaml" in out, out


def test_dns_refresh(rinetd, tcp_echo_server):
    """Test dns-refresh directive."""
    rinetd_port = get_free_port()
    
    rules = [
        "dns-refresh 60",
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port} [dns-refresh=30]"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"

def test_source_address(rinetd, tcp_echo_server):
    """Test src (source address) option."""
    rinetd_port = get_free_port()
    
    # Use 127.0.0.1 as source address
    rules = [
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port} [src=127.0.0.1]"
    ]
    
    rinetd(rules)
    assert wait_for_port(rinetd_port)
    
    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"

def test_unix_socket_mode(rinetd, tcp_echo_server, tmp_path):
    """Test mode option for Unix sockets."""
    socket_path = str(tmp_path / "rinetd.sock")

    # Set mode to 0666
    rules = [
        f"unix:{socket_path} {tcp_echo_server.host} {tcp_echo_server.actual_port} [mode=0666]"
    ]

    rinetd(rules)
    time.sleep(0.5)

    assert os.path.exists(socket_path)
    mode = os.stat(socket_path).st_mode & 0o777
    assert mode == 0o666


# === Access Control CIDR Tests ===
# Wildcard patterns ('*', '?') are no longer supported; their rejection is tested in test_acl.py.

def test_allow_cidr(rinetd, tcp_echo_server):
    """Test allow rule with a CIDR prefix."""
    rinetd_port = get_free_port()

    rules = [
        "allow 127.0.0.0/24",  # Should match 127.0.0.1
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]

    rinetd(rules)
    assert wait_for_port(rinetd_port)

    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"


def test_deny_cidr(rinetd, tcp_echo_server):
    """Test deny rule with a CIDR prefix."""
    rinetd_port = get_free_port()

    rules = [
        "deny 127.0.0.0/8",  # Should match 127.0.0.1
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]

    rinetd(rules)
    assert wait_for_port(rinetd_port)

    try:
        with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
            s.send(b"test")
            data = s.recv(4)
            assert data == b"", "Connection should have been denied"
    except (ConnectionResetError, ConnectionAbortedError, socket.timeout, OSError):
        pass  # Expected


def test_allow_cidr_not_matching(rinetd, tcp_echo_server):
    """An allow list without a matching prefix denies the client."""
    rinetd_port = get_free_port()

    rules = [
        "allow 127.0.1.0/24",  # Does not cover 127.0.0.1
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]

    rinetd(rules)
    assert wait_for_port(rinetd_port)

    try:
        with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
            s.send(b"test")
            data = s.recv(4)
            assert data == b"", "Connection should have been denied"
    except (ConnectionResetError, ConnectionAbortedError, socket.timeout, OSError):
        pass  # Expected


def test_allow_all_ipv4(rinetd, tcp_echo_server):
    """Test allow rule covering every IPv4 address."""
    rinetd_port = get_free_port()

    rules = [
        "allow 0.0.0.0/0",
        f"0.0.0.0 {rinetd_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}"
    ]

    rinetd(rules)
    assert wait_for_port(rinetd_port)

    with socket.create_connection(('127.0.0.1', rinetd_port), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"


# === Multiple Rules Tests ===

def test_multiple_tcp_rules(rinetd, tcp_echo_server):
    """Test multiple forwarding rules in single config."""
    port1 = get_free_port()
    port2 = get_free_port()
    port3 = get_free_port()

    rules = [
        f"0.0.0.0 {port1} {tcp_echo_server.host} {tcp_echo_server.actual_port}",
        f"0.0.0.0 {port2} {tcp_echo_server.host} {tcp_echo_server.actual_port}",
        f"0.0.0.0 {port3} {tcp_echo_server.host} {tcp_echo_server.actual_port}",
    ]

    rinetd(rules)

    # All three ports should work
    for port in [port1, port2, port3]:
        assert wait_for_port(port), f"Port {port} should be open"
        with socket.create_connection(('127.0.0.1', port), timeout=2) as s:
            s.send(b"test")
            assert s.recv(4) == b"test"


def test_mixed_protocol_rules(rinetd, tcp_echo_server, udp_echo_server, unix_echo_server, tmp_path):
    """Test TCP, UDP, and Unix socket rules together."""
    tcp_port = get_free_port()
    udp_port = get_free_port()
    unix_path = str(tmp_path / "mixed.sock")

    rules = [
        f"0.0.0.0 {tcp_port} {tcp_echo_server.host} {tcp_echo_server.actual_port}",
        f"0.0.0.0 {udp_port}/udp {udp_echo_server.host} {udp_echo_server.actual_port}/udp",
        f"unix:{unix_path} {tcp_echo_server.host} {tcp_echo_server.actual_port}",
    ]

    rinetd(rules)

    # Test TCP
    assert wait_for_port(tcp_port)
    with socket.create_connection(('127.0.0.1', tcp_port), timeout=2) as s:
        s.send(b"tcp_test")
        assert s.recv(8) == b"tcp_test"

    # Test UDP
    time.sleep(0.2)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        s.sendto(b"udp_test", ('127.0.0.1', udp_port))
        received, _ = s.recvfrom(65535)
        assert received == b"udp_test"

    # Test Unix
    time.sleep(0.2)
    assert os.path.exists(unix_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        s.connect(unix_path)
        s.send(b"unix_test")
        assert s.recv(9) == b"unix_test"


def test_per_rule_allow_deny(rinetd, tcp_echo_server):
    """Test per-rule allow/deny (after the forwarding rule)."""
    port_allowed = get_free_port()
    port_denied = get_free_port()

    rules = [
        f"0.0.0.0 {port_allowed} {tcp_echo_server.host} {tcp_echo_server.actual_port}",
        "allow 127.0.0.1",  # Allow for the above rule
        f"0.0.0.0 {port_denied} {tcp_echo_server.host} {tcp_echo_server.actual_port}",
        "deny 127.0.0.1",   # Deny for this rule
    ]

    rinetd(rules)

    # First port should work (allowed)
    assert wait_for_port(port_allowed)
    with socket.create_connection(('127.0.0.1', port_allowed), timeout=2) as s:
        s.send(b"test")
        assert s.recv(4) == b"test"

    # Second port should be denied
    assert wait_for_port(port_denied)
    try:
        with socket.create_connection(('127.0.0.1', port_denied), timeout=2) as s:
            s.send(b"test")
            data = s.recv(4)
            assert data == b"", "Connection should have been denied"
    except (ConnectionResetError, ConnectionAbortedError, socket.timeout, OSError):
        pass  # Expected


# === Connection log destination ===
# Before a backend is selected (refusals) the log names the rule, made safe for the log format.

def _log_lines(logfile, count):
    deadline = time.time() + 3
    lines = []
    while time.time() < deadline:
        if os.path.exists(logfile):
            with open(logfile) as f:
                lines = f.read().splitlines()
            if len(lines) >= count:
                break
        time.sleep(0.1)
    return lines


def _refusal_config(logfile, denied_port, open_port, echo, common=False):
    # YAML "\t" is a real tab: the name exercises every class of replaced character
    return (f"global:\n  log_file: \"{logfile}\"\n  log_common: {'true' if common else 'false'}\n"
            f"rules:\n"
            f"  - name: \"web pool/a\\\"b\\tc\\\\dż\"\n"
            f"    bind: \"127.0.0.1:{denied_port}/tcp\"\n"
            f"    connect: \"{echo.host}:{echo.actual_port}\"\n"
            f"    access:\n      deny: \"127.0.0.1\"\n"
            + _rule_yaml("open", open_port, echo).replace("rules:\n", ""))


SAFE_NAME = "web_pool_a_b_c_d__"    # "ż" is two UTF-8 bytes


def test_log_refusal_names_rule(yaml_main, tcp_echo_server, tmp_path):
    logfile = str(tmp_path / "conn.log")
    denied_port, open_port = get_free_port(), get_free_port()
    yaml_main(_refusal_config(logfile, denied_port, open_port, tcp_echo_server))
    assert wait_for_port(open_port)
    assert not _echo_ok(denied_port)
    assert _echo_ok(open_port)

    lines = _log_lines(logfile, 2)
    denied = [l.split("\t") for l in lines if l.endswith("\tdenied")]
    assert len(denied) == 1, lines
    assert len(denied[0]) == 9
    assert denied[0][4:6] == [SAFE_NAME, "0"]

    # A connection that reached a backend still logs the backend
    done = [l.split("\t") for l in lines if l.split("\t")[3] == str(open_port)]
    assert done and done[0][4:6] == [tcp_echo_server.host, str(tcp_echo_server.actual_port)], lines


def test_log_refusal_names_rule_common_format(yaml_main, tcp_echo_server, tmp_path):
    logfile = str(tmp_path / "conn.log")
    denied_port, open_port = get_free_port(), get_free_port()
    yaml_main(_refusal_config(logfile, denied_port, open_port, tcp_echo_server, common=True))
    assert wait_for_port(open_port)
    assert not _echo_ok(denied_port)

    lines = _log_lines(logfile, 1)
    assert any(f"\"GET /rinetd-services/127.0.0.1/{denied_port}/{SAFE_NAME}/0/denied HTTP/1.0\"" in l
               for l in lines), lines
