"""
UDP session socket: only the backend may answer (SAST-2026-12 H5), and backend errors are
reported once per session. The listener port cannot be taken over by another socket (M6).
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
