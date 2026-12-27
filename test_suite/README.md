# Rinetd-uv Test Suite

## Prerequisites

- Python 3.13+
- Valgrind (optional, for memory leak detection)
- `rinetd-uv` binary (built from source or available in PATH)

## Operating system limits

Running full test suite may require tuning OS-level parameters. Check **Operating system optimization** section in `DOCUMENTATION.md`.

**FreeBSD-specific requirement:**

On FreeBSD, configure loopback IPs for testing:
```bash
# Add test IPs (as root, needed once per boot)
sudo ifconfig lo0 alias 127.0.0.2
sudo ifconfig lo0 alias 127.0.0.3
```

On Linux, these IPs work automatically (127.0.0.0/8 is loopback).

## Setup

1. Create a virtual environment:
   ```bash
   python3 -m venv venv
   ```

2. Install dependencies:
   ```bash
   ./venv/bin/pip install -r requirements.txt
   ```

## Running Tests

### Basic Usage

Run all tests:
```bash
./venv/bin/pytest -v
```

Run only quick tests (recommended for development):
```bash
./venv/bin/pytest -v -m quick
```

Run excluding slow tests:
```bash
./venv/bin/pytest -v -m "not slow"
```

### Advanced Options

Specify custom path to `rinetd-uv`:
```bash
./venv/bin/pytest -v --rinetd-path /path/to/rinetd-uv
```

Run with Valgrind leak detection:
```bash
./venv/bin/pytest -v --valgrind
```

Run specific test file:
```bash
./venv/bin/pytest -v test_suite/test_transfer.py
```

Run specific test:
```bash
./venv/bin/pytest -v test_suite/test_transfer.py::test_zero_byte_transfer
```

Run tests in parallel (requires pytest-xdist):
```bash
./venv/bin/pytest -v -n auto
```

## Test Markers

| Marker | Description |
|--------|-------------|
| `@pytest.mark.quick` | Fast tests suitable for rapid feedback during development |
| `@pytest.mark.slow` | Long-running tests (large transfers, high concurrency) |
| `@pytest.mark.valgrind` | Tests specifically for Valgrind memory leak detection |
| `@pytest.mark.reload` | Tests for SIGHUP configuration reload functionality |
| `@pytest.mark.ipv6` | Tests requiring IPv6 support |
| `@pytest.mark.big` | Very large transfer tests (1GB+), requires significant time/resources |
| `@pytest.mark.expect_rinetd_errors` | Tests that intentionally trigger rinetd errors (stderr check disabled) |

### Marker Examples

```bash
# Run only quick tests
./venv/bin/pytest -m quick

# Run everything except slow and big tests
./venv/bin/pytest -m "not slow and not big"

# Run valgrind-specific tests
./venv/bin/pytest -m valgrind --valgrind

# Run reload tests only
./venv/bin/pytest -m reload

# Run IPv6 tests only
./venv/bin/pytest -m ipv6

# Run big transfer tests (may take hours)
./venv/bin/pytest -m big --timeout=86400
```

## Command-Line Options

| Option | Description |
|--------|-------------|
| `--rinetd-path PATH` | Path to rinetd-uv executable (auto-detected if not specified) |
| `--valgrind` | Run rinetd-uv under Valgrind for leak detection |

## Test Modules

### test_transfer.py - IPv6 and Edge Case Tests

Focused tests for IPv6 support and edge cases not covered by comprehensive matrix tests.

| Test | Description |
|------|-------------|
| `test_zero_byte_transfer` | Zero-byte transfer edge case (connection handling) |
| `test_tcp_transfer_ipv6[size]` | IPv6-to-IPv6 forwarding with sizes: 1, 1KB, 64KB (marked `@ipv6`) |
| `test_ipv4_to_ipv6_forwarding` | IPv4 client to IPv6 backend (marked `@ipv6`) |
| `test_ipv6_to_ipv4_forwarding` | IPv6 client to IPv4 backend (marked `@ipv6`) |

**Note:** For comprehensive protocol/size testing, see test_matrix.py.

### test_matrix.py - Comprehensive Matrix Tests

**Architecture:** 1:1 client-server pairs - each parallel client gets its own dedicated backend server, eliminating server contention and testing pure rinetd multiplexing performance.

Multidimensional parametrized tests covering all combinations of protocols, server modes, sizes, chunk sizes, and parallelism.

**Dimensions:**

| Dimension | Values |
|-----------|--------|
| Protocols | tcp→tcp, tcp→unix, udp→udp, unix→tcp, unix→unix |
| Server Modes | echo, upload, download, upload_sha256, download_sha256 |
| Sizes | 1KB, 64KB, 1MB (`@slow`), 10MB (`@slow`) |
| Chunk Sizes | 1 byte, 1KB, 16KB, 64KB (`@slow`) |
| Parallelism | 1, 2, 5, 10 concurrent clients |

**Total combinations:** 5 protocols × 5 modes × 4 sizes × 4 chunks × 4 parallelism = **1,600 test cases**

Each test runs transfers for 10 seconds with the specified parameters, verifying data integrity using seeded random streams.

In echo mode the TCP/Unix client sends from a thread while it receives: sending everything first only works while the whole echo fits in the buffers along the way, and rinetd-uv's flow control (see `test_flow_control.py`) does not buffer more than `max_pending_buffers` per direction.

**Example:**
- With parallelism=5: Creates 5 dedicated backend servers, 5 rinetd rules, 5 clients
- All 5 pairs run simultaneously for 10 seconds
- 100% success expected (no server contention)

### test_stress.py - Randomized Stress Tests

**Architecture:** 1:1 client-server pairs with randomized parameters per pair.

Multimodal stress testing with fully randomized protocol combinations, transfer modes, sizes, and chunk sizes.

| Test | Description |
|------|-------------|
| `test_simple` | Sanity check (always passes) |
| `test_randomized_stress[N]` | N concurrent pairs with random parameters each |
| `test_randomization_sanity` | Verifies randomization produces sensible values |

**Pair counts:** 10 (`@quick`), 50, 100, 500 (`@slow`), 1000 (`@slow`)

**Randomization per pair:**
- **Protocol:** Random from tcp→tcp, tcp→unix, udp→udp, unix→tcp, unix→unix
- **Mode:** Random from echo, upload, download, upload_sha256, download_sha256 (filtered by protocol compatibility)
- **Size:** Log-scale distribution from 1 byte to 10MB
- **Chunk size:** Intelligent calculation based on size and protocol limits

**Example with 100 pairs:**
```
Pair 0: tcp→unix, 45KB, 8KB chunks, download_sha256 mode
Pair 1: udp→udp, 2KB, 512B chunks, echo mode
Pair 2: unix→tcp, 1MB, 64KB chunks, upload mode
...
```

All 100 pairs run simultaneously for the stress duration (60s default, configurable via `STRESS_DURATION` env var).

### test_big.py - Large Transfer Tests

**Architecture:** 1:1 client-server pairs - each test creates its own dedicated backend server.

Tests for very large data transfers (1GB, 8GB, 16GB).

| Test | Description |
|------|-------------|
| `test_big_tcp_upload[size]` | Large upload to dedicated server (sizes: 1GB, 8GB, 16GB) |
| `test_big_tcp_download[size]` | Large download from dedicated server |
| `test_big_tcp_echo[size]` | Large bidirectional echo transfer with dedicated server |
| `test_big_multiple_concurrent` | 4 parallel 1GB transfers with 4 dedicated servers (2 upload, 2 download) |

**Marker:** `@pytest.mark.big`

**Usage:**
```bash
# Run all big tests (may take several hours)
./venv/bin/pytest -v -m big --timeout=86400

# Run only 1GB tests
./venv/bin/pytest -v -m big -k "1GB"
```

**Features:**
- Optimal 64KB chunk size for maximum throughput
- Progress reporting every 100MB
- Bandwidth measurement (MB/s)
- Memory-efficient streaming (never loads full data in memory)
- SHA256 verification for echo mode data integrity
- Each test creates fresh dedicated backend server (no contention)

### test_config.py - Configuration Tests

Tests for rinetd configuration directives and options.

Most tests describe forwarding rules in the compact line form of rinetd before 3.0
(`"0.0.0.0 8080 127.0.0.1 80 [timeout=5]"`, `"allow 10.0.0.0/8"`); `create_rinetd_conf()` and the `rinetd`
fixture convert them to YAML with `tools/conf2yaml.py`, so the converter is exercised by the whole suite.
A line it cannot convert fails the test.

| Test | Description |
|------|-------------|
| `test_allow_rule` | Global `allow` access control |
| `test_deny_rule` | Global `deny` access control |
| `test_allow_cidr` | Allow with a CIDR prefix (`127.0.0.0/24`) |
| `test_deny_cidr` | Deny with a CIDR prefix |
| `test_allow_cidr_not_matching` | Allow list without a matching prefix rejects the client |
| `test_allow_all_ipv4` | Allow every IPv4 client (`0.0.0.0/0`) |
| `test_logfile` | Log file creation and content |
| `test_logcommon` | Apache common log format |
| `test_pidfile` | PID file creation |
| `test_buffersize` | Buffer size configuration |
| `test_keepalive` | TCP keepalive option |
| `test_include_*` | YAML `include`: single file, sorted wildcard plus main-file rules, path relative to the main file, access rules in included files, reload picks up new files, empty wildcard warns |
| `test_include_rejected` | Missing named file, `global`/`include`/other keys in included files, file included twice or main file included |
| `test_legacy_conf_file_rejected_with_hint` | A pre-3.0 `.conf` file is refused with a pointer to `tools/conf2yaml.py` |
| `test_dns_refresh` | DNS refresh interval |
| `test_source_address` | Source address binding (`src=`) |
| `test_unix_socket_mode` | Unix socket permissions (`mode=`) |
| `test_bind_options` | Per-rule options parsing |
| `test_multiple_tcp_rules` | Multiple forwarding rules in one config |
| `test_mixed_protocol_rules` | TCP, UDP, and Unix rules together |
| `test_per_rule_allow_deny` | Per-rule access control (after forwarding rule) |

### test_leaks.py - Memory Leak Tests

Valgrind-based memory and file descriptor leak detection.

| Test | Description |
|------|-------------|
| `test_memory_leaks_tcp` | TCP transfer leak detection |
| `test_memory_leaks_udp` | UDP transfer leak detection |
| `test_memory_leaks_rapid_connections` | Rapid connect/disconnect cycles |

**Requirements:** Valgrind must be installed. Tests are skipped if unavailable.

### test_reload.py - SIGHUP Reload Tests

Tests for configuration reload via SIGHUP signal.

| Test | Description |
|------|-------------|
| `test_sighup_adds_new_rule` | New forwarding rules after SIGHUP |
| `test_sighup_preserves_existing_connections` | Active connections survive reload |
| `test_sighup_multiple_reloads` | Multiple consecutive reloads |
| `test_sighup_under_load` | Config reload while handling active traffic |

**Marker:** `@pytest.mark.reload`

### test_config_reload.py - Rejected Reload Tests

SIGHUP with a configuration that cannot be used: the running configuration must stay (SAST-2026-12 M4); `-t` gives the same verdict. Each test owns its YAML file, rewrites it and waits for the log line that ends the reload.

| Test | Description |
|------|-------------|
| `test_rejected_reload_keeps_current_configuration` | Syntax error, unresolvable backend, access rules that admit nobody, missing include, overlong name: rejected, the old rule keeps forwarding, nothing new is installed; a good file afterwards is |
| `test_listener_that_cannot_bind_stays_down_others_run` | A new rule's port is taken: that listener stays down, the others work; the next reload starts it |
| `test_rejected_reload_then_shutdown` | SIGTERM after a rejected reload exits normally |
| `TestCheckOption` | `-t` accepts a usable file without binding or writing files, rejects the files a reload rejects (exit 1) |

**Marker:** `@pytest.mark.reload`

### test_error_handling.py - Error Recovery Tests

Tests for error conditions and recovery scenarios.

| Test | Description |
|------|-------------|
| `test_backend_unavailable_at_start` | Behavior when backend is down |
| `test_backend_becomes_available` | Recovery when backend comes up |
| `test_backend_goes_down_and_recovers` | Backend failure and recovery cycle |
| `test_client_disconnect_mid_transfer` | Graceful handling of client disconnect |
| `test_rapid_connect_disconnect` | Resource exhaustion prevention |
| `test_half_close_handling` | TCP half-close (shutdown) support |
| `test_connection_timeout_backend_slow` | Slow backend connection handling |

### test_yaml.py - YAML Configuration Validation Tests

Comprehensive tests for YAML configuration parsing, validation, and error handling.

**Test Classes:**

| Class | Description |
|-------|-------------|
| `TestYAMLSyntaxErrors` | YAML syntax errors (indentation, quotes, colons, tabs) |
| `TestInvalidValues` | Invalid values (negative numbers, out-of-range ports, buffer sizes) |
| `TestMissingFields` | Missing required fields (rules, bind, connect, dest) |
| `TestInvalidCombinations` | Invalid combinations (UDP+Unix, mixed protocols, duplicate names) |
| `TestValidConfigurations` | Valid YAML configs that should parse successfully |
| `TestEdgeCases` | Edge cases and boundary conditions |
| `TestLengthLimits` | Overlong Unix socket paths (longer than any system's `sun_path`), host and rule names, keys are rejected, never truncated; the longest abstract name works (Linux), `unix:@` is refused elsewhere |

**Key Tests:**

| Test | Description |
|------|-------------|
| `test_invalid_yaml_indentation` | Detects YAML indentation errors |
| `test_tabs_instead_of_spaces` | Rejects tabs in YAML (spaces required) |
| `test_negative_buffer_size` | Validates buffer_size must be positive |
| `test_buffer_size_too_small` | Enforces minimum buffer size (1024 bytes) |
| `test_buffer_size_too_large` | Enforces maximum buffer size (16MB) |
| `test_invalid_port_number` | Validates port range (1-65535) |
| `test_invalid_algorithm` | Rejects unknown load balancing algorithms |
| `test_zero_weight` | Validates backend weights must be > 0 |
| `test_missing_rules` | Requires at least one rule |
| `test_rule_missing_name` | Each rule must have a name |
| `test_rule_missing_bind` | Each rule must have bind address(es) |
| `test_rule_missing_connect` | Each rule must have backend(s) |
| `test_duplicate_rule_names` | Rejects duplicate rule names |
| `test_mixed_tcp_and_unix_backends` | A rule may mix TCP and Unix socket backends |
| `test_udp_with_unix_socket` | UDP cannot use Unix sockets |
| `test_backend_inherits_listener_protocol` | A backend without a protocol inherits the listener's |

**Marker:** `@pytest.mark.expect_rinetd_errors` (tests expect rinetd to exit with error)

### test_acl.py - Access Control Tests

Allow/deny matching on binary addresses and strict validation of access rules.

| Test class | Description |
|------------|-------------|
| `TestPatterns` | CIDR allow/deny, IPv4-mapped patterns, invalid patterns and removed wildcards rejected with a CIDR hint |
| `TestIPv6` | IPv4 clients of dual-stack `::` listeners matched as IPv4, IPv6 spellings, family separation (`ipv6` marker) |
| `TestYamlAccess` | Scalar/list `allow`/`deny`, global rules, invalid patterns and invalid YAML structure rejected with a line number |
| `TestAclAnalysis` | Load-time analysis: scopes whose allow rules are all overridden are rejected, rules without effect warn |

### test_dns_refresh.py - DNS Refresh Tests

Re-resolution of backend names and reload/shutdown while a lookup is in flight. Uses `dns_shim.c`, an `LD_PRELOAD` wrapper around `getaddrinfo()` built by the test (needs a C compiler, Linux only), and backends on `127.0.0.2`-`127.0.0.5`.

| Test class | Description |
|------------|-------------|
| `TestYamlRefresh` | Per-backend/per-rule interval, `0` disables, failure-triggered refresh, multi-IP backends added and removed |
| `TestLookupInFlight` | SIGHUP / SIGTERM while a slow lookup is in flight (run with an ASan build to detect use-after-free) |
| `TestYamlKeyOrder` | `global` before or after `rules` gives the same multi-IP expansion and refresh filter |
| `TestYamlBackendProtocol` | Backends get the rule's protocol even when `connect` precedes `bind` |
| `TestFamilyFilter` | `dns_multi_ip_proto` picks the address of single-address names (load and refresh); no match is an error; literals unfiltered |
| `TestUdpSessionReconnect` | A UDP session reconnects to the backend's new address after a DNS change; replies from the old address are dropped |

### test_udp.py - UDP Socket Security Tests

Who may send datagrams into rinetd's UDP sockets (SAST-2026-12 H5 and M6), and datagrams longer than `buffer_size` (L11).

| Test | Description |
|------|-------------|
| `test_reply_from_other_source_dropped` | A datagram sent to a session's port by anyone but the backend never reaches the client |
| `test_exchange_through_connected_socket` | The connected session socket carries a whole exchange in both directions |
| `test_dead_backend_reported_once_and_session_survives` | ICMP port unreachable is logged once per session; the session works once the backend is up |
| `test_listener_port_cannot_be_taken_over` | Another socket with `SO_REUSEADDR` cannot bind the listener's port, on the same or the wildcard address |
| `TestOversizedDatagrams` | L11, `buffer_size: 1024`: a longer datagram is dropped, not forwarded cut, in both directions; one of exactly `buffer_size` passes; a cut datagram opens no session; one warning line for many drops, all counted in `errors.udp_oversized` |
| `TestOversizedConfigWarning` | `-t` notes a `buffer_size` below 65527 with a UDP rule; nothing for TCP-only rules or the default size |

### test_udp_send_queue.py - UDP Replies Queued After Their Session Closed

Replies to UDP clients go out through the listener's socket; one the kernel cannot take at once stays queued in libuv. Uses `udp_send_shim.c`, an `LD_PRELOAD` wrapper that makes the listener's sends fail with `EAGAIN` (or `EPERM`) while a file exists, built by the test (needs a C compiler, Linux only). rinetd runs with `MALLOC_PERTURB_`, so use of a freed session also shows on a build without ASan.

| Test | Description |
|------|-------------|
| `test_reply_queued_for_evicted_session_is_delivered` | The session is evicted (LRU) while its reply waits; the reply still arrives and rinetd keeps working |
| `test_reply_queued_for_timed_out_session_is_delivered` | The same with the session timing out |
| `test_failed_send_for_evicted_session_is_logged_with_its_client` | The queued reply then fails; the error is logged with the evicted client's address |
| `test_reload_with_reply_queued` | SIGHUP while a reply waits; forwarding works after the reload |
| `test_shutdown_with_reply_queued` | SIGTERM while a reply waits for an evicted session; clean exit |

### test_flow_control.py - Flow Control Tests

Memory held for slow receivers (SAST-2026-12 H1): `max_pending_buffers` and `max_memory`. Memory is measured as the RSS of the rinetd process (`ps`).

| Test | Description |
|------|-------------|
| `test_non_reading_client_does_not_grow_memory` | 512 MiB download to a client that does not read: RSS stays below 64 MiB, reading resumes intact once the client reads |
| `test_backend_that_does_not_read_stops_the_client` | Upload direction: the client's sends block instead of rinetd buffering |
| `test_slow_reader_gets_everything` | A client slower than the backend gets the whole stream, in order, through many pauses |
| `test_both_directions_with_half_close` | Echo with both directions limited and a client half-close |
| `test_zero_means_no_limit` | `max_pending_buffers: 0` buffers without limit and is warned about |
| `test_rule_limit_overrides_global` | A rule's `max_pending_buffers` wins over the global one |
| `test_max_memory_closes_the_largest_connection` | Above `max_memory` the connection holding the data is closed (`done-memory-limit`), another one keeps working |
| `test_small_buffer_keeps_throughput` | A `buffer_size` of 4, 16 and 32 KiB still moves at least 30 MiB/s each way over loopback (it used to stall at 0.1-30 MiB/s on timers: socket buffers too small for one 64 KiB segment) |
| `TestConfiguration` | Accepted and rejected values (via `-t`), warnings for unbounded settings and a `max_memory` below one connection |

### test_files.py - File Handling Tests

Files rinetd-uv writes or removes, usually as root (SAST-2026-12 L1, L2, L3, L9, L10). Each test starts its own rinetd-uv with a YAML file of its own.

| Test | Description |
|------|-------------|
| `TestStatusFile` | Default mode `0640`, `status.mode` applied exactly, invalid modes rejected, a symlink at the path replaced (its target untouched), no descriptor or temp file left by failing writes (`RLIMIT_FSIZE` makes them short and then fail; Linux, `/proc`) |
| `TestPidFile` | Written after locking (an old longer content does not survive), removed at SIGTERM, a second instance with the same file exits, a symlink is not followed, a file replaced meanwhile is not removed |
| `test_log_file_symlink_not_followed` | A symlinked `log_file` is refused, its target untouched |
| `TestUnixSocketFile` | A regular file at a listener path is not deleted (the rule fails), a stale socket is replaced, the socket is removed at exit; `mode` is applied whatever the umask, without it the umask decides; `mode: "0"` gives a socket without permissions and a warning |
| `test_ignored_mode_warned` | `mode` on an abstract socket or a TCP listener is accepted with a warning (Linux) |
| `test_long_names_logged_whole` | A 256-character rule name is logged whole, with all fields after it |

### test_backend_accounting.py - Backend Connect Accounting Tests

Backend connect failures and connection counters (SAST-2026-12 L6). Each test starts its own rinetd-uv with a status file.

| Test | Description |
|------|-------------|
| `test_dead_unix_backend_fails_over` | A Unix-socket backend whose socket is gone is marked unhealthy after `health_threshold` failures, traffic goes to the TCP backend, no connection stays active on either |
| `test_status_counts_by_client_protocol` | Unix client with a TCP backend and TCP client with a Unix backend: every connection counted under the client's protocol, none left active |
| `test_unix_listener_connect_timeout` | `connect_timeout` closes a Unix client's connection to a non-routable TCP backend in about 2 s (skipped if TEST-NET-1 answers) |

### test_daemon.py - Daemon Mode Tests

Startup without `-f` (SAST-2026-12 I3). Each test runs rinetd-uv from its temporary directory and stops the daemon through its PID file.

| Test | Description |
|------|-------------|
| `test_bad_configuration_fails_the_command` | A configuration error is printed and the command exits 1, no daemon is left |
| `test_missing_configuration_fails_the_command` | A missing file fails the command, reported with its absolute path |
| `test_relative_path_used_at_start_reload_and_include` | A relative `-c` path and a relative `include` pattern work at startup and after SIGHUP; the daemon runs in `/` (Linux) |

### test_lb.py - Load Balancing Feature Tests

Tests for YAML-based load balancing features including many:many forwarding, algorithms, health checking, and affinity.

**Test Classes:**

| Class | Description |
|-------|-------------|
| `TestManyToOne` | Multiple listeners forwarding to single backend (fan-in) |
| `TestManyToMany` | Multiple listeners with multiple backends (full load balancing) |
| `TestMixedBackends` | Mixed protocol backends (TCP/Unix socket combinations) |
| `TestLBAlgorithms` | Load balancing algorithms (roundrobin, leastconn, random, iphash) |
| `TestWeightedDistribution` | Weighted round-robin distribution |
| `TestHealthMonitoring` | Backend health checking and failover |
| `TestClientAffinity` | Source IP-based destination affinity |
| `TestUDPLoadBalancing` | UDP protocol load balancing |
| `TestRinetdChaining` | Chaining multiple rinetd instances (1:n → n:m → m:1) |

**Key Tests:**

| Test | Description |
|------|-------------|
| `test_two_listeners_one_backend_tcp` | 2 listeners fan-in to 1 backend |
| `test_three_listeners_one_backend_mixed` | 3 listeners (TCP+Unix) to 1 backend |
| `test_two_listeners_two_backends_roundrobin` | Many:many with round-robin |
| `test_tcp_listener_to_mixed_backends` | TCP listener with TCP+Unix backends |
| `test_roundrobin_distribution` | Round-robin distributes evenly (2, 3, 5 backends) |
| `test_leastconn_distribution` | Least-connections algorithm (2, 3, 5 backends) |
| `test_random_distribution` | Random algorithm statistical distribution |
| `test_iphash_consistency` | IP hash sends same client to same backend |
| `test_weighted_roundrobin_2_1` | 2:1 weight ratio distribution |
| `test_weighted_roundrobin_3_2_1` | 3:2:1 weight ratio distribution |
| `test_backend_failure_failover` | Automatic failover to healthy backends |
| `test_backend_recovery` | Backend comes back online after failure |
| `test_all_backends_unhealthy_failopen` | Fail-open when all backends down |
| `test_affinity_same_backend` | Client IP affinity persistence |
| `test_udp_roundrobin` | UDP protocol load balancing |
| `test_three_rinetd_chain_1n_nm_m1` | Complex 3-rinetd chain stress test (60s, 125 Mbps) |

**Valgrind Integration:**

The chaining test (`test_three_rinetd_chain_1n_nm_m1`) supports optional `--valgrind` flag to run all 3 rinetd instances under valgrind for memory leak detection. See `VALGRIND.md` for details.

**Usage:**
```bash
# Run all load balancing tests
./venv/bin/pytest test_lb.py -v

# Run specific algorithm tests
./venv/bin/pytest test_lb.py::TestLBAlgorithms -v

# Run with valgrind (slow, but checks for leaks)
./venv/bin/pytest test_lb.py::TestRinetdChaining --valgrind -v -s
```

## Test Architecture

### Directory Structure

```
test_suite/
├── conftest.py           # Pytest configuration and fixtures
├── servers.py            # Server implementations (Echo, Upload, Download, SHA256)
├── utils.py              # Helper functions, utilities, and 1:1 pair orchestration
├── test_transfer.py      # IPv6 and edge case tests
├── test_config.py        # Configuration directive tests, YAML include
├── test_yaml.py          # YAML configuration validation tests
├── test_acl.py           # Access control (allow/deny) tests
├── test_dns_refresh.py   # DNS refresh tests (uses dns_shim.c)
├── test_lb.py            # Load balancing feature tests (YAML only)
├── test_matrix.py        # Comprehensive matrix tests (1:1 architecture)
├── test_stress.py        # Randomized stress tests (1:1 architecture)
├── test_leaks.py         # Valgrind leak detection tests
├── test_reload.py        # SIGHUP reload tests
├── test_error_handling.py # Error recovery tests
├── test_flow_control.py  # Flow control (max_pending_buffers, max_memory)
├── test_files.py         # Status, PID, log and Unix socket files; connection log lines
├── test_backend_accounting.py # Backend connect failures, timeouts and counters (Unix and TCP)
├── test_daemon.py        # Daemon mode: configuration checked before forking, relative -c path
├── test_udp_send_queue.py # UDP replies queued after their session closed (uses udp_send_shim.c)
├── test_big.py           # Very large transfer tests (1:1 architecture)
├── requirements.txt      # Python dependencies
├── VALGRIND.md           # Valgrind integration documentation
└── README.md             # This file
```

### 1:1 Client-Server Pair Architecture

**Modern test architecture** (test_matrix.py, test_stress.py, test_big.py):

Instead of N clients sharing 1 server, each client gets its own dedicated backend server:

```
Traditional (N:1):                 Modern (1:1):
Client1 ─┐                         Client1 → rinetd → Server1
Client2 ─┼→ rinetd → Server        Client2 → rinetd → Server2
Client3 ─┘                         Client3 → rinetd → Server3
```

**Benefits:**
- **Eliminates server contention** - Tests rinetd's multiplexing, not server limits
- **100% success rate** - No timeouts from server overload
- **Scales to 1000+ pairs** - Each pair is independent
- **Realistic** - Production rinetd forwards to many different backends

**Fixed IPs with Port Range Allocation:**

To avoid port conflicts with 500-1000 concurrent pairs, we use fixed loopback IPs with allocated port ranges:

- **Rinetd listen addresses:** `127.0.0.2:base+pair_id`
- **Backend server addresses:** `127.0.0.3:base+pair_id`
- **Port slices:** `base` is 20000 for a serial run. Under `-n`, each xdist worker gets its own 1000-port slice
  (`gw0` 20000-20999, `gw1` 21000-21999, ...; see `worker_port_base()` in `utils.py`), so tests on different workers
  never bind the same ports. Up to 1000 pairs per test; 45 slices fit below 65000, beyond `gw44` slices are reused.

**Example (serial run, or worker `gw0`):**
- Pair 0: Client connects to `127.0.0.2:20000` (rinetd) → rinetd forwards to `127.0.0.3:20000` (backend)
- Pair 1: Client connects to `127.0.0.2:20001` (rinetd) → rinetd forwards to `127.0.0.3:20001` (backend)
- Pair 100: Client connects to `127.0.0.2:20100` (rinetd) → rinetd forwards to `127.0.0.3:20100` (backend)

**FreeBSD Setup:**

On FreeBSD, loopback IPs must be explicitly configured:
```bash
# Add test IPs to loopback interface (as root)
sudo ifconfig lo0 alias 127.0.0.2
sudo ifconfig lo0 alias 127.0.0.3

# Verify
ifconfig lo0 | grep 127.0.0
```

On Linux, 127.0.0.2 and 127.0.0.3 work automatically (entire 127.0.0.0/8 is loopback).

**Two-Phase Barrier Synchronization:**

```python
# Phase 1: Workers create backend servers and build rinetd rules
servers_ready_barrier.wait()  # All servers ready
→ Main thread starts rinetd with all rules
→ Main thread verifies rinetd is listening

# Phase 2: Main thread signals rinetd is ready
rinetd_ready_barrier.wait()   # All clients start transfers
→ Workers run transfers for specified duration
```

This ensures:
1. All backend servers are ready before rinetd starts
2. rinetd is fully initialized before clients connect
3. All clients start simultaneously (fair testing)

### Fixtures

**Shared Fixtures** (used by test_config.py, test_error_handling.py, etc.):

| Fixture | Scope | Description |
|---------|-------|-------------|
| `rinetd_path` | session | Path to rinetd-uv executable |
| `rinetd` | function | Starts rinetd-uv with given rules, checks stderr for errors |
| `tcp_echo_server` | function | TCP echo backend server |
| `tcp_echo_server_ipv6` | function | IPv6 TCP echo backend server |
| `udp_echo_server` | function | UDP echo backend server |
| `unix_echo_server` | function | Unix socket echo backend server |
| `tcp_upload_server` | function | Server that accepts uploads, returns byte count |
| `tcp_download_server` | function | Server that generates seeded random data |
| `tcp_upload_sha256_server` | function | Server that returns rolling SHA256 of uploads |
| `tcp_download_sha256_server` | function | Server that verifies client's rolling SHA256 |
| `udp_upload_sha256_server` | function | UDP version of SHA256 upload server |
| `udp_download_sha256_server` | function | UDP version of SHA256 download server |
| `unix_upload_server` | function | Unix socket upload server |
| `unix_download_server` | function | Unix socket download server |
| `unix_upload_sha256_server` | function | Unix socket SHA256 upload server |
| `unix_download_sha256_server` | function | Unix socket SHA256 download server |

**1:1 Architecture** (test_matrix.py, test_stress.py, test_big.py):

Tests using 1:1 architecture create servers dynamically using:
- `create_backend_server(protocol, mode, socket_path=None, host='127.0.0.1')` - Factory function
- `run_parallel_pairs(pairs_config, rinetd_starter, duration, tmp_path)` - Orchestrates N pairs

### Test Servers

The test suite includes built-in servers for various transfer patterns. These run in background threads and are automatically started/stopped.

**Echo Servers** - Reflect all received data back:
- **TcpEchoServer**: Threaded TCP server, handles multiple concurrent clients
- **TcpEchoServerIPv6**: IPv6 version of TCP echo server
- **UdpEchoServer**: Datagram-based UDP server with 2MB buffers
- **UnixEchoServer**: Unix domain socket server

**Upload/Download Servers** - For asymmetric data flows:
- **TcpUploadServer**: Accepts uploads, discards data, returns byte count
- **TcpDownloadServer**: Generates seeded random data stream for client to receive
- **TcpUploadSha256Server**: Returns rolling SHA256 hash after each received chunk
- **TcpDownloadSha256Server**: Sends data and verifies client's rolling SHA256
- **UdpUploadSha256Server**: UDP version with datagram-based SHA256
- **UdpDownloadSha256Server**: UDP version, sends data + SHA256 per packet
- **UnixUploadServer**, **UnixDownloadServer**: Unix socket versions
- **UnixUploadSha256Server**, **UnixDownloadSha256Server**: Unix socket SHA256 versions

**Server Modes:**
- **echo** - Bidirectional: client sends data, receives it back
- **upload** - Unidirectional: client sends data, server returns byte count
- **download** - Unidirectional: client receives seeded random data
- **upload_sha256** - Upload with chunk-level SHA256 verification
- **download_sha256** - Download with chunk-level SHA256 verification

### Data Verification

Tests use `SeededRandomStream` for reproducible random data generation. Both sender and receiver use the same seed to generate/verify data, ensuring integrity without storing large amounts in memory.

**SHA256 Modes:**
- Generate rolling hash: `hasher.update(chunk)` after each chunk
- Compare hashes at end to verify all data was transferred correctly
- Catches corruption, truncation, or data loss

### Error Detection

**Automatic stderr checking:** The rinetd fixture automatically checks rinetd's stderr output after each test:
- Fails test if rinetd logged errors or warnings (unless test is marked `@pytest.mark.expect_rinetd_errors`)
- Filters benign errors: "connection reset by peer", "broken pipe"
- Ensures rinetd runs cleanly without unexpected errors

## IPv6 Testing

IPv6 tests require `::1` loopback to be available. Tests automatically skip if IPv6 is unavailable.

To verify IPv6 is working:
```bash
ping6 -c 1 ::1
```

If IPv6 loopback is disabled, enable it (requires root):
```bash
# Linux - temporary
sudo sysctl -w net.ipv6.conf.lo.disable_ipv6=0

# Linux - permanent (add to /etc/sysctl.conf)
net.ipv6.conf.lo.disable_ipv6=0
```

## Troubleshooting

### Tests timeout or hang

- Check if rinetd-uv binary exists and is executable
- Verify no other process is using the test ports
- Try running with `-v` for verbose output
- Check system resource limits (`ulimit -n` for file descriptors)
- For stress tests with 500-1000 pairs, increase file descriptor limit (see DOCUMENTATION.md)

### Valgrind tests fail

- Ensure Valgrind is installed: `valgrind --version`
- Valgrind adds significant overhead; tests may timeout
- Check Valgrind output in test stderr for details

### Port binding errors ("Address already in use")

- Modern 1:1 architecture uses fixed IPs (127.0.0.2, 127.0.0.3) with ports from 20000, one 1000-port slice per xdist
  worker (`test_stress_sighup.py` also uses 127.0.0.5 and 127.0.0.6)
- With more than 45 xdist workers the slices are reused and pair tests can collide; use a smaller `-n`
- On **FreeBSD**, ensure test IPs are configured: `sudo ifconfig lo0 alias 127.0.0.2` and `sudo ifconfig lo0 alias 127.0.0.3`
- On **Linux**, 127.0.0.2 and 127.0.0.3 work automatically
- If you see errors, check for zombie rinetd processes: `pkill -9 rinetd-uv`
- Ensure nothing else is using ports 20000+ on 127.0.0.2 or 127.0.0.3

### Barrier timeouts with large stress tests

- Default barrier timeout is 60 seconds (configurable via `BARRIER_TIMEOUT` in utils.py)
- With 1000 pairs, initialization can take time - timeout may need increase
- Check for system resource exhaustion (file descriptors, memory)

### Log file issues

- Test log files are created in pytest's `tmp_path` (auto-cleaned)
- Check `/tmp/pytest-*` for debug logs if tests fail

## Contributing

When adding new tests:

1. Use appropriate markers (`@pytest.mark.quick`, `@pytest.mark.slow`, `@pytest.mark.expect_rinetd_errors`)
2. For concurrent/parallel tests, use 1:1 architecture via `run_parallel_pairs()`
3. For simple tests, use shared server fixtures from conftest.py
4. Clean up resources in finally blocks
5. Use `SeededRandomStream` for large data verification
6. Add test documentation to this README
7. Ensure tests check rinetd stderr (or mark with `@pytest.mark.expect_rinetd_errors` if errors are expected)
