# rinetd-uv(8) - internet redirection server

## NAME

rinetd-uv - internet redirection server

## SYNOPSIS

```
rinetd-uv [-f] [-d] [-c configuration]
rinetd-uv -t [-c configuration]
rinetd-uv -h
rinetd-uv -v
```

## DESCRIPTION

**rinetd-uv** redirects TCP or UDP connections from one IP address and port to another. **rinetd-uv** is a single-process server which handles any number of connections to the address/port pairs specified in the YAML configuration file `/etc/rinetd-uv.yaml`. Since **rinetd-uv** runs as a single process using nonblocking I/O (via libuv event loop), it is able to redirect a large number of connections without a severe impact on the machine. This makes it practical to run services on machines inside an IP masquerading firewall.

The YAML configuration format (version 2.1.0+) adds support for **load balancing** with multiple backend servers, health checking, and client affinity. See the **Configuration** section for details.

### Libuv

**rinetd-uv** is a modernized implementation of the original rinetd daemon, rewritten to use the libuv event loop library. It keeps the purpose of the original - simple, efficient port forwarding - with a completely rewritten internal architecture and, since 3.0, a YAML configuration format.

## RUN

**rinetd-uv** is typically launched at boot time, using the following syntax:

```
/usr/sbin/rinetd-uv
```

When no `-c` option is provided, **rinetd-uv** searches for configuration files in the following order:

1. `/etc/rinetd-uv.yaml`
2. `/etc/rinetd-uv.yml`

The first file found is used. Use the `-c` option to specify an alternate configuration file. If only a pre-3.0 `/etc/rinetd-uv.conf` exists, **rinetd-uv** exits with a message explaining how to convert it (see **CONFIGURATION**).

### Run with Docker

#### From public registry

 * https://hub.docker.com/r/marcingryszkalis/rinetd-uv

```bash
docker pull marcingryszkalis/rinetd-uv

docker run --rm marcingryszkalis/rinetd-uv:latest --version

docker run \
   --rm \
   --name rinetd-uv \
   --ulimit nofile=65000 \
   --publish 127.0.0.1:8080:8080 \
   --publish 127.0.0.1:53535:53535/udp \
   --volume ./rinetd-uv.yaml:/etc/rinetd-uv.yaml:ro \
   marcingryszkalis/rinetd-uv
```

#### Local build

```bash
docker build --build-arg VERSION=$(cat VERSION) -t rinetd-uv .

docker run --rm rinetd-uv --version

docker run \
    --rm \
    --name rinetd-uv \
    --ulimit nofile=65000 \
    --publish 127.0.0.1:8080:8080 \
    --publish 127.0.0.1:53535:53535/udp \
    --volume ./rinetd-uv.yaml:/etc/rinetd-uv.yaml:ro \
    rinetd-uv
```

### Run without root

**rinetd-uv** does not drop root privileges after binding: a reload (SIGHUP) binds the listeners of the new configuration, which may include ports below 1024, and opens the log file again. Instead of running it as root, start it as a user of its own that holds only the right to bind low ports. The capability stays across reloads, unlike privileges dropped after the first bind.

With systemd, see the example unit `systemd/rinetd-uv.service` provided with the sources: it runs **rinetd-uv** as user `rinetd-uv` with only `CAP_NET_BIND_SERVICE`, checks the configuration with `-t` before a start and a reload, and confines it with systemd's sandboxing options.

The files **rinetd-uv** writes must then be in directories that user can write: `log_file: /var/log/rinetd-uv/rinetd-uv.log`, Unix listeners and `status.file` under `/run/rinetd-uv/` (with `ProtectSystem=strict` any other directory needs `ReadWritePaths=`). With `-f` no PID file is written unless `pid_file` is set; systemd tracks the process itself. Without systemd, `setcap cap_net_bind_service=+ep /usr/sbin/rinetd-uv` gives the binary the same right for whoever runs it. Without low ports no capability is needed.

On FreeBSD, `rinetd_uv_user` in `/etc/rc.conf` runs it as another user (`rc.subr(8)`); binding low ports then needs `mac_portacl(4)` or the `net.inet.ip.portrange.reservedhigh` sysctl, and the PID file the rc script expects, `/var/run/rinetd-uv.pid`, must be writable by that user. The Docker image already runs as `nobody`.

## OPTIONS

**-f**
:   Run **rinetd-uv** in the foreground, without forking to the background. Without **-f** the configuration is loaded first and **rinetd-uv** forks only when it is usable: a configuration error is printed and the command exits with status 1. Errors that show only when listening (an address already in use) are logged by the daemon. The daemon runs in `/`, so relative paths in the configuration (`log_file`, `pid_file`, `status.file`, Unix sockets) are relative to `/` in the background and to the current directory with **-f**; give absolute paths. On a system without `daemon()` (AIX, z/OS) **-f** is required; a service manager puts **rinetd-uv** in the background there.

**-c** *configuration*
:   Specify an alternate configuration file. A relative path is relative to the current directory, also in the background: it is made absolute at startup and reloads read the same file. A symbolic link is followed again at each reload.

**-t**
:   Check the configuration and exit with status 0 if it is usable, 1 if not. The file is loaded exactly as at startup or on a reload - YAML, included files, host name resolution, access rules - but nothing is bound and no PID or log file is written. Run it before sending SIGHUP to learn whether the reload will be accepted. It cannot tell whether the listen addresses are free.

**-d**
:   Enable debug logging. Shows detailed information about DNS refresh operations, connection failures triggering re-resolution, and other internal operations.

**-v**
:   Display the version number and exit.

**-h**
:   Produce a short help message and exit.

## CONFIGURATION

The configuration is a YAML file (`.yaml` / `.yml`) with an optional `global` section (settings and global access rules), a `rules` list (forwarding rules) and an optional `include` list (more files with rules, see **Include**).

Values have length limits: keys 64 bytes, rule and backend names 256, host names 255, ports 32, file names (`log_file`, `pid_file`, `status.file`) 4096, Unix socket paths see **Unix Domain Sockets**. A longer value is a configuration error; it is never shortened.

**Migrating from versions before 3.0.** The line-based format of the original **rinetd** (`/etc/rinetd-uv.conf`) is no longer supported: **rinetd-uv** refuses to start with a `.conf` file and names the conversion tool. Convert the file with:

```bash
python3 tools/conf2yaml.py /etc/rinetd-uv.conf > /etc/rinetd-uv.yaml
```

The converter expands `include` directives into the output, keeps the old behaviour of multi-IP host names (`dns_multi_ip_expand: false` unless the file enabled it) and stops with an error, listing file and line, for every line it cannot convert. Review the result before use: allow/deny patterns with the `*` and `?` wildcards, which 3.0 no longer accepts, are copied as they are and must be rewritten as CIDR prefixes (**rinetd-uv** prints the replacement, see **Access Rules**).

### Forwarding Rules

Forwarding rules define how **rinetd-uv** redirects connections from one address/port to another. Each rule specifies a listening (bind) address and a destination (connect) address.

Both IP addresses and hostnames are accepted, including IPv6. Service names (as defined in `/etc/services`) can be used instead of port numbers.

Each forwarding rule is an entry in the `rules` list with a unique `name`, a `bind` address, and a `connect` destination:

```yaml
rules:
  - name: web-forward
    bind: "192.0.2.1:80/tcp"
    connect: "10.1.1.2:80"
```

This redirects all connections to port 80 of the "real" IP address 192.0.2.1, which could be a virtual interface, through **rinetd-uv** to port 80 of the address 10.1.1.2, which would typically be a machine on the inside of a firewall which has no direct routing to the outside world.

Although responding on individual interfaces rather than on all interfaces is one of **rinetd-uv**'s primary features, sometimes it is preferable to respond on all IP addresses that belong to the server. In this situation, the special address `0.0.0.0` (or `[::]` for IPv6) can be used, as in `bind: "0.0.0.0:23/tcp"`.

The `bind` field can be a single address or a list (for fan-in from multiple listeners):

```yaml
rules:
  - name: web-multi
    bind:
      - "0.0.0.0:80/tcp"
      - "0.0.0.0:443/tcp"
      - "[::]:80/tcp"
    connect: "10.1.1.2:80"
```

The `connect` field can be a single destination string or a list of backends (for load balancing):

```yaml
rules:
  - name: web-cluster
    connect:
      - dest: "web1.example.com:8080"
        weight: 2
      - dest: "web2.example.com:8080"
        weight: 1
```

See the **Load Balancing** section for details on multi-backend configuration.

#### Protocol Specification

Ports default to TCP. To specify the protocol, append `/udp` or `/tcp` to the port number:

```yaml
rules:
  - name: dns-forward
    bind: "0.0.0.0:53/udp"
    connect: "8.8.8.8:53/udp"
```

**Note:** Mixed-mode forwarding (TCP to UDP or UDP to TCP) is not supported.

#### Unix Domain Sockets

**rinetd-uv** supports Unix domain sockets (also known as Unix sockets or local sockets), allowing forwarding between TCP and Unix sockets in any combination:

- **TCP to Unix socket** - Expose a Unix socket service over TCP (e.g. Docker socket proxy)
- **Unix socket to TCP** - Accept connections on a Unix socket and forward to TCP backend
- **Unix to Unix** - Forward between Unix sockets

Unix socket addresses use the `unix:` prefix followed by the socket path:

```
unix:/path/to/socket    # Filesystem socket (absolute path required)
unix:@name              # Abstract namespace socket (Linux only)
```

No port number is required for Unix socket addresses.

```yaml
rules:
  - name: docker-proxy
    bind: "0.0.0.0:2375/tcp"
    connect: "unix:/var/run/docker.sock"

  - name: unix-to-tcp
    bind: "unix:/var/run/myapp.sock"
    connect: "192.168.1.100:8080/tcp"
    mode: "0660"
```

**Access control for Unix sockets:**

- For **filesystem sockets**, access is controlled by filesystem permissions on the socket file
- For **TCP endpoints**, the standard allow and deny rules apply
- IP-based access control does not apply to incoming Unix socket connections (access rules in such case will be ignored)
- For **abstract sockets** (Linux), any process in the same network namespace can connect

**Security considerations:**

1. **Filesystem permissions**: Without `mode` the socket file gets `0777` less the umask **rinetd-uv** was started with (from the shell, init script or service manager; it is not changed when going to the background). Connecting needs write permission, so the common umask `022` lets only the owner connect, while a umask of `002` or `0` lets the group or everybody connect. Use `mode: "0660"` to set the permissions regardless of the umask, and restrict the directory the socket is in as well.
2. **Abstract sockets**: Accessible by any process in the same network namespace - use with caution. The `mode` option has no effect on abstract sockets; a rule that sets it for an abstract listener (or for a TCP/UDP listener) is accepted with a warning.
3. **Socket cleanup**: A socket file left at the path (e.g. by an instance that crashed) is removed before bind; anything else there - a regular file, a directory, a symlink - is never removed, and the rule fails to start. On shutdown or reload the socket is removed if **rinetd-uv** created it (not after a failed bind, when the path may belong to another program).

**Limitations:**

- Maximum socket path length is one byte less than the system's `sun_path` (Linux: 107 bytes, BSD and macOS: 103, other systems less or more); an abstract name may be one byte longer (107 bytes after `@` on Linux). A longer path is a configuration error - it is never shortened, which would bind or connect to a different socket
- Unix sockets only support stream mode (SOCK_STREAM); datagram mode (SOCK_DGRAM) or SCTP (SOCK_SEQPACKET) is not supported
- UDP forwarding cannot use Unix sockets
- Abstract namespace sockets are Linux-specific; elsewhere a `unix:@` address is a configuration error
- Windows named pipes support is not tested although underlying libuv declares they are covered, report a bug in case you need it.

#### Per-Rule Options

Per-rule options modify the behavior of individual forwarding rules.

Options are rule-level keys or per-backend keys (in the `connect` list).

##### Flow Control Limit

`max_pending_buffers` can be set per rule; it overrides the global value for the rule's connections (see [Flow Control](#flow-control)).

##### UDP Timeout

Since UDP is a connectionless protocol, a timeout is necessary or forwarding connections may accumulate with time and exhaust resources. By default, if no data is sent or received on a UDP connection for 10 seconds, the other connection is closed.

```yaml
rules:
  - name: dns-forward
    bind: "0.0.0.0:8000/udp"
    connect: "10.1.1.2:53/udp"
    timeout: 3600
```

**Note:** rinetd-uv limits UDP connections to 5000 concurrent outgoing connections per forwarding rule (configurable via `max_udp_connections`) to prevent file descriptor exhaustion. When this limit is reached, the oldest (least recently used) connection is automatically closed to make room for new connections.

Each UDP connection uses its own socket, connected to the selected backend: only datagrams coming from the backend's address and port are forwarded to the client, anything else sent to that socket is dropped. A backend that answers from a different address or port than the one it was sent to (for example a TFTP server, which replies from a new port, or a multi-homed host replying from another address) therefore cannot be used through **rinetd-uv**. When DNS refresh changes the backend's address, the socket follows it. If the backend reports an error (for example ICMP port unreachable while it is down), it is logged once per connection and the connection stays open, so it continues once the backend is back.

##### Source Address

A forwarding rule option allows binding to a specific local address when sending data to the other end.

```yaml
rules:
  - name: web-forward
    bind: "192.168.1.1:80/tcp"
    connect:
      - dest: "10.1.1.127:80"
        src: 10.1.1.2
```

Assuming the local host has two IP addresses, 10.1.1.1 and 10.1.1.2, this rule ensures that forwarded packets are sent using source address 10.1.1.2.

##### TCP Keepalive

TCP keepalive is enabled by default for all TCP connections to detect dead connections. To disable it for a specific forwarding rule:

```yaml
rules:
  - name: web-forward
    bind: "192.168.1.1:80/tcp"
    connect: "10.1.1.127:80/tcp"
    keepalive: false
```

When enabled, keepalive probes are sent after 60 seconds of inactivity.

##### Backend Connect Timeout

By default, TCP backend connections rely on the OS timeout (typically 75-127 seconds on Linux). The `connect_timeout` option sets an application-level timeout for backend TCP connect attempts, allowing faster failure detection.

This applies to TCP backend connections only. Unix domain socket connections are instantaneous and do not use the timer.

A value of 0 (the default) means no application timeout — the OS default is used. Recommended values: 5-30 seconds for most deployments.

The timeout can be set globally and overridden per-rule:

```yaml
global:
  connect_timeout: 10

rules:
  - name: web-forward
    bind: "0.0.0.0:8080/tcp"
    connect: "10.1.1.127:80/tcp"
    connect_timeout: 5
```

##### DNS Refresh

For forwarding rules with backend hostnames (not IP addresses), **rinetd-uv** can automatically re-resolve DNS hostnames at configurable intervals. This ensures that if a backend's IP address changes, new connections will use the updated address.

The global default is set via `dns_refresh` (see **Global Options**). Per-rule overrides:

Per backend, or per rule as the default for its backends:
```yaml
rules:
  - name: web-forward
    bind: "0.0.0.0:8080/tcp"
    dns_refresh: 120              # default for the backends of this rule
    connect:
      - dest: "backend.example.com:80"
        dns_refresh: 300          # this backend: overrides the rule value
      - dest: "backup.example.com:80"   # uses the rule value (120)
```

In YAML the interval of a backend is its own `dns_refresh`, else the rule's `dns_refresh`, else the global one. Setting `dns-refresh=0` / `dns_refresh: 0` disables DNS refresh (periodic and failure-triggered) for that rule/backend.

**Behavior:**

- **Hostname detection:** DNS refresh is only enabled for backend (target) hostnames. Rules with IP addresses (IPv4 or IPv6) automatically skip DNS refresh.
- **Existing connections:** Continue using the old IP address until they close naturally.
- **New connections:** Immediately use the newly resolved IP address.
- **Failure-triggered refresh:** After 3 consecutive connection failures to a backend (YAML: when a backend reaches its `health_threshold`), DNS is re-resolved immediately (regardless of the timer interval).
- **Failed lookups:** If re-resolution fails, the current address is kept.
- **SIGHUP compatibility:** Sending SIGHUP still forces immediate re-resolution of all hostnames (existing behavior preserved). A reload does not wait for a refresh in progress (its late result is discarded); shutdown waits for it to finish, at most the resolver timeout.
- **Multiple IPs:** In case DNS returns multiple addresses for given hostname - the first one will be used; with random order in returned set you may get frequent changes of IP assigned to given rule. See also: **DNS Multi-IP Automatic Load Balancing** in the **Global Options** section.

##### Unix Socket Mode

Set explicit file permissions for Unix domain socket files:

```yaml
rules:
  - name: restricted-proxy
    bind: "unix:/var/run/restricted.sock"
    connect: "192.168.1.100:8080/tcp"
    mode: "0660"
```

`mode` is octal (up to `07777`) and applies to the socket files of the rule's Unix listeners. Without it the umask decides, see **Access control for Unix sockets**. `mode: "0"` is applied as given: a socket nobody but root can connect to, which is warned about. It is ignored, with a warning, for abstract sockets and for TCP/UDP listeners of the same rule.

### Access Rules

Configuration files can contain allow and deny rules to control which clients can connect. Patterns are compiled when the configuration is loaded and matched against the client's IP address. An invalid pattern is a configuration error: **rinetd-uv** refuses to start (or keeps the current configuration on reload) instead of running with a rule that can never match.

**Important:** Host names are **NOT** permitted in allow and deny rules.

#### Pattern Syntax

A pattern is a single IP address or a CIDR prefix:

| Pattern | Matches |
|---------|---------|
| `192.168.1.100`, `2001:db8::1`, `[2001:db8::1]` | exactly this address; any valid IPv6 spelling works (`0:0:0:0:0:0:0:1` is `::1`, hex digits in either case) |
| `10.0.0.0/8`, `2001:db8::/32` | every address in the prefix |
| `0.0.0.0/0`, `::/0` | every IPv4 client, every IPv6 client |

An IPv4 pattern never matches an IPv6 client and vice versa; to cover both families, list one prefix of each.

The following are rejected when the configuration is loaded:

- host names, zone/scope identifiers (`fe80::1%eth0`), invalid addresses (`1.2.3`, `010.0.0.1`) and invalid prefix lengths (`10.0.0.0/33`)
- a prefix whose address has host bits set (`10.1.2.3/8`): it is most likely a typo, and quietly widening it to `10.0.0.0/8` would grant far more than written
- wildcards (`*`, `?`), see below

**Wildcards are no longer supported.** Versions before 3.0 accepted `*` and `?` and matched them against the address as text. Such patterns were easy to misread (`192.168.2.1?` never matched `192.168.2.1`, `1*.2.*` matched `192.168.2.1`), did not work for IPv4 clients of IPv6 listeners or for IPv6 addresses written differently, and have no equivalent in other access-control tools. A configuration that still uses them does not load; the error message gives the CIDR equivalent where there is one:

| Old pattern | Replacement |
|-------------|-------------|
| `*` | `0.0.0.0/0` and `::/0` (in a whitelist usually not needed at all, see below) |
| `10.*` | `10.0.0.0/8` |
| `192.168.*`, `192.168.*.*` | `192.168.0.0/16` |
| `192.168.2.*` | `192.168.2.0/24` |
| `fe80:*` | `fe80::/16` (or the link-local prefix `fe80::/10`) |
| `192.168.2.1?` | `192.168.2.10`-`19` is not a single prefix: `192.168.2.10/31`, `192.168.2.12/30`, `192.168.2.16/30` |

**IPv4 clients of IPv6 listeners.** A listener bound to `::` normally also accepts IPv4 connections (dual-stack), and the system reports such clients as IPv4-mapped addresses (`::ffff:192.0.2.1`). They are matched as the IPv4 client they are, so a deny rule for `192.0.2.0/24` applies on a `::` listener too, while IPv6 patterns such as `::/0` do not cover them. A pattern written as an IPv4-mapped address (`::ffff:192.0.2.1`, `::ffff:192.0.2.0/120`) is the same as its IPv4 form.

#### Global and Per-Rule Rules

Access control can be **global** (under `global.access`) or **per-rule** (under `rules[].access`).

**Global access rules** apply to all forwarding rules:

```yaml
global:
  access:
    allow:
      - "192.168.0.0/16"
      - "10.0.0.0/24"
    deny:
      - "192.168.1.100"
```

- If at least one global allow rule exists, connections not matching any global allow rule are rejected.
- If a connection matches any global deny rule, it is rejected.

**Per-rule access control** applies only to a specific rule:

```yaml
rules:
  - name: web-forward
    bind: "0.0.0.0:80/tcp"
    connect: "192.168.1.10:8080/tcp"
    access:
      allow:
        - "192.168.0.0/16"
        - "10.0.0.0/24"
        - "2001:db8::/32"
      deny:
        - "192.168.1.100"
```

- The same logic applies: if allow rules exist for a rule, connections must match at least one.
- Allow and deny lists are checked independently: a client is rejected if it matches any deny rule, even if it also matches an allow rule. A whitelist therefore needs only allow rules; adding a catch-all deny of `0.0.0.0/0` would reject every IPv4 client, including the allowed ones (and is refused, see below).

Rules are evaluated in order: global allow rules first, then global deny, then per-rule allow, then per-rule deny.

`allow` and `deny` take a list or a single pattern (`deny: "192.168.1.100"`). Because a mistake in this part of the configuration could silently remove a restriction, the YAML structure is validated strictly; each of the following is a configuration error reported with its line number:

- an unknown key inside `access` (only `allow` and `deny` are valid)
- `access`, `load_balancing` or `status` given as anything other than a mapping (an empty value is allowed)
- any unknown key whose value is a mapping or a list (for example a misspelled `acess:` block)
- a list or mapping where a single value is expected, and vice versa
- YAML aliases (`*name`)

Unknown keys with a single value (for example `future_option: 5`) only produce a warning.

#### Rule Checks

Deny rules always take precedence over allow rules, regardless of their order, and a client must pass both the global and the per-rule checks. This is the model of Apache 2.4 `<RequireAll>` with `Require not ip` and of AWS IAM ("an explicit deny wins"), not the first-match-wins order of nginx or iptables. Writing rules with first-match habits - an allow list followed by a catch-all deny - would lock everyone out, so the access rules are analysed when the configuration is loaded.

It is a **configuration error** if a scope (the global rules, or the rules of one forwarding rule) has allow rules but none of them can ever admit a client, because each is covered by deny rules (of the same scope or global, also several denies together) or lies outside the global allow rules:

```yaml
rules:
  - name: ssh
    bind: "0.0.0.0:22/tcp"
    connect: "192.168.1.20:22"
    access:
      allow: ["10.0.0.0/24"]
      deny: ["0.0.0.0/0"]     # error: no client can connect (deny always wins)
```

A forwarding rule with deny rules only (for example `deny: ["0.0.0.0/0", "::/0"]`) is accepted: that is an explicit way to disable it.

A **warning** is logged for a single rule that cannot change any decision:

- an allow rule covered by deny rules or outside the global allow rules, while other allow rules of the scope still work (for example an allow of `::1` next to a deny of `::/0`)
- an allow or deny rule already covered by another rule of the same type in the same scope (including duplicates), or a per-rule deny covered by a global deny
- a deny rule that matches no client admitted by the allow rules of its scope and the global allow rules (for example `allow 10.0.0.0/8` with `deny 192.168.1.1`)

Note that IPv4 and IPv6 are separate: if the global allow rules contain only IPv4 prefixes, no IPv6 client can connect to any forwarding rule, and a per-rule IPv6 allow rule is reported as useless.

### Global Options

Global options configure server-wide behavior. All settings are optional and have sensible defaults.

| Name | Default | Description |
|------|---------|-------------|
| `log_file` | (none) | Path to log file (must not be a symbolic link) |
| `log_common` | false | Use Apache-style common log format |
| `pid_file` | /var/run/rinetd-uv.pid | Path to PID file (must not be a symbolic link; locked while running, each instance needs its own) |
| `buffer_size` | 65536 | I/O buffer size in bytes (1024-1048576) |
| `dns_refresh` | 600 | Default DNS refresh interval in seconds (0 = disabled) |
| `dns_multi_ip_expand` | true | Expand backends when DNS returns multiple IPs |
| `dns_multi_ip_proto` | ipv4 | Protocol filter for DNS expansion: `ipv4`, `ipv6`, or `any` |
| `connect_timeout` | 0 | Backend TCP connect timeout in seconds (0 = OS default, max 86400) |
| `max_pending_buffers` | 16 | Buffers waiting to be sent to one side of a connection before reading from the other side stops (0 = no limit, max 1048576), see [Flow Control](#flow-control) |
| `max_memory` | 0 | Data waiting to be sent, all connections together, in bytes; `K`, `M`, `G`, `T` suffixes allowed (0 = no limit), see [Flow Control](#flow-control) |
| `pool_min_free` | 64 | Minimum pooled buffers (0-10000) |
| `pool_max_free` | 1024 | Maximum pooled buffers (1-100000) |
| `pool_trim_delay` | 60000 | Pool trim delay in milliseconds (100-300000) |
| `listen_backlog` | 128 | TCP listen backlog (1-65535) |
| `max_udp_connections` | 5000 | Max UDP connections per rule (1-1000000) |
| `status.enabled` | false | Enable status file writing |
| `status.file` | (none) | Path to status file |
| `status.interval` | 30 | Status file write interval in seconds |
| `status.format` | json | Status file format: `json` or `text` |
| `status.mode` | 0640 | Status file permissions, octal (0-0777); applied exactly, the umask does not change it |
| `stats_log_interval` | 60 | Log summary interval in seconds (0 = disabled) |

#### Buffer Size

The buffer size used for I/O operations can be configured globally. This affects memory usage and performance characteristics.

A UDP datagram is read into one buffer, so `buffer_size` is also the longest datagram **rinetd-uv** forwards. A longer one is dropped - forwarded cut short, the receiver would take the part that fit for the whole message. Drops are counted (`udp_oversized` in the status file) and logged as a warning, at most once a minute with the number dropped in between. At load, a `buffer_size` below 65527 bytes (the largest UDP datagram) with UDP rules is noted in the log. Note that on FreeBSD it is required to set sysctl `net.inet.udp.maxdgram=65535` because default value is 9216 on modern versions.

**Recommendations:**
- **DNS proxy (small packets):** `buffer_size: 4096` - Reduces memory usage (standard DNS packets are limited to 512 bytes but EDNS0 extension allows up to 4KB; a longer datagram is dropped, see above)
- **HTTP proxy (medium packets):** `buffer_size: 32768` - Balanced performance
- **High throughput:** `buffer_size: 131072` - Maximum performance (if memory allows)
- **Memory-constrained systems:** `buffer_size: 4096` - Minimum practical size

The buffer size multiplied by the number of concurrent connections determines total memory usage. For example, with 1000 concurrent connections:
- `buffer_size: 4096`: ~4 MB memory
- `buffer_size: 65536`: ~64 MB memory

A connection whose receiver is slower than its sender holds more: up to `max_pending_buffers` buffers per direction (see [Flow Control](#flow-control)).

Small buffers cost bulk TCP transfers some throughput, as every read and write moves less data: on a 1500-byte MTU network roughly 1100 MiB/s with 64 KB, 550 MiB/s with 16 KB and 170 MiB/s with 4 KB on a fast machine. Socket buffers do not shrink below the size the default `buffer_size` gives (see [Max network buffer size](#max-network-buffer-size)), so a small `buffer_size` does not stall transfers over loopback or jumbo frames; the kernel memory of a connection's sockets does not shrink with it either.

#### Buffer Pool

**rinetd-uv** uses a dynamic buffer pool to reduce memory allocation overhead. The pool maintains pre-allocated buffers and lazily trims excess memory after burst traffic subsides.

**Memory behavior:**
- When traffic starts, buffers are allocated from the pool (or via `malloc()` if the pool is empty)
- When traffic ends, buffers are returned to the pool up to `pool_max_free`
- If the pool remains oversized for `pool_trim_delay` milliseconds, excess buffers are freed
- Pool warming pre-allocates `pool_min_free` buffers at startup for consistent initial performance

**Recommendations:**
- **Low traffic servers:** `pool_min_free: 16` `pool_max_free: 128` - Reduces idle memory usage
- **Burst traffic servers:** `pool_min_free: 64` `pool_max_free: 2048` - Handles bursts without thrashing
- **High traffic servers:** `pool_min_free: 256` `pool_max_free: 4096` - Pre-allocated capacity for sustained load
- **Memory-constrained:** `pool_max_free: 64` `pool_trim_delay: 10000` - Aggressive memory reclamation

#### Flow Control

Every chunk read from one side of a TCP or Unix connection is queued to be written to the other side. When the receiving side is slower than the sending side - a client on a slow link downloading from a fast backend, or a peer that does not read at all - the queue grows. **rinetd-uv** therefore stops reading from the sending side while `max_pending_buffers` buffers wait for the receiving side, and starts reading again once half of them have been sent. The data then waits in the kernel socket buffers, and TCP slows the sender down, as it would on a direct connection.

This does not slow transfers down: reading stops only when data is already waiting for the receiver, and while the queue drains the kernel socket buffers keep both links busy.

- `max_pending_buffers` (default 16, i.e. 1 MiB with the default `buffer_size`) counts buffers, not bytes: every read takes a whole buffer of `buffer_size` bytes, however few bytes arrived, so the memory a connection holds is at most about 2 x `max_pending_buffers` x `buffer_size` (both directions). It can be set globally and per rule; a rule's value wins.
- `max_pending_buffers: 0` turns flow control off: data for a slow receiver is buffered without limit (the behaviour before 3.0). Unless `max_memory` is set, this is warned about at startup and reload.
- `max_memory` (default 0 = no limit) caps the data waiting to be sent for all connections together. When it is exceeded, the connection holding the most such data is closed (logged as a warning and with the result `done-memory-limit` in the connection log), until the total is within the limit again. It is a safety net for many slow connections or for `max_pending_buffers: 0`; it counts the forwarding buffers only, not the rest of the process memory or the kernel socket buffers. A `max_memory` smaller than one connection may hold (2 x `max_pending_buffers` x `buffer_size`) is warned about.

```yaml
global:
  max_pending_buffers: 16     # 1 MiB per direction with 64 KiB buffers
  max_memory: 512M            # close the largest connection above 512 MiB in total

rules:
  - name: bulk
    bind: "0.0.0.0:9000/tcp"
    connect: "10.1.1.5:9000/tcp"
    max_pending_buffers: 64   # absorbs longer bursts of a fast backend
```

UDP is not covered: a datagram is sent when it arrives, and only when the kernel cannot take it at once does it wait in a send queue, which these settings do not limit.

The status file and the log summary show the data waiting to be sent, the number of sockets currently not read because of flow control, how often reading was stopped and how many connections `max_memory` closed (see [Status Reporting](#status-reporting)).

#### DNS Configuration

The global DNS refresh interval sets the default for all forwarding rules with backend hostnames. It can be overridden per-rule (see **Per-Rule Options > DNS Refresh**).

##### DNS Multi-IP Automatic Load Balancing

The `dns_multi_ip_expand` option enables automatic backend creation when a DNS name resolves to multiple IP addresses. When enabled (the default), rinetd creates separate backend entries for each IP address, allowing automatic load balancing without explicit configuration.

Configurations converted from the pre-3.0 format with `tools/conf2yaml.py` get `dns_multi_ip_expand: false` unless the old file enabled it, because the old format never expanded names.

```yaml
global:
  dns_multi_ip_expand: true
  dns_refresh: 300

rules:
  - name: web-cluster
    bind: "0.0.0.0:8080/tcp"
    connect:
      - dest: "web.example.com:80"
    load_balancing:
      algorithm: roundrobin
```

**Protocol filtering** (`dns_multi_ip_proto`) controls which IP address types are used for expansion:
- **`ipv4`** (default): Only use IPv4 addresses, skip IPv6
- **`ipv6`**: Only use IPv6 addresses, skip IPv4
- **`any`**: Use all addresses (both IPv4 and IPv6)

This is useful when your network doesn't support IPv6 routing or you want to explicitly control the protocol used.

While `dns_multi_ip_expand` is enabled, the filter applies to every backend host name, also when only one address passes it (that address is used) and on every DNS refresh. A host name without any address of the selected family is a configuration error, so with the default `ipv4` an IPv6-only name needs `dns_multi_ip_proto: ipv6` or `any`. Literal IP addresses are never filtered. With `dns_multi_ip_expand: false` the filter is not used and the first resolved address of either family is taken.

**Behavior:**

When a backend's DNS name resolves to multiple IPs:
- If `dns_multi_ip_expand` is enabled: rinetd creates separate backends named `hostname[0]`, `hostname[1]`, etc., each pointing to one IP address (filtered by protocol)
- If enabled but only one address passes the filter: that address is used, as a single backend
- If disabled: only the first resolved IP (of either family) is used

**Dynamic updates (YAML):** When DNS refresh occurs and the resolved IPs change:
- IPs no longer in DNS are removed: their backend gets no new connections, existing connections drain (the status file shows it with `"dns_removed": true`). Unlike an unhealthy backend, a removed one is never used as a fail-open fallback.
- New IPs take over a removed backend that has no connections left, or are added as new backends (up to 100 backends per rule)
- An answer without any address passing the protocol filter (or a failed lookup) keeps the current backends
- Changes are logged with `[INFO]` messages
- Whether a name is expanded is decided when the configuration is loaded: a name that resolved to a single address stays a single backend (following the first address) until the next reload

**Example log output:**
```
[INFO] DNS for web.example.com resolved to 4 IPs (2 after IPv4 filter), expanding to separate backends
[INFO]   Created implicit backend web.example.com[0] -> 10.0.0.1
[INFO]   Created implicit backend web.example.com[1] -> 10.0.0.2
[INFO] DNS refresh: removing implicit backend web.example.com[1] - IP 10.0.0.2 no longer in DNS
[INFO] DNS refresh: implicit backend web.example.com[1] now points to new IP 10.0.0.3
[INFO] DNS refresh: adding implicit backend web.example.com[2] -> 10.0.0.4
```

#### Listen Backlog

The TCP/Unix socket listen backlog determines how many pending connections can queue before the OS starts rejecting new ones. Higher values are useful for servers that handle connection bursts. Lower values are appropriate for low-traffic or resource-constrained environments.

#### Maximum UDP Connections

The maximum number of concurrent UDP connections (backend sockets) per forwarding rule. When this limit is reached, the oldest (least recently used) connection is automatically evicted. Each UDP connection uses a file descriptor, so ensure your system's `ulimit -n` is set high enough to accommodate the configured limit multiplied by the number of UDP forwarding rules.

#### Logging

**rinetd-uv** is able to produce a log file in either of two formats: tab-delimited and web server-style "common log format".

By default, **rinetd-uv** does not produce a log file. To activate logging, set the `log_file` option. The file is opened for appending and created if missing; a symbolic link is refused (whoever can write the directory could otherwise point it at any file, which **rinetd-uv**, usually running as root, would append to), so give the real path. By default, **rinetd-uv** logs in a simple tab-delimited format containing the following information:

- Date and time
- Client address
- Listening host
- Listening port
- Forwarded-to host
- Forwarded-to port
- Bytes received from client
- Bytes sent to client
- Result message

The result message of a closed connection is `done-local-closed` (the backend closed first), `done-remote-closed` (the client closed first) or `done-memory-limit` (closed because `max_memory` was exceeded, see [Flow Control](#flow-control)).

A connection refused by the access rules never reaches a backend, so its entry names the forwarding rule instead: the forwarded-to host is the rule `name` and the port is `0`. In that field whitespace, control and non-ASCII characters, `/`, `"` and `\` are replaced with `_`, so a rule name cannot break the log format.

To activate web server-style "common log format" logging, enable `log_common`.

#### Status Reporting

**rinetd-uv** can periodically write a status file containing runtime statistics, useful for monitoring and debugging.

```yaml
global:
  status:
    enabled: true
    file: /var/log/rinetd-uv_status.json
    interval: 30
    format: json
    mode: "0640"
  stats_log_interval: 60
```

The file is written to a temporary file in the same directory and renamed over the old one, so a reader never sees a partial file; a symlink at `status.file` is replaced, not followed. A failed write (e.g. a full disk) is logged and leaves the previous file in place. The directory should not be writable by other users: they could replace the temporary file before the rename.

##### JSON Output Format

The JSON status file includes:

```json
{
  "timestamp": "2026-02-02T12:00:00Z",
  "version": "2.1.0",
  "uptime_seconds": 3600,
  "config_reloads": 2,
  "stats_since_reload": "2026-02-02T11:30:00Z",
  "connections": {
    "active": 150,
    "active_tcp": 120,
    "active_udp": 25,
    "active_unix": 5,
    "total": 50000,
    "total_tcp": 45000,
    "total_udp": 4500,
    "total_unix": 500
  },
  "traffic": {
    "bytes_in": 1073741824,
    "bytes_out": 2147483648
  },
  "errors": {
    "accept": 0,
    "connect": 15,
    "denied": 100,
    "udp_oversized": 0
  },
  "buffer_pool": {
    "buffer_size": 65536,
    "free": 128,
    "allocs_from_pool": 50000,
    "allocs_from_malloc": 100
  },
  "flow_control": {
    "max_pending_buffers": 16,
    "max_memory": 536870912,
    "pending_bytes": 1048576,
    "pending_bytes_peak": 8388608,
    "paused_streams": 1,
    "pauses": 420,
    "memory_limit_closed": 0
  },
  "servers": 5,
  "rules": [
    {
      "name": "web-cluster",
      "algorithm": "roundrobin",
      "connections_active": 50,
      "connections_total": 10000,
      "bytes_in": 536870912,
      "bytes_out": 1073741824,
      "backends": [
        {
          "name": "web-cluster-backend-1",
          "healthy": true,
          "connections_active": 25,
          "connections_total": 5000,
          "bytes_in": 268435456,
          "bytes_out": 536870912
        }
      ]
    }
  ]
}
```

The per-protocol counters (`active_tcp`, `total_unix`, ...) count a connection under the protocol of the listener the client came in on: a TCP client forwarded to a Unix socket counts as TCP. Per-backend numbers are in `rules`.

##### Text Output Format

The text format provides a human-readable summary:

```
rinetd-uv Status Report
Updated: 2026-02-02 12:00:00
Version: 2.1.0
Uptime: 1:00:00
Config reloads: 2

CONNECTIONS
Active: 150 (TCP: 120, UDP: 25, Unix: 5)
Total: 50000 (TCP: 45000, UDP: 4500, Unix: 500)

TRAFFIC
Bytes in: 1.0G
Bytes out: 2.0G

ERRORS
Accept: 0
Connect: 15
Denied: 100
UDP oversized (dropped): 0

BUFFER POOL
Buffer size: 65536
Free buffers: 128

FLOW CONTROL
Pending: 1.0M (peak 8.0M)
Paused streams: 1 (pauses: 420)
Closed by max_memory: 0

SERVERS
Count: 5

RULES
  web-cluster (roundrobin):
    Active: 50, Total: 10000, Traffic: 512.0M/1.0G
    Backends:
      web-cluster-backend-1: healthy, active=25, total=5000
```

##### Log Summary Format

The periodic log summary outputs a single line with key metrics:

```
STATS: uptime=3600s conns=150/50000 tcp=120/45000 udp=25/4500 unix=5/500 traffic=1.0G/2.0G errors=0/15/100
```

Format: `conns=active/total`, `traffic=in/out`, `errors=accept/connect/denied`

`errors.udp_oversized` counts UDP datagrams dropped because they were longer than `buffer_size` (see [Buffer Size](#buffer-size)).

The `flow_control` values in the status file: `pending_bytes` is the data waiting to be sent (allocated buffer size, all connections), `pending_bytes_peak` its highest value since start, `paused_streams` the sockets not read now because the other side is behind, `pauses` how often that happened, `memory_limit_closed` the connections closed by `max_memory`; `max_pending_buffers` and `max_memory` are the global settings.

##### Security Considerations

The status output intentionally omits sensitive information:
- **No IP addresses or hostnames** are exposed in the status file
- Backend servers are identified by their **name** field only
- For YAML rules, backend names are auto-generated as `{rule-name}-backend-{N}` if not explicitly set
- The file is readable by its owner and group only (`status.mode`, default `0640`): rule and backend names, connection counts and traffic still describe the setup

### Load Balancing (YAML only)

When a YAML rule has multiple backends, load balancing is automatically enabled. Configure the algorithm and behavior with the `load_balancing` section:

```yaml
rules:
  - name: web-cluster
    bind: "0.0.0.0:80/tcp"
    connect:
      - dest: "web1.internal:8080"
        weight: 2
      - dest: "web2.internal:8080"
        weight: 1
    load_balancing:
      algorithm: roundrobin
      health_threshold: 3
      recovery_timeout: 30
      affinity_ttl: 300
      affinity_max_entries: 10000
```

#### Algorithms

| Algorithm | Description |
|-----------|-------------|
| `roundrobin` | Distributes connections evenly in circular order. With weights, uses smooth weighted round-robin for proportional distribution. |
| `leastconn` | Sends to backend with fewest active connections. Good for varying request durations. |
| `random` | Random selection. Simple and effective for uniform loads. |
| `iphash` | Consistent routing based on client IP hash. Same client always goes to same backend (unless unhealthy). |

**Default:** `roundrobin`

#### Weighted Distribution

Weights control the proportion of traffic each backend receives:

```yaml
connect:
  - dest: "web1.example.com:8080"
    weight: 3    # Receives 3/6 = 50% of traffic

  - dest: "web2.example.com:8080"
    weight: 2    # Receives 2/6 = 33% of traffic

  - dest: "web3.example.com:8080"
    weight: 1    # Receives 1/6 = 17% of traffic
```

Weights are respected by `roundrobin` and `random` algorithms. The `leastconn` algorithm considers weights as a tiebreaker.

#### Health Checking

**rinetd-uv** performs passive health checking based on connection success/failure:

1. **Connection succeeds:** Backend marked healthy, failure counter reset
2. **Connection fails:** Failure counter incremented
3. **Threshold reached:** Backend marked unhealthy after `health_threshold` consecutive failures (default: 3, range: 1-100)
4. **Recovery:** After `recovery_timeout` seconds (default: 30, range: 1-86400), unhealthy backend becomes eligible for retry
5. **All unhealthy:** If all backends are unhealthy, traffic is distributed anyway (fail-open)

**Note:** DNS is automatically re-resolved when a backend reaches the failure threshold.

#### Client Affinity (Session Persistence)

Client affinity ensures the same client IP is routed to the same backend within a time window:

```yaml
load_balancing:
  affinity_ttl: 300            # 5 minutes
  affinity_max_entries: 10000  # Maximum tracked clients
```

- **TTL:** Time-to-live in seconds. Each connection refreshes the timer. (Default: 0 = disabled, max: 2592000)
- **Max entries:** When full, least-recently-used entries are evicted. (Default: 10000, range: 100-10000000)
- **Health-aware:** If the affinity target is unhealthy, a new backend is selected.

#### Per-Backend Options

Each backend in a YAML `connect` list supports these options:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `dest` | string | (required) | Destination address in `host:port/proto` or `unix:path` format |
| `name` | string | auto-generated | Backend name for status/logs |
| `weight` | integer | 1 | Weight for weighted algorithms (1-100) |
| `dns_refresh` | integer | rule's `dns_refresh`, else global | DNS refresh interval in seconds (0 = disabled) |
| `src` | string | (none) | Source address for outgoing connections |

### Include

The main configuration file can pull forwarding rules from other files with a top-level `include` key. This allows splitting a large configuration, or letting packages and tools drop rule files into a directory.

```yaml
global:
  log_file: /var/log/rinetd-uv.log
  access:
    allow: ["10.0.0.0/8"]

include:
  - "/etc/rinetd-uv.d/*.yaml"
  - "extra/database.yaml"

rules:
  - name: web
    bind: "0.0.0.0:80/tcp"
    connect: "10.1.1.10:8080"
```

An included file has the same structure, but may contain **only** a `rules` list:

```yaml
# /etc/rinetd-uv.d/10-dns.yaml
rules:
  - name: dns
    bind: "0.0.0.0:53/udp"
    connect: "10.1.1.53:53/udp"
    access:
      allow: ["10.0.0.0/24"]
```

**Behavior:**

- `include` takes one pattern or a list of patterns. Relative patterns are resolved against the directory of the main configuration file, not the working directory.
- Wildcards (`*`, `?`, `[...]`) are expanded; the matching files of each pattern are read in alphabetical order. Directories matched by a wildcard are skipped.
- A wildcard pattern that matches nothing only logs a warning (an empty drop-in directory is normal); a pattern without wildcards that matches nothing is an error.
- Rules from included files are added after the rules of the main file. Rule names must be unique across all files, and the usual checks (duplicate bind addresses, access rule analysis) cover all files together.
- Included files are re-read on SIGHUP, so a file added to an included directory becomes active with the next reload.

**Restrictions** (each is a configuration error):

- An included file may not contain `global`, `include` or any other top-level key than `rules`. Global settings and the global access rules - which apply to every forwarding rule - stay in the main file, where they are reviewed in one place; an included file cannot loosen them.
- Includes do not nest, and no file may be read twice (two patterns matching the same file, or a pattern matching the main file).
- At most 1024 files can be included.

## EXAMPLE CONFIGURATION

```yaml
# rinetd-uv.yaml - example configuration

global:
  # Logging
  log_file: /var/log/rinetd-uv.log
  # log_common: false       # Apache-style logging (default: false)

  # PID file (default: /var/run/rinetd-uv.pid)
  pid_file: /var/run/rinetd-uv.pid

  # Buffer size (1024-1048576, default: 65536)
  buffer_size: 65536

  # Buffer pool configuration
  pool_min_free: 64         # Min buffers to keep (0-10000, default: 64)
  pool_max_free: 1024       # Max buffers before trimming (1-100000, default: 1024)
  pool_trim_delay: 60000    # Trim delay in milliseconds (100-300000, default: 60000)

  # DNS configuration
  dns_refresh: 600          # DNS refresh interval in seconds (default: 600)
  dns_multi_ip_expand: true # Expand multi-IP DNS to backends (default: true)
  dns_multi_ip_proto: ipv4  # ipv4, ipv6, or any (default: ipv4)

  # Network settings
  listen_backlog: 128       # TCP listen backlog (1-65535, default: 128)
  max_udp_connections: 5000 # Max UDP connections per rule (1-1000000, default: 5000)

  # Flow control
  max_pending_buffers: 16   # Buffers waiting per direction before reading stops (0 = no limit, default: 16)
  max_memory: 512M          # Data waiting to be sent, all connections (0 = no limit, default: 0)

  # Status reporting
  status:
    enabled: true
    file: /var/log/rinetd-uv_status.json
    interval: 30            # Write interval in seconds (default: 30)
    format: json            # json or text (default: json)
    mode: "0640"            # File permissions (default: 0640)
  stats_log_interval: 60    # Log summary interval, 0 to disable (default: 60)

  # Global access control (applied to all rules before per-rule rules)
  access:
    allow:
      - "10.0.0.0/8"
      - "192.168.0.0/16"
    deny:
      - "192.168.1.100"

# More rule files (may contain only 'rules'); a missing directory only warns
include:
  - "/etc/rinetd-uv.d/*.yaml"

rules:
  # Simple 1:1 forwarding
  - name: simple-forward
    bind: "0.0.0.0:80/tcp"
    connect: "192.168.1.10:8080"

  # Load balanced web servers with weighted round-robin
  - name: web-cluster
    bind:
      - "0.0.0.0:443/tcp"
      - "[::]:443/tcp"
    connect:
      - dest: "web1.internal:8443"
        weight: 3
      - dest: "web2.internal:8443"
        weight: 2
      - dest: "web3.internal:8443"
        weight: 1
    load_balancing:
      algorithm: roundrobin
      health_threshold: 3
      recovery_timeout: 30
    access:
      allow: ["10.0.0.0/8", "192.168.0.0/16"]

  # DNS servers with least-connections algorithm
  - name: dns-lb
    bind: "0.0.0.0:53/udp"
    connect:
      - dest: "8.8.8.8:53/udp"
      - dest: "8.8.4.4:53/udp"
      - dest: "1.1.1.1:53/udp"
    load_balancing:
      algorithm: leastconn
    timeout: 10

  # Application servers with sticky sessions
  - name: app-cluster
    bind: "0.0.0.0:8080/tcp"
    connect:
      - dest: "app1.internal:3000"
        dns_refresh: 60
      - dest: "app2.internal:3000"
        dns_refresh: 60
    load_balancing:
      algorithm: iphash
      affinity_ttl: 3600
      affinity_max_entries: 50000
    keepalive: true

  # Docker socket proxy
  - name: docker-proxy
    bind: "0.0.0.0:2375/tcp"
    connect: "unix:/var/run/docker.sock"
    access:
      allow: ["10.0.0.0/24"]
```

## REINITIALIZING RINETD-UV

The SIGHUP signal can be used to cause **rinetd-uv** to reload its configuration file.

The new configuration is read, its host names are resolved and its access rules are checked while the current one keeps running. If anything is wrong - a syntax error, an unknown option, a missing included file, a host name that does not resolve, access rules that admit nobody - the whole file is rejected: **rinetd-uv** logs `configuration not reloaded` with the reason and goes on with the current configuration. Only a configuration that passed these checks replaces the running one. `rinetd-uv -t -c FILE` runs the same checks without touching the running daemon.

The listeners are then closed and opened again. A listener that cannot be opened (its address is in use by another program, or no longer exists on the host) is logged with `could not be started` and stays down until the next reload; the other rules work. At startup the same failure stops **rinetd-uv**.

**TCP connections** are not interrupted — existing connections continue using cached routing information until they close naturally.

**UDP sessions** are closed on reload. Because UDP is stateless at the transport level, the next packet from a client automatically creates a new session using the updated configuration. This also means that load balancing affinity is reset on reload.

```bash
kill -HUP $(cat /var/run/rinetd-uv.pid)
```

Or simply:

```bash
killall -HUP rinetd-uv
```

## BUGS AND LIMITATIONS

**rinetd-uv** only redirects protocols which use a single TCP or UDP channel. This rules out ancient protocols like FTP or IRC CTCP/DCC.

The server redirected to is not able to identify the host the client really came from. This cannot be corrected; however, the log produced by **rinetd-uv** provides a way to obtain this information.

Two rules with the same effective source ip/port and different destination ip/port are not allowed. Such a configuration is rejected when it is loaded. Note that `0.0.0.0` (IPv4) and `::` (IPv6) effectively mean the same (both would bind to "any" address). Checking may also fail on edge cases like unix: sockets accessed via symlink.

A peer that stops reading keeps its connection open: flow control stops the other side instead of buffering, so the connection costs a file descriptor pair and kernel socket buffers but no growing memory. There is no idle or stall timeout for TCP connections yet.

### Incompatibilities

**rinetd-uv** started as a drop-in replacement for **rinetd**; since 3.0 it is not one any more:

- since 3.0 the configuration is YAML only; the line-based format of the original **rinetd** is rejected at startup (convert it with `tools/conf2yaml.py`, see **CONFIGURATION**)
- logging format and behavior changed slightly: date is in the iso8601 format (yyyy-mm-ddThh:mm:ss+tz:tz), for every connection 2 lines are logged - one with 'open' result and one with 'done-' result (this entry contains valid values for transferred data sizes)
- the `pidlogfile` option became `pid_file`
- since 3.0 allow/deny patterns are exact addresses or CIDR prefixes; the `*` and `?` wildcards of the original **rinetd** are rejected at startup (see [Pattern Syntax](#pattern-syntax) for replacements)
- since 3.0 a UDP backend must reply from the address and port it was sent to; replies from anywhere else are dropped (see [UDP Timeout](#udp-timeout))
- since 3.0 a UDP datagram longer than `buffer_size` is dropped and counted; before, its first `buffer_size` bytes were forwarded as if they were the whole datagram (see [Buffer Size](#buffer-size))
- since 3.0 UDP listeners do not use `SO_REUSEADDR`, so another process cannot take over their port; as a consequence two UDP rules cannot share a port when one of them listens on the wildcard address (e.g. `0.0.0.0` and `127.0.0.1` on the same port)
- since 3.0 TCP and Unix connections have flow control: at most `max_pending_buffers` buffers (default 16, 1 MiB with the default `buffer_size`) wait for each side, then reading from the other side stops until they are sent (see [Flow Control](#flow-control)). Before, data for a slow receiver was buffered without limit. A client that sends a large request without reading the response, to a server that responds while it reads (e.g. an echo service), now blocks once the buffers along the way are full - as it would on a direct connection; previously **rinetd-uv** absorbed any amount. `max_pending_buffers: 0` restores the old behaviour
- since 3.0 `log_file` and `pid_file` must not be symbolic links (the file is not opened; for `pid_file` startup continues without one), and the PID file is locked: a second instance with the same `pid_file` exits at startup (on a filesystem without lock support, such as NFSv3 without lockd, the PID is written unlocked with a warning). The PID file is removed at shutdown
- since 3.0 the status file is created with mode `0640` instead of `0644` (`status.mode` sets it)
- since 3.0 a regular file (or anything but a socket) at a Unix listener's path is no longer deleted to make room for the socket; the rule fails to start
- original rinetd mentioned possibility to proxy traffic between differen protocols (UDP <-> TCP), in **rinetd-uv** it's not possible due to fundamental protocol incompatibilities. See `TCP-UDP_MIXED_MODE.md` for technical details.

## PERFORMANCE NOTES

**rinetd-uv** uses libuv for event-driven I/O, providing excellent performance characteristics:

- Single-process, event-driven architecture
- Dynamic buffer pool with lazy trimming reduces allocation overhead
- Efficient handling of thousands of concurrent connections
- Low CPU overhead per connection

Memory usage can be tuned via the `buffer_size` and `pool_*` options. Typical memory usage:
```
Total Memory = bufferSize × pool-max-free  (maximum pooled buffers)
             + bufferSize × active_connections  (in-flight data)
```

For high-performance deployments, consider:
- Using larger buffer sizes (64 KB - 128 KB) for better throughput
- Using smaller buffer sizes (2 KB - 8 KB) when memory is constrained
- Tuning `pool_min_free` to match typical concurrent connection count
- Setting `pool_trim_delay` lower (10-30 seconds) for memory-constrained systems

### Operating system optimization

There are assorted system-level settings that may affect rinetd-uv behavior, especially for higher loads (thousands connections per second or high bandwidth).

#### Open files

Many of UDP-related scenarios require increasing limit of open files:
* local limit (`ulimit -n`)
* global/kernel limit
    - Linux: `fs.file-max` and `fs.nr_open`
    - FreeBSD: `kern.maxfiles` and `kern.maxfilesperproc`

#### Max network buffer size

Rinetd-uv sets both buffer sizes (send and receive, known as SO_SNDBUF and SO_RCVBUF) to twice the value of `buffer_size` configuration variable (2 x 64KB by default), and never below 2 x 64KB. Setting them turns off the kernel's autotuning of these sockets: a TCP window smaller than one segment (about 64 KB on Linux loopback, 9 KB with jumbo frames) would leave the sender waiting for timers, and a smaller `buffer_size` used to slow such transfers down to a few KB/s.
You may try to increase this value if required but operating system limits and behavior may affect possibility to manipulate that.

* FreeBSD - refer to **tuning(7)** man page for details
    - `kern.ipc.maxsockbuf`
    - `net.inet.udp.maxdgram`
    - `net.inet.tcp.sendbuf_max`
    - `net.inet.tcp.recvbuf_max`
    - `net.inet.tcp.sendbuf_auto` -- Send buffer autotuning
    - `net.inet.tcp.recvbuf_auto` -- Receive buffer autotuning
    - `net.inet.tcp.sendspace`
    - `net.inet.tcp.recvspace`
    - `net.local.stream.recvspace` -- unix sockets
    - `net.local.stream.sendspace`
    - `net.local.dgram.maxdgram` -- unix datagram sockets, not supported yet
    - `net.local.dgram.recvspace`

#### Backlog

While it's possible to configure baclog queue length with `backlog` configuration option - there are system level limits as well:

* Linux
    - `net.core.somaxconn`
    - `net.core.netdev_max_backlog`
    - `net.ipv4.tcp_max_syn_backlog`
* FreeBSD
    - `kern.ipc.soacceptqueue`
    - `kern.ipc.somaxconn` -- legacy name

#### Other tuning

There are many parameters that needs to be adjusted in case of demanding environment and specific use cases. Check applicable documentation. Below you can find some tunables that should be checked:

* Linux
    - `net.ipv4.tcp_keepalive_*`
    - `net.ipv4.tcp_mtu_probing`
    - `net.ipv4.tcp_tw_reuse`
    - `net.ipv4.tcp_max_tw_buckets`
    - `net.core.rmem_*`
    - `net.core.wmem_*`
    - `net.ipv4.tcp_rmem`
    - `net.ipv4.tcp_wmem`
    - `net.ipv4.udp_rmem_min`
    - `net.ipv4.udp_wmem_min`
    - `net.ipv4.tcp_mtu_probing`
    - `net.ipv4.ip_local_port_range`
* FreeBSD
    - `kern.ipc.maxpipekva` -- for unix sockets
    - `kern.ipc.nmbclusters`
    - `kern.ipc.nmbjumbop`
    - `net.inet.ip.portrange.*`
    - `net.inet.tcp.always_keepalive`
    - `net.inet.tcp.cc.*`
    - `net.inet.tcp.fast_finwait2_recycle`
    - `net.inet.tcp.minmss`
    - `net.inet.tcp.mssdflt`
    - `net.inet.tcp.rfc1323`
    - `net.inet.tcp.syncache.*`
    - `net.link.ifqmaxlen`

## LICENSE

Copyright (c) 1997, 1998, 1999, Thomas Boutell and Boutell.Com, Inc.

Copyright (c) 2003-2025 Sam Hocevar

Copyright (c) 2026 Marcin Gryszkalis

This software is released for free use under the terms of the GNU General Public License, version 2 or higher. NO WARRANTY IS EXPRESSED OR IMPLIED. USE THIS SOFTWARE AT YOUR OWN RISK.

## CONTACT INFORMATION

See https://github.com/marcin-gryszkalis/rinetd for the latest release.

**Marcin Gryszkalis** can be reached by email: mg@fork.pl

**Sam Hocevar** can be reached by email: sam@hocevar.net

**Thomas Boutell** can be reached by email: boutell@boutell.com

## THANKS

Thanks are due to Bill Davidsen, Libor Pechachek, Sascha Ziemann, the Apache Group, and many others who have contributed advice and/or source code to this and other free software projects.

## LLM

This implementation (rinetd-uv since version 2.0.0) was created with support of assorted LLM models and agents (Claude Opus, Claude Sonnet, Gemini, GPT). The architecure and code was always reviewed by human.

## SEE ALSO

### Links

- rinetd-uv: https://github.com/marcin-gryszkalis/rinetd
- original rinetd: https://github.com/samhocevar/rinetd

### Additional Documentation

- [BUILD.md](BUILD.md) - Build requirements and instructions
- [SECURITY.md](SECURITY.md) - Security policy
- [CHANGES.md](CHANGES.md) - Changelog
- [TCP-UDP_MIXED_MODE.md](TCP-UDP_MIXED_MODE.md) - Technical analysis of mixed-mode limitations
