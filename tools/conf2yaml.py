#!/usr/bin/env python3
"""
Convert legacy rinetd-uv.conf configuration to YAML format.

Usage:
    python3 conf2yaml.py [input.conf] > output.yaml
    python3 conf2yaml.py < input.conf > output.yaml

This script parses the legacy configuration format and outputs
equivalent YAML configuration with load balancing support.
"""

import sys
import re
import glob
import os
import argparse
from collections import OrderedDict

MAX_INCLUDE_DEPTH = 16


class LegacyConfigParser:
    """Parse legacy rinetd configuration format."""

    def __init__(self):
        self.global_options = {}
        self.rules = []
        self.current_rule = None
        self.global_allow = []
        self.global_deny = []
        self.warnings = []
        self.errors = []            # lines that could not be converted (conversion fails)
        self.current_line = 0
        self.include_depth = 0
        self.included_files = set()  # Canonical paths for circular detection
        self.current_file = None

    def error(self, message):
        where = f"{self.current_file or '<stdin>'}:{self.current_line}"
        self.errors.append(f"ERROR: {where}: {message}")

    def parse_line(self, line):
        """Parse a single configuration line.

        A line that cannot be converted is an error, never silently dropped:
        a lost allow/deny or rule would change what the converted file permits."""
        # Remove comments
        line = re.sub(r'#.*$', '', line).strip()
        if not line:
            return
        keyword = line.split()[0]
        known = ('logfile', 'pidfile', 'logcommon', 'buffersize', 'dns-refresh', 'dns-multi-ip-expand',
                 'dns-multi-ip-proto', 'connect-timeout', 'listen-backlog', 'max-udp-connections',
                 'pool-min-free', 'pool-max-free', 'pool-trim-delay', 'statusfile', 'statusinterval',
                 'statusformat', 'statsloginterval', 'include', 'allow', 'deny')
        if keyword in known and keyword != 'logcommon' and len(line.split()) < 2:
            self.error(f"missing value: {line}")
            return

        # Parse global options
        if keyword == 'logfile':
            match = re.fullmatch(r'logfile\s+("[^"]+"|[^\s"]+)', line)
            if match:
                self.global_options['log_file'] = match.group(1).strip('"')
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'pidfile':
            match = re.fullmatch(r'pidfile\s+("[^"]+"|[^\s"]+)', line)
            if match:
                self.global_options['pid_file'] = match.group(1).strip('"')
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'logcommon':
            self.global_options['log_common'] = True
            return

        if keyword == 'buffersize':
            match = re.fullmatch(r'buffersize\s+(\d+)', line)
            if match:
                self.global_options['buffer_size'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'dns-refresh':
            match = re.fullmatch(r'dns-refresh\s+(\d+)', line)
            if match:
                self.global_options['dns_refresh'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'dns-multi-ip-expand':
            match = re.fullmatch(r'dns-multi-ip-expand\s+(\S+)', line)
            if match:
                val = match.group(1).lower()
                if val not in ('on', 'off'):
                    self.error(f"invalid dns-multi-ip-expand value: {val}")
                self.global_options['dns_multi_ip_expand'] = val == 'on'
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'dns-multi-ip-proto':
            match = re.fullmatch(r'dns-multi-ip-proto\s+(\S+)', line)
            if match:
                self.global_options['dns_multi_ip_proto'] = match.group(1).lower()
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'connect-timeout':
            match = re.fullmatch(r'connect-timeout\s+(\d+)', line)
            if match:
                self.global_options['connect_timeout'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'listen-backlog':
            match = re.fullmatch(r'listen-backlog\s+(\d+)', line)
            if match:
                self.global_options['listen_backlog'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'max-udp-connections':
            match = re.fullmatch(r'max-udp-connections\s+(\d+)', line)
            if match:
                self.global_options['max_udp_connections'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'pool-min-free':
            match = re.fullmatch(r'pool-min-free\s+(\d+)', line)
            if match:
                self.global_options['pool_min_free'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'pool-max-free':
            match = re.fullmatch(r'pool-max-free\s+(\d+)', line)
            if match:
                self.global_options['pool_max_free'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'pool-trim-delay':
            match = re.fullmatch(r'pool-trim-delay\s+(\d+)', line)
            if match:
                self.global_options['pool_trim_delay'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        # Status reporting options
        if keyword == 'statusfile':
            match = re.fullmatch(r'statusfile\s+("[^"]+"|[^\s"]+)', line)
            if match:
                if 'status' not in self.global_options:
                    self.global_options['status'] = {}
                self.global_options['status']['file'] = match.group(1).strip('"')
                self.global_options['status']['enabled'] = True
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'statusinterval':
            match = re.fullmatch(r'statusinterval\s+(\d+)', line)
            if match:
                if 'status' not in self.global_options:
                    self.global_options['status'] = {}
                self.global_options['status']['interval'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'statusformat':
            match = re.fullmatch(r'statusformat\s+(\S+)', line)
            if match:
                if 'status' not in self.global_options:
                    self.global_options['status'] = {}
                self.global_options['status']['format'] = match.group(1)
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'statsloginterval':
            match = re.fullmatch(r'statsloginterval\s+(\d+)', line)
            if match:
                self.global_options['stats_log_interval'] = int(match.group(1))
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'include':
            match = re.fullmatch(r'include\s+(.+)', line)
            if match:
                pattern = match.group(1).strip().strip('"')
                self.process_include(pattern)
            else:
                self.error(f"invalid value: {line}")
            return

        # Parse allow/deny rules
        if keyword == 'allow':
            match = re.fullmatch(r'allow\s+(.+)', line)
            if match:
                pattern = match.group(1).strip()
                if self.current_rule:
                    if 'access' not in self.current_rule:
                        self.current_rule['access'] = {'allow': [], 'deny': []}
                    self.current_rule['access']['allow'].append(pattern)
                else:
                    self.global_allow.append(pattern)
            else:
                self.error(f"invalid value: {line}")
            return

        if keyword == 'deny':
            match = re.fullmatch(r'deny\s+(.+)', line)
            if match:
                pattern = match.group(1).strip()
                if self.current_rule:
                    if 'access' not in self.current_rule:
                        self.current_rule['access'] = {'allow': [], 'deny': []}
                    self.current_rule['access']['deny'].append(pattern)
                else:
                    self.global_deny.append(pattern)
            else:
                self.error(f"invalid value: {line}")
            return

        # Parse server rule: bind_addr bind_port connect_addr connect_port [options]
        self.parse_server_rule(line)

    def parse_options(self, options_str):
        """Parse options from a bracket-enclosed, comma-separated string."""
        options = {}
        for opt in options_str.split(','):
            opt = opt.strip()
            if not opt:
                continue
            if '=' not in opt:
                self.error(f"invalid rule option: {opt}")
                continue
            key, value = opt.split('=', 1)
            key = key.strip()
            value = value.strip()
            if key == 'timeout':
                options['timeout'] = int(value)
            elif key == 'src':
                options['src'] = value
            elif key == 'keepalive':
                options['keepalive'] = value.lower() in ('on', 'true', '1', 'yes')
            elif key == 'dns-refresh':
                options['dns_refresh'] = int(value)
            elif key == 'connect-timeout':
                options['connect_timeout'] = int(value)
            elif key == 'mode':
                options['mode'] = value
            else:
                self.error(f"unknown rule option: {key}")
        return options

    def parse_server_rule(self, line):
        """Parse a server forwarding rule."""
        # Extract bracketed options first
        options_str = ''
        options_match = re.search(r'\[([^\]]*)\]', line)
        if options_match:
            options_str = options_match.group(1)
            line = line[:options_match.start()].strip()

        options = self.parse_options(options_str)

        parts = line.split()
        if len(parts) < 2:
            self.error(f"unrecognized line: {line}")
            return

        # Determine bind address and port based on unix: prefix
        bind_addr = parts[0]
        if bind_addr.startswith('unix:'):
            bind_port = None
            remaining = parts[1:]
        else:
            if len(parts) < 3:
                self.error(f"incomplete forwarding rule: {line}")
                return
            bind_port = parts[1]
            remaining = parts[2:]

        # Determine connect address and port
        if not remaining:
            self.error(f"incomplete forwarding rule: {line}")
            return
        connect_addr = remaining[0]
        if connect_addr.startswith('unix:'):
            connect_port = None
            extra = remaining[1:]
        else:
            if len(remaining) < 2:
                self.error(f"incomplete forwarding rule: {line}")
                return
            connect_port = remaining[1]
            extra = remaining[2:]
        if extra:
            self.error(f"unexpected text after forwarding rule: {' '.join(extra)}")
            return

        # Determine protocol from port (default tcp)
        protocol = 'tcp'
        if bind_port and '/' in bind_port:
            bind_port, protocol = bind_port.rsplit('/', 1)

        # Format bind address
        if bind_addr.startswith('unix:'):
            bind_str = bind_addr
        elif ':' in bind_addr and not bind_addr.startswith('['):
            bind_str = f"[{bind_addr}]:{bind_port}/{protocol}"
        else:
            bind_str = f"{bind_addr}:{bind_port}/{protocol}"

        # Create rule
        rule = OrderedDict()
        rule['name'] = f"rule-{len(self.rules) + 1}"
        rule['bind'] = bind_str

        # Create backend destination
        connect_protocol = protocol
        if connect_port and '/' in connect_port:
            connect_port, connect_protocol = connect_port.rsplit('/', 1)

        if connect_addr.startswith('unix:'):
            dest_str = connect_addr
        elif ':' in connect_addr and not connect_addr.startswith('['):
            dest_str = f"[{connect_addr}]:{connect_port}/{connect_protocol}"
        else:
            dest_str = f"{connect_addr}:{connect_port}/{connect_protocol}"

        backend = OrderedDict()
        backend['dest'] = dest_str

        if 'src' in options:
            backend['src'] = options['src']
        if 'dns_refresh' in options:
            backend['dns_refresh'] = options['dns_refresh']

        rule['connect'] = [backend]

        # Add other options
        if 'timeout' in options:
            rule['timeout'] = options['timeout']
        if 'keepalive' in options:
            rule['keepalive'] = options['keepalive']
        if 'connect_timeout' in options:
            rule['connect_timeout'] = options['connect_timeout']
        if 'mode' in options:
            rule['mode'] = options['mode']

        self.rules.append(rule)
        self.current_rule = rule

    def process_include(self, pattern):
        """Expand include pattern and parse matched files."""
        if self.include_depth >= MAX_INCLUDE_DEPTH:
            self.warnings.append(
                f"WARNING: maximum include depth ({MAX_INCLUDE_DEPTH}) exceeded for '{pattern}'"
            )
            return

        # Resolve relative paths against current file's directory
        if not os.path.isabs(pattern) and self.current_file:
            base_dir = os.path.dirname(os.path.abspath(self.current_file))
            pattern = os.path.join(base_dir, pattern)

        matches = sorted(glob.glob(os.path.expanduser(pattern)))
        if not matches:
            self.warnings.append(f"WARNING: include pattern matches no files: {pattern}")
            return

        for filepath in matches:
            if os.path.isdir(filepath):
                continue
            canonical = os.path.realpath(filepath)
            if canonical in self.included_files:
                self.warnings.append(f"WARNING: circular include detected: {filepath}")
                continue
            self.parse_config_file(filepath)

    def parse_config_file(self, filename):
        """Parse a configuration file with include tracking."""
        canonical = os.path.realpath(filename)
        self.included_files.add(canonical)

        saved_file = self.current_file
        self.current_file = filename
        self.include_depth += 1

        saved_line = self.current_line
        with open(filename, 'r') as f:
            for self.current_line, line in enumerate(f, 1):
                self.parse_line(line)

        self.current_line = saved_line
        self.current_file = saved_file
        self.include_depth -= 1

    def parse_file(self, f):
        """Parse from a file object (stdin or opened file)."""
        for self.current_line, line in enumerate(f, 1):
            self.parse_line(line)


def quote_if_needed(s):
    """Quote a string if YAML could read it as anything but this plain string."""
    s = str(s)
    if s and s == s.strip() and not any(c in s for c in ':{}[]&*#?|-><!%@`"\'\\,'):
        return s
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'


def generate_yaml(parser):
    """Generate YAML output from parsed configuration."""
    lines = []
    lines.append("# rinetd-uv YAML configuration")
    lines.append("# Converted from legacy format")
    lines.append("")

    # Print warnings as comments
    for warning in parser.warnings:
        lines.append(f"# {warning}")
    if parser.warnings:
        lines.append("")

    # Legacy files never expanded multi-IP names (YAML does by default): keep
    # the old behaviour unless the file asked for expansion explicitly.
    parser.global_options.setdefault('dns_multi_ip_expand', False)

    # Global section
    if parser.global_options or parser.global_allow or parser.global_deny:
        lines.append("global:")
        for key, value in parser.global_options.items():
            # Handle status block separately
            if key == 'status':
                lines.append("  status:")
                if 'enabled' in value:
                    lines.append(f"    enabled: {str(value['enabled']).lower()}")
                if 'file' in value:
                    lines.append(f"    file: {quote_if_needed(value['file'])}")
                if 'interval' in value:
                    lines.append(f"    interval: {value['interval']}")
                if 'format' in value:
                    lines.append(f"    format: {value['format']}")
            elif isinstance(value, bool):
                lines.append(f"  {key}: {str(value).lower()}")
            elif isinstance(value, int):
                lines.append(f"  {key}: {value}")
            else:
                lines.append(f"  {key}: {quote_if_needed(value)}")

        if parser.global_allow or parser.global_deny:
            lines.append("  access:")
            if parser.global_allow:
                lines.append("    allow:")
                for pattern in parser.global_allow:
                    lines.append(f"      - {quote_if_needed(pattern)}")
            if parser.global_deny:
                lines.append("    deny:")
                for pattern in parser.global_deny:
                    lines.append(f"      - {quote_if_needed(pattern)}")

        lines.append("")

    # Rules section
    if parser.rules:
        lines.append("rules:")
        for rule in parser.rules:
            lines.append(f"  - name: {quote_if_needed(rule['name'])}")
            lines.append(f"    bind: {quote_if_needed(rule['bind'])}")

            if 'connect' in rule:
                backends = rule['connect']
                if len(backends) == 1 and 'src' not in backends[0] and 'dns_refresh' not in backends[0]:
                    # Simple single backend with no options - use scalar form
                    lines.append(f"    connect: {quote_if_needed(backends[0]['dest'])}")
                else:
                    # Multiple backends or with options - use list form
                    lines.append("    connect:")
                    for backend in backends:
                        lines.append(f"      - dest: {quote_if_needed(backend['dest'])}")
                        if 'src' in backend:
                            lines.append(f"        src: {quote_if_needed(backend['src'])}")
                        if 'dns_refresh' in backend:
                            lines.append(f"        dns_refresh: {backend['dns_refresh']}")

            if 'timeout' in rule:
                lines.append(f"    timeout: {rule['timeout']}")
            if 'keepalive' in rule:
                lines.append(f"    keepalive: {str(rule['keepalive']).lower()}")
            if 'connect_timeout' in rule:
                lines.append(f"    connect_timeout: {rule['connect_timeout']}")
            if 'mode' in rule:
                lines.append(f"    mode: \"{rule['mode']}\"")

            if 'access' in rule:
                access = rule['access']
                if access['allow'] or access['deny']:
                    lines.append("    access:")
                    if access['allow']:
                        lines.append("      allow:")
                        for pattern in access['allow']:
                            lines.append(f"        - {quote_if_needed(pattern)}")
                    if access['deny']:
                        lines.append("      deny:")
                        for pattern in access['deny']:
                            lines.append(f"        - {quote_if_needed(pattern)}")

            lines.append("")

    return '\n'.join(lines)


def main():
    parser_arg = argparse.ArgumentParser(
        description='Convert legacy rinetd-uv.conf to YAML format'
    )
    parser_arg.add_argument(
        'input',
        nargs='?',
        default=None,
        help='Input configuration file (default: stdin)'
    )
    args = parser_arg.parse_args()

    config_parser = LegacyConfigParser()
    if args.input:
        config_parser.parse_config_file(args.input)
    else:
        config_parser.parse_file(sys.stdin)

    # Print warnings to stderr
    for warning in config_parser.warnings:
        print(warning, file=sys.stderr)
    if config_parser.errors:
        for error in config_parser.errors:
            print(error, file=sys.stderr)
        print(f"conversion failed: {len(config_parser.errors)} line(s) could not be converted", file=sys.stderr)
        sys.exit(1)

    print(generate_yaml(config_parser))


if __name__ == '__main__':
    main()
