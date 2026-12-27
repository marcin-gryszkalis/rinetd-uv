/* Copyright © 2026 Marcin Gryszkalis <mg@fork.pl>

   This software is released for free use under the terms of
   the GNU Public License, version 2 or higher. NO WARRANTY
   IS EXPRESSED OR IMPLIED. USE THIS SOFTWARE AT YOUR OWN RISK. */

#if HAVE_CONFIG_H
#   include <config.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <yaml.h>
#if !_WIN32
#   include <glob.h>
#   include <limits.h>
#   include <sys/stat.h>
#endif

#include "yaml_config.h"
#include "loadbalancer.h"
#include "affinity.h"
#include "net.h"
#include "rinetd.h"
#include "log.h"
#include "stats.h"

/* Parser state */
typedef enum {
    STATE_INITIAL,
    STATE_ROOT,
    STATE_GLOBAL,
    STATE_GLOBAL_KEY,
    STATE_STATUS,
    STATE_STATUS_KEY,
    STATE_RULES,
    STATE_RULE,
    STATE_RULE_KEY,
    STATE_BACKENDS,
    STATE_BACKEND,
    STATE_BACKEND_KEY,
    STATE_BIND_LIST,
    STATE_LOAD_BALANCING,
    STATE_LB_KEY,
    STATE_ACCESS,
    STATE_ACCESS_KEY,
    STATE_ACCESS_LIST,
    STATE_GLOBAL_ACCESS,
    STATE_GLOBAL_ACCESS_KEY,
    STATE_GLOBAL_ACCESS_LIST,
    STATE_INCLUDE_LIST
} ParserState;

typedef struct {
    YamlConfig *config;
    ParserState state;
    ParserState prev_state;
    char *current_key;

    /* Current rule being parsed */
    RuleInfo *current_rule;

    /* Current backend being parsed */
    BackendInfo *current_backend;

    /* Access control context */
    ruleType current_rule_type;

    /* Position and kind of the event being processed, for messages */
    char const *file;
    size_t line;
    int value_is_null;

    /* include: patterns collected from the main file; included files may only
       add rules (no global settings, no global access rules, no nesting) */
    char **includes;
    int include_count;
    int included;

    /* Error tracking */
    int error;
    char error_msg[256];
} ParserContext;

RINETD_PRINTF(2, 3)
static void yaml_fail(ParserContext *ctx, char const *fmt, ...)
{
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    logError("YAML config error at %s:%zu: %s\n", ctx->file ? ctx->file : "?", ctx->line, msg);
    ctx->error = 1;
}

/* Copies a configuration value that has a length limit. A longer value is rejected, never cut
   short: a truncated host, path or name silently stands for something else (SAST-2026-12 I8).
   Logs why it returns NULL. */
static char *safe_strdup(const char *s, size_t max_len, const char *what)
{
    if (!s)
        return NULL;
    size_t len = strlen(s);
    if (len > max_len) {
        logError("%s is too long (%zu bytes, at most %zu)\n", what, len, max_len);
        return NULL;
    }
    char *dup = malloc(len + 1);
    if (!dup) {
        logError("out of memory for %s\n", what);
        return NULL;
    }
    memcpy(dup, s, len + 1);
    return dup;
}

/* The same for values read by the parser, reported with file and line */
static char *config_strdup(ParserContext *ctx, const char *s, size_t max_len, const char *what)
{
    size_t len = strlen(s);
    if (len > max_len) {
        yaml_fail(ctx, "%s is too long (%zu bytes, at most %zu)", what, len, max_len);
        return NULL;
    }
    char *dup = strdup(s);
    if (!dup)
        yaml_fail(ctx, "out of memory for %s", what);
    return dup;
}

/* Rule names are free-form, but the connection log is tab-separated (one entry per line) or
   puts the destination into the path of a fake HTTP request line. Replace whitespace, control
   bytes, non-ASCII and the characters that delimit those fields so a name can neither split an
   entry nor forge one. */
static char *make_log_rule_name(const char *name)
{
    char *s = strdup(name);     /* the name was length-checked when read */
    if (!s)
        return NULL;
    for (unsigned char *p = (unsigned char *)s; *p; p++)
        if (*p < 0x21 || *p > 0x7e || *p == '/' || *p == '"' || *p == '\\')
            *p = '_';
    return s;
}

/* Helper: parse integer with strict validation - returns -1 on error, sets error message */
/* Octal permission bits such as "0640", at most max; -1 if invalid. Digits only: strtol() would also take a sign or
   leading white space. */
static int parse_octal_mode(char const *value, long max)
{
    if (!value || value[0] < '0' || value[0] > '7')
        return -1;
    char *end;
    errno = 0;
    long m = strtol(value, &end, 8);
    if (*end != '\0' || errno == ERANGE || m > max)
        return -1;
    return (int)m;
}

static int parse_int_strict(const char *s, int min_val, int max_val, const char *field_name, char *error_msg, size_t error_msg_size)
{
    if (!s || *s == '\0') {
        snprintf(error_msg, error_msg_size, "Missing value for %s", field_name);
        return -1;
    }
    char *end;
    errno = 0;
    long val = strtol(s, &end, 10);
    if (*end != '\0' || errno == ERANGE) {
        snprintf(error_msg, error_msg_size, "Invalid value for %s: '%s' (not a number)", field_name, s);
        return -1;
    }
    if (val < min_val || val > max_val) {
        snprintf(error_msg, error_msg_size, "Value for %s out of range: %ld (must be %d-%d)", field_name, val, min_val, max_val);
        return -1;
    }
    return (int)val;
}

/* Flow control settings that leave memory unbounded, or limits that work against each other, are
   valid - the operator may want exactly that - but are pointed out at every load (and by -t) */
static void warn_flow_control(YamlConfig const *config)
{
    if (config->max_memory == 0) {
        if (config->max_pending_buffers == 0)
            logWarning("max_pending_buffers is 0 and max_memory is not set: data for a receiver slower than its sender is buffered without limit\n");
        for (int i = 0; i < config->rule_count; i++) {
            RuleInfo const *rule = &config->rules[i];
            if (rule->max_pending_buffers == 0 && config->max_pending_buffers != 0)
                logWarning("rule '%s': max_pending_buffers is 0 and max_memory is not set: data for a receiver slower than its sender is buffered without limit\n",
                           rule->name ? rule->name : "unnamed");
        }
        return;
    }

    /* Both directions of one connection may hold max_pending_buffers each */
    uint64_t per_connection = 2 * (uint64_t)config->max_pending_buffers * (uint64_t)config->buffer_size;
    if (config->max_memory < per_connection)
        logWarning("max_memory (%llu bytes) is less than one connection may hold with max_pending_buffers %d (%llu bytes): connections are closed before flow control stops them\n",
                   (unsigned long long)config->max_memory, config->max_pending_buffers,
                   (unsigned long long)per_connection);
}

/* A UDP datagram is read into one buffer: longer ones arrive cut and are dropped (SAST-2026-12 L11). A note, not a
   warning: a small buffer is a valid choice for e.g. DNS, and a warning on every start would teach to ignore them. */
static void warn_udp_buffer(YamlConfig const *config)
{
    if (config->buffer_size >= RINETD_MAX_UDP_PAYLOAD)
        return;
    for (int i = 0; i < config->rule_count; i++) {
        RuleInfo const *rule = &config->rules[i];
        for (int j = 0; j < rule->listener_count; j++) {
            if (rule->listeners[j] && rule->listeners[j]->handle_type == UV_UDP) {
                logInfo("buffer_size %d is less than the largest UDP datagram (%d bytes): longer datagrams of UDP rules (e.g. '%s') are dropped\n",
                           config->buffer_size, RINETD_MAX_UDP_PAYLOAD, rule->name ? rule->name : "unnamed");
                return;
            }
        }
    }
}

/* Byte count with an optional binary suffix K, M, G or T ("512M"). Digits only: strtoull would
   accept "-1" and wrap it to the largest value. Returns -1 on error, with error_msg set. */
static int parse_size_strict(const char *s, uint64_t *out, const char *field_name, char *error_msg,
                             size_t error_msg_size)
{
    if (!s || !isdigit((unsigned char)*s)) {
        snprintf(error_msg, error_msg_size, "Invalid value for %s: '%s' (must be a number of bytes, optionally with K, M, G or T)",
                 field_name, s ? s : "");
        return -1;
    }
    char *end;
    errno = 0;
    unsigned long long val = strtoull(s, &end, 10);
    unsigned shift = 0;
    switch (toupper((unsigned char)*end)) {
        case 'K': shift = 10; end++; break;
        case 'M': shift = 20; end++; break;
        case 'G': shift = 30; end++; break;
        case 'T': shift = 40; end++; break;
    }
    /* At most 2^62: the total is compared and summed in uint64_t, which must not wrap */
    if (*end != '\0' || errno == ERANGE || val > (UINT64_C(1) << (62 - shift))) {
        snprintf(error_msg, error_msg_size, "Invalid value for %s: '%s' (must be a number of bytes, optionally with K, M, G or T)",
                 field_name, s);
        return -1;
    }
    *out = (uint64_t)val << shift;
    return 0;
}

/* Helper: parse boolean */
static int parse_bool(const char *s, int default_val)
{
    if (!s)
        return default_val;
    if (strcasecmp(s, "true") == 0 || strcasecmp(s, "yes") == 0 ||
        strcasecmp(s, "on") == 0 || strcmp(s, "1") == 0)
        return 1;
    if (strcasecmp(s, "false") == 0 || strcasecmp(s, "no") == 0 ||
        strcasecmp(s, "off") == 0 || strcmp(s, "0") == 0)
        return 0;
    return default_val;
}

/* Helper: parse DNS protocol filter (case-insensitive); -1 if invalid */
static int parse_dns_proto_filter(const char *s, DnsProtoFilter *out)
{
    if (!s)
        return -1;
    if (strcasecmp(s, "ipv4") == 0)
        *out = DNS_PROTO_IPV4;
    else if (strcasecmp(s, "ipv6") == 0)
        *out = DNS_PROTO_IPV6;
    else if (strcasecmp(s, "any") == 0)
        *out = DNS_PROTO_ANY;
    else
        return -1;
    return 0;
}

/* Parse address string: "host:port/proto" or "unix:path"
 * Used for both bind addresses and connect destinations */
static int parse_address_string(const char *addr_str, char **host, char **port, int *protocol)
{
    *host = NULL;
    *port = NULL;
    *protocol = IPPROTO_TCP;

    if (!addr_str || strlen(addr_str) == 0)
        return -1;

    /* Check for Unix socket */
    if (strncmp(addr_str, "unix:", 5) == 0) {
        /* Only a sanity cap: the real limit is the platform's sun_path (validateUnixSocketPath()) */
        *host = safe_strdup(addr_str, 4096, "Unix socket address");
        if (!*host) return -1;
        *port = NULL;
        *protocol = 0;
        return 0;
    }

    /* Copy for parsing */
    char *copy = safe_strdup(addr_str, 4096, "address");
    if (!copy)
        return -1;

    /* Find protocol suffix */
    char *proto_sep = strrchr(copy, '/');
    if (proto_sep) {
        *proto_sep = '\0';
        const char *proto_str = proto_sep + 1;
        if (strcasecmp(proto_str, "tcp") == 0)
            *protocol = IPPROTO_TCP;
        else if (strcasecmp(proto_str, "udp") == 0)
            *protocol = IPPROTO_UDP;
        else {
            logError("Unknown protocol '%s' (must be 'tcp' or 'udp')\n", proto_str);
            free(copy);
            return -1;
        }
    }

    /* Parse host:port or [host]:port */
    char *port_sep;
    if (copy[0] == '[') {
        /* IPv6 address: [::]:port */
        char *bracket = strchr(copy, ']');
        if (!bracket) {
            free(copy);
            return -1;
        }
        *bracket = '\0';
        *host = safe_strdup(copy + 1, 255, "host name");
        if (!*host) { free(copy); return -1; }
        port_sep = bracket + 1;
        if (*port_sep == ':') {
            *port = safe_strdup(port_sep + 1, 32, "port");
            if (!*port) { free(*host); *host = NULL; free(copy); return -1; }
        } else
            *port = NULL;
    } else {
        /* IPv4 or hostname: host:port */
        port_sep = strrchr(copy, ':');
        if (port_sep) {
            *port_sep = '\0';
            *host = safe_strdup(copy, 255, "host name");
            if (!*host) { free(copy); return -1; }
            *port = safe_strdup(port_sep + 1, 32, "port");
            if (!*port) { free(*host); *host = NULL; free(copy); return -1; }
        } else {
            *host = safe_strdup(copy, 255, "host name");
            if (!*host) { free(copy); return -1; }
            *port = NULL;
        }
    }

    free(copy);

    /* Validate: port is required for network addresses */
    if (*host && !*port) {
        logError("Missing port in address: %s\n", addr_str);
        free(*host);
        *host = NULL;
        return -1;
    }

    /* Validate port if provided - allow both numbers and service names */
    if (*port) {
        char *end;
        long port_num = strtol(*port, &end, 10);
        /* If it's a valid number, check range */
        if (*end == '\0') {
            if (port_num < 1 || port_num > 65535) {
                logError("Invalid port number in address '%s': %ld (must be 1-65535)\n", addr_str, port_num);
                free(*host);
                free(*port);
                *host = NULL;
                *port = NULL;
                return -1;
            }
        }
        /* Otherwise, assume it's a service name (will be validated by getaddrinfo) */
    }

    return (*host != NULL) ? 0 : -1;
}

/* Backward compatibility alias */
#define parse_bind_address parse_address_string

/* Add a listener to current rule */
static int add_listener_to_rule(ParserContext *ctx, const char *bind_str)
{
    if (!ctx->current_rule || !bind_str)
        return -1;

    RuleInfo *rule = ctx->current_rule;

    /* Parse bind address */
    char *host = NULL, *port = NULL;
    int protocol = IPPROTO_TCP;

    if (parse_bind_address(bind_str, &host, &port, &protocol) != 0) {
        logError("Invalid bind address: %s\n", bind_str);
        return -1;
    }

    /* Create ServerInfo for this listener */
    ServerInfo *srv = calloc(1, sizeof(ServerInfo));
    if (!srv) {
        free(host);
        free(port);
        return -1;
    }

    srv->fromHost = host;
    srv->rule = rule;
    srv->keepalive = rule->keepalive;
    srv->connectTimeout = rule->connect_timeout;
    srv->maxPendingBuffers = rule->max_pending_buffers;
    srv->serverTimeout = rule->timeout > 0 ? rule->timeout : RINETD_DEFAULT_UDP_TIMEOUT;
    srv->socketMode = rule->socketMode;
    srv->fd = -1;

    /* Check for Unix socket */
    if (isUnixSocketPath(host)) {
        char *path = NULL;
        int is_abstract = 0;
        if (parseUnixSocketPath(host, &path, &is_abstract) != 0) {
            free(host);
            free(srv);
            return -1;
        }
        srv->fromUnixPath = path;
        srv->fromIsAbstract = is_abstract;
        srv->handle_type = UV_NAMED_PIPE;
    } else {
        /* Resolve bind address */
        struct addrinfo *ai = NULL;
        int ret = getAddrInfoWithProto(host, port, protocol, &ai);
        if (ret != 0) {
            free(host);
            free(srv);
            free(port);
            return -1;
        }
        srv->fromAddrInfo = ai;
        srv->handle_type = (protocol == IPPROTO_TCP) ? UV_TCP : UV_UDP;
    }

    free(port);

    /* Add to rule's listeners array */
    if (rule->listener_count >= rule->listener_capacity) {
        int new_cap = rule->listener_capacity ? rule->listener_capacity * 2 : 4;
        ServerInfo **new_listeners = realloc(rule->listeners, new_cap * sizeof(ServerInfo *));
        if (!new_listeners) {
            free(srv->fromUnixPath);
            if (srv->fromAddrInfo) freeaddrinfo(srv->fromAddrInfo);
            free(srv);
            return -1;
        }
        rule->listeners = new_listeners;
        rule->listener_capacity = new_cap;
    }

    rule->listeners[rule->listener_count++] = srv;
    return 0;
}

/* Add a backend from destination string (connect: "host:port/proto") */
static int add_backend_from_dest(ParserContext *ctx, const char *dest_str)
{
    if (!ctx->current_rule || !dest_str)
        return -1;

    char *host = NULL, *port = NULL;
    int protocol = IPPROTO_TCP;

    if (parse_address_string(dest_str, &host, &port, &protocol) != 0) {
        logError("Invalid connect destination: %s\n", dest_str);
        return -1;
    }

    /* Create and initialize backend */
    BackendInfo *backend = calloc(1, sizeof(BackendInfo));
    if (!backend) {
        free(host);
        free(port);
        return -1;
    }
    lb_backend_init(backend);

    /* Check for Unix socket */
    if (isUnixSocketPath(host)) {
        char *path = NULL;
        int is_abstract = 0;
        if (parseUnixSocketPath(host, &path, &is_abstract) != 0) {
            free(host);
            free(port);
            free(backend);
            return -1;
        }
        backend->unixPath = path;
        backend->isAbstract = is_abstract;
        free(host);
    } else {
        backend->host = host;
        backend->port = port;
        backend->protocol = protocol;
    }

    backend->weight = LB_DEFAULT_WEIGHT;
    backend->effective_weight = backend->weight;
    backend->healthy = 1;

    /* Set as current backend for potential additional options */
    ctx->current_backend = backend;

    return 0;
}

/* Appends *backend to the rule's array, taking over its contents. On failure
   the caller still owns them. */
static int append_backend(RuleInfo *rule, BackendInfo const *backend)
{
    if (rule->backend_count >= rule->backend_capacity) {
        int new_cap = rule->backend_capacity ? rule->backend_capacity * 2 : 4;
        if (new_cap > LB_MAX_BACKENDS_PER_RULE)
            new_cap = LB_MAX_BACKENDS_PER_RULE;
        if (rule->backend_count >= new_cap) {
            logError("Too many backends for rule %s (max %d)\n",
                     rule->name ? rule->name : "unnamed", LB_MAX_BACKENDS_PER_RULE);
            return -1;
        }
        BackendInfo *new_backends = realloc(rule->backends, (size_t)new_cap * sizeof(BackendInfo));
        if (!new_backends) {
            logError("out of memory adding backend to rule %s\n", rule->name ? rule->name : "unnamed");
            return -1;
        }
        rule->backends = new_backends;
        rule->backend_capacity = new_cap;
    }
    rule->backends[rule->backend_count++] = *backend;
    return 0;
}

/* Expand backend when DNS returns multiple IPs
 * Returns: 1 if expansion occurred, 0 if single IP or disabled, -1 on error. On error the backends
 * appended so far stay in the rule (its owner frees them); the template is never modified. */
static int expand_backend_multi_ip(RuleInfo *rule, BackendInfo *template_backend,
                                    struct addrinfo *ai_list, const char *hostname,
                                    int dns_multi_ip_expand, DnsProtoFilter dns_multi_ip_proto)
{
    if (!dns_multi_ip_expand)
        return 0;  /* Feature disabled */

    /* Count IPs matching the protocol filter */
    int ip_count = 0;
    int total_ips = 0;
    for (struct addrinfo *ai = ai_list; ai; ai = ai->ai_next) {
        total_ips++;
        if (dns_proto_accepts(dns_multi_ip_proto, ai->ai_family))
            ip_count++;
    }

    if (ip_count <= 1)
        return 0;  /* Single IP after filtering - no expansion needed */

    /* Log expansion */
    if (total_ips != ip_count) {
        const char *filter = (dns_multi_ip_proto == DNS_PROTO_IPV4) ? "IPv4" :
                            (dns_multi_ip_proto == DNS_PROTO_IPV6) ? "IPv6" : "any";
        logInfo("DNS for %s resolved to %d IPs (%d after %s filter), expanding to separate backends\n",
                hostname, total_ips, ip_count, filter);
    } else {
        logInfo("DNS for %s resolved to %d IPs, expanding to separate backends\n",
                hostname, ip_count);
    }

    /* Expand: create one backend per IP (filtered). A backend that cannot be created fails the
       whole load: a silently shorter backend list is not the configuration that was written. */
    int backend_idx = 0;
    for (struct addrinfo *cur = ai_list; cur; cur = cur->ai_next) {
        if (!dns_proto_accepts(dns_multi_ip_proto, cur->ai_family))
            continue;

        /* Settings (weight, timeouts, ...) come from the template. Every pointer the template owns
           is cleared before anything can fail, so cleaning up the copy never frees its memory. */
        BackendInfo b = *template_backend;
        b.name = b.host = b.port = b.unixPath = b.host_saved = b.port_saved = b.dns_parent_name = NULL;
        b.addrInfo = b.sourceAddrInfo = NULL;
        b.addrInfo_is_dup = b.sourceAddrInfo_is_dup = 1;
        b.dns_target = NULL;

        char name_buf[300];     /* host names are at most 255 bytes */
        snprintf(name_buf, sizeof(name_buf), "%s[%d]", hostname, backend_idx);
        b.name = strdup(name_buf);
        b.addrInfo = lb_dup_addrinfo(cur);
        b.dns_parent_name = strdup(hostname);
        b.host = strdup(hostname);
        b.host_saved = strdup(hostname);
        if (template_backend->port) {
            b.port = strdup(template_backend->port);
            b.port_saved = strdup(template_backend->port);
        }
        if (template_backend->sourceAddrInfo)
            b.sourceAddrInfo = lb_dup_addrinfo(template_backend->sourceAddrInfo);
        b.is_implicit = 1;
        b.dns_ip_index = backend_idx;
        b.dns_proto = dns_multi_ip_proto;

        if (!b.name || !b.addrInfo || !b.dns_parent_name || !b.host || !b.host_saved
            || (template_backend->port && (!b.port || !b.port_saved))
            || (template_backend->sourceAddrInfo && !b.sourceAddrInfo)) {
            logError("out of memory expanding backend %s\n", name_buf);
            lb_backend_cleanup(&b);
            return -1;
        }

        char ip_buf[INET6_ADDRSTRLEN];
        format_addr_ip(b.addrInfo, ip_buf, sizeof(ip_buf));
        logInfo("  Created implicit backend %s -> %s\n", name_buf, ip_buf);

        if (append_backend(rule, &b) != 0) {
            lb_backend_cleanup(&b);
            return -1;
        }
        backend_idx++;
    }

    return 1;  /* Expansion occurred */
}

/* Records the current backend in its rule. Host names are resolved only after
   the whole document is parsed (resolve_rule_backends()): YAML mappings have
   no order, so global dns_multi_ip_* settings and the rule's bind protocol may
   appear after the backend that depends on them. */
static int add_backend_to_rule(ParserContext *ctx)
{
    if (!ctx->current_rule || !ctx->current_backend)
        return 0;

    RuleInfo *rule = ctx->current_rule;
    BackendInfo *backend = ctx->current_backend;
    ctx->current_backend = NULL;

    /* Validate backend has either host or unixPath */
    if (!backend->host && !backend->unixPath) {
        logError("Backend must have a 'dest' field with address\n");
        lb_backend_cleanup(backend);
        free(backend);
        return -1;
    }

    /* Set default weight if not specified */
    if (backend->weight <= 0)
        backend->weight = LB_DEFAULT_WEIGHT;
    backend->effective_weight = backend->weight;

    if (append_backend(rule, backend) != 0) {
        lb_backend_cleanup(backend);
        free(backend);
        return -1;
    }
    /* The array owns the contents now */
    free(backend);
    return 0;
}

/* Resolves the rule's backend host names with the final configuration and
   expands multi-IP names. Runs after parsing, before complete_rule(). */
static int resolve_rule_backends(YamlConfig const *config, RuleInfo *rule)
{
    BackendInfo *pending = rule->backends;
    int count = rule->backend_count;
    int error = 0;

    rule->backends = NULL;
    rule->backend_count = 0;
    rule->backend_capacity = 0;

    /* Backends inherit the protocol of the rule's (first) listener */
    int protocol = rule->listener_count > 0 && rule->listeners[0]->handle_type == UV_UDP ? IPPROTO_UDP : IPPROTO_TCP;

    for (int i = 0; i < count; i++) {
        BackendInfo *backend = &pending[i];
        if (error) {
            lb_backend_cleanup(backend);
            continue;
        }
        if (backend->host && !backend->unixPath) {
            backend->protocol = protocol;
            /* dns_multi_ip_proto selects the address family of every host name while
               multi-IP handling is on, also when only one address remains, and DNS
               refresh keeps using the same filter. Literal addresses are never filtered. */
            DnsProtoFilter filter = config->dns_multi_ip_expand && !isIpAddress(backend->host)
                ? config->dns_multi_ip_proto : DNS_PROTO_ANY;
            backend->dns_proto = filter;
            struct addrinfo *ai = NULL;
            if (getAddrInfoWithProto(backend->host, backend->port, protocol, &ai) != 0) {
                lb_backend_cleanup(backend);
                error = 1;
                continue;
            }
            int expanded = expand_backend_multi_ip(rule, backend, ai, backend->host,
                                                   config->dns_multi_ip_expand, config->dns_multi_ip_proto);
            if (expanded != 0) {
                /* Implicit backends were appended (or failed); the template is no longer needed */
                lb_backend_cleanup(backend);
                freeaddrinfo(ai);
                if (expanded < 0)
                    error = 1;
                continue;
            }
            /* Connecting to a family the filter excludes (e.g. IPv6 on a network
               without IPv6 routing) is what the filter exists to prevent. */
            struct addrinfo *chosen = NULL;
            for (struct addrinfo *cur = ai; cur && !chosen; cur = cur->ai_next)
                if (dns_proto_accepts(filter, cur->ai_family))
                    chosen = cur;
            if (!chosen) {
                logError("rule '%s': %s has no %s address (dns_multi_ip_proto); use 'ipv6' or 'any' if intended\n",
                         rule->name ? rule->name : "unnamed", backend->host,
                         filter == DNS_PROTO_IPV6 ? "IPv6" : "IPv4");
                freeaddrinfo(ai);
                lb_backend_cleanup(backend);
                error = 1;
                continue;
            }
            backend->addrInfo = lb_dup_addrinfo(chosen);
            backend->addrInfo_is_dup = 1;
            freeaddrinfo(ai);
            if (!backend->addrInfo) {
                logError("out of memory resolving backend %s\n", backend->host);
                lb_backend_cleanup(backend);
                error = 1;
                continue;
            }
            backend->is_implicit = 0;
            backend->dns_parent_name = NULL;
            backend->host_saved = strdup(backend->host);
            backend->port_saved = backend->port ? strdup(backend->port) : NULL;
            if (!backend->host_saved || (backend->port && !backend->port_saved)) {
                logError("out of memory saving backend host/port\n");
                lb_backend_cleanup(backend);
                error = 1;
                continue;
            }
        }
        if (append_backend(rule, backend) != 0) {
            lb_backend_cleanup(backend);
            error = 1;
        }
    }
    free(pending);

    if (!error && rule->backend_count == 0) {
        logError("Rule '%s' has no usable backends\n", rule->name ? rule->name : "unnamed");
        error = 1;
    }
    return error ? -1 : 0;
}

/* Steps that depend on the resolved (and possibly expanded) backend list.
   Runs after resolve_rule_backends(). */
static int complete_rule(RuleInfo *rule)
{
    /* Auto-generate backend names if not specified */
    for (int i = 0; i < rule->backend_count; i++) {
        if (!rule->backends[i].name) {
            char auto_name[256];
            snprintf(auto_name, sizeof(auto_name), "%s-backend-%d", rule->name, i + 1);
            rule->backends[i].name = strdup(auto_name);
            if (!rule->backends[i].name) {
                logError("out of memory generating backend name\n");
                return -1;
            }
        }
    }

    /* Set default algorithm if multiple backends and none specified */
    if (rule->backend_count > 1 && rule->algorithm == LB_NONE)
        rule->algorithm = LB_ROUND_ROBIN;

    /* Create affinity table if needed */
    if (rule->affinity_ttl > 0) {
        rule->affinity_table = affinity_table_create(rule->affinity_max_entries, rule->affinity_ttl);
    }

    /* Update stats (total_weight, healthy_count) */
    lb_rule_update_stats(rule);

    /* Warn if LB options on single backend */
    if (rule->backend_count == 1 && rule->algorithm != LB_NONE) {
        logWarning("Rule '%s' has load_balancing options but only one backend - options ignored\n",
                   rule->name ? rule->name : "unnamed");
        rule->algorithm = LB_NONE;
    }

    return 0;
}

/* Finalize current rule (end of its YAML mapping): checks that need no DNS */
static int finalize_rule(ParserContext *ctx)
{
    if (!ctx->current_rule)
        return 0;

    RuleInfo *rule = ctx->current_rule;

    /* Finalize any pending backend */
    if (ctx->current_backend)
        add_backend_to_rule(ctx);

    /* Validate rule has a name */
    if (!rule->name || rule->name[0] == '\0') {
        logError("Rule missing required 'name' field\n");
        return -1;
    }

    /* Check for duplicate rule names */
    YamlConfig *config = ctx->config;
    for (int i = 0; i < config->rule_count; i++) {
        if (config->rules[i].name && strcmp(config->rules[i].name, rule->name) == 0) {
            logError("Duplicate rule name: '%s'\n", rule->name);
            return -1;
        }
    }

    /* Validate rule has at least one listener and one backend */
    if (rule->listener_count == 0) {
        logError("Rule '%s' has no bind addresses\n", rule->name);
        return -1;
    }
    if (rule->backend_count == 0) {
        logError("Rule '%s' has no backends\n", rule->name);
        return -1;
    }

    /* Validate: UDP cannot be used with Unix socket backends */
    int has_udp_listener = 0;
    for (int i = 0; i < rule->listener_count; i++) {
        if (rule->listeners[i]->handle_type == UV_UDP) {
            has_udp_listener = 1;
            break;
        }
    }
    if (has_udp_listener) {
        for (int i = 0; i < rule->backend_count; i++) {
            if (rule->backends[i].unixPath) {
                logError("Rule '%s': UDP cannot forward to Unix socket backend\n", rule->name);
                return -1;
            }
        }
    }

    /* Re-propagate rule settings to listeners (handles YAML key ordering) */
    for (int i = 0; i < rule->listener_count; i++) {
        ServerInfo *srv = rule->listeners[i];
        srv->keepalive = rule->keepalive;
        srv->connectTimeout = rule->connect_timeout;
        srv->maxPendingBuffers = rule->max_pending_buffers;
        srv->serverTimeout = rule->timeout > 0 ? rule->timeout : RINETD_DEFAULT_UDP_TIMEOUT;
        srv->socketMode = rule->socketMode;
        /* mode is applied through the umask at bind, which only a socket file has: say so instead of ignoring it */
        if (rule->socketMode >= 0 && srv->handle_type == UV_NAMED_PIPE && srv->fromIsAbstract)
            logWarning("rule '%s': mode is ignored for abstract socket %s: abstract sockets have no permissions, any local process can connect\n",
                       rule->name, srv->fromUnixPath);
        else if (rule->socketMode >= 0 && srv->handle_type != UV_NAMED_PIPE)
            logWarning("rule '%s': mode is ignored for TCP/UDP listener %s: it applies only to Unix socket listeners\n", rule->name,
                       srv->fromHost);
        /* Applied as given, but almost certainly a mistake: 0 used to mean "not set" and fell back to the umask */
        else if (rule->socketMode >= 0 && (rule->socketMode & 0777) == 0 && srv->handle_type == UV_NAMED_PIPE)
            logWarning("rule '%s': mode %04o gives socket %s no permissions: only root (CAP_DAC_OVERRIDE) can connect\n",
                       rule->name, (unsigned)rule->socketMode, srv->fromUnixPath);
    }

    /* Until a backend is selected (refused connections, no backend available) the connection
       log names the rule: any one backend would claim a destination that was never contacted. */
    for (int i = 0; i < rule->listener_count; i++) {
        ServerInfo *srv = rule->listeners[i];
        srv->logRuleName = make_log_rule_name(rule->name);
        if (!srv->logRuleName) {
            logError("out of memory\n");
            return -1;
        }
    }

    /* Add rule to config */
    if (config->rule_count >= config->rule_capacity) {
        int new_cap = config->rule_capacity ? config->rule_capacity * 2 : 8;
        RuleInfo *new_rules = realloc(config->rules, new_cap * sizeof(RuleInfo));
        if (!new_rules)
            return -1;
        config->rules = new_rules;
        config->rule_capacity = new_cap;
    }

    config->rules[config->rule_count] = *rule;
    config->rule_count++;

    free(rule);
    ctx->current_rule = NULL;

    return 0;
}

static void clear_key(ParserContext *ctx)
{
    free(ctx->current_key);
    ctx->current_key = NULL;
}

static void set_key(ParserContext *ctx, const char *value, ParserState next)
{
    free(ctx->current_key);
    ctx->current_key = config_strdup(ctx, value, 64, "key");
    if (!ctx->current_key)
        return;
    ctx->state = next;
}

static int key_is(const ParserContext *ctx, const char *name)
{
    return ctx->current_key && strcmp(ctx->current_key, name) == 0;
}

static int is_null_scalar(const yaml_event_t *event)
{
    if (event->data.scalar.style != YAML_PLAIN_SCALAR_STYLE)
        return 0;
    const char *v = (const char *)event->data.scalar.value;
    return v[0] == '\0' || strcmp(v, "~") == 0 || strcmp(v, "null") == 0 || strcmp(v, "Null") == 0
        || strcmp(v, "NULL") == 0;
}

/* Only 'allow' and 'deny' are valid inside an access block; a misspelt key
   must not be ignored, or the restriction it carries would silently vanish. */
static int select_access_type(ParserContext *ctx, int global)
{
    if (key_is(ctx, "allow")) {
        ctx->current_rule_type = allowRule;
        return 0;
    }
    if (key_is(ctx, "deny")) {
        ctx->current_rule_type = denyRule;
        return 0;
    }
    yaml_fail(ctx, "unknown key '%s' in %saccess (expected 'allow' or 'deny')",
              ctx->current_key ? ctx->current_key : "", global ? "global." : "");
    return -1;
}

/* Compile and store one allow/deny pattern. Per-rule patterns go straight to
   config->acl (a rule's entries must stay contiguous there); global ones are kept
   aside and prepended after the whole file has been parsed. */
static void add_access_pattern(ParserContext *ctx, const char *value, int global)
{
    Rule r = { .type = ctx->current_rule_type };
    char err[128];
    if (addr_pattern_compile(value, &r.matcher, err, sizeof(err)) != 0) {
        yaml_fail(ctx, "invalid %s pattern '%s': %s",
                  ctx->current_rule_type == allowRule ? "allow" : "deny", value, err);
        return;
    }
    r.pattern = strdup(value);
    if (!r.pattern) {
        yaml_fail(ctx, "out of memory for access rule pattern");
        return;
    }

    if (global) {
        YamlConfig *config = ctx->config;
        if (config->global_rules_count >= config->global_rules_capacity) {
            int new_cap = config->global_rules_capacity ? config->global_rules_capacity * 2 : 8;
            Rule *tmp = realloc(config->global_rules, new_cap * sizeof(Rule));
            if (!tmp) {
                free(r.pattern);
                yaml_fail(ctx, "out of memory for global access rules");
                return;
            }
            config->global_rules = tmp;
            config->global_rules_capacity = new_cap;
        }
        config->global_rules[config->global_rules_count++] = r;
        return;
    }

    YamlConfig *config = ctx->config;
    Rule *tmp = realloc(config->acl, (size_t)(config->acl_count + 1) * sizeof(Rule));
    if (!tmp) {
        free(r.pattern);
        yaml_fail(ctx, "out of memory for access rules");
        return;
    }
    config->acl = tmp;
    config->acl[config->acl_count] = r;
    if (ctx->current_rule->rulesCount == 0)
        ctx->current_rule->rulesStart = config->acl_count;
    ctx->current_rule->rulesCount++;
    config->acl_count++;
}

/* Process a scalar value based on current state */
static void process_scalar(ParserContext *ctx, const char *value)
{
    if (ctx->error)
        return;

    switch (ctx->state) {
        case STATE_GLOBAL_KEY: {
            if (!ctx->current_key)
                break;

            int val;
            char err_msg[256];

            if (strcmp(ctx->current_key, "buffer_size") == 0) {
                val = parse_int_strict(value, 1024, 1024*1024, "buffer_size", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->buffer_size = val;
                }
            } else if (strcmp(ctx->current_key, "dns_refresh") == 0) {
                val = parse_int_strict(value, 0, 86400*7, "dns_refresh", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->dns_refresh = val;
                }
            } else if (strcmp(ctx->current_key, "log_file") == 0) {
                free(ctx->config->log_file);
                ctx->config->log_file = config_strdup(ctx, value, 4096, "log_file");
            } else if (strcmp(ctx->current_key, "pid_file") == 0) {
                free(ctx->config->pid_file);
                ctx->config->pid_file = config_strdup(ctx, value, 4096, "pid_file");
            } else if (strcmp(ctx->current_key, "log_common") == 0) {
                ctx->config->log_common = parse_bool(value, 0);
            } else if (strcmp(ctx->current_key, "max_udp_connections") == 0) {
                val = parse_int_strict(value, 100, 1000000, "max_udp_connections", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->max_udp_connections = val;
                }
            } else if (strcmp(ctx->current_key, "listen_backlog") == 0) {
                val = parse_int_strict(value, 1, 65535, "listen_backlog", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->listen_backlog = val;
                }
            } else if (strcmp(ctx->current_key, "pool_min_free") == 0) {
                val = parse_int_strict(value, 0, 100000, "pool_min_free", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->pool_min_free = val;
                }
            } else if (strcmp(ctx->current_key, "pool_max_free") == 0) {
                val = parse_int_strict(value, 0, 100000, "pool_max_free", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->pool_max_free = val;
                }
            } else if (strcmp(ctx->current_key, "pool_trim_delay") == 0) {
                val = parse_int_strict(value, 0, 3600000, "pool_trim_delay", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->pool_trim_delay = val;
                }
            } else if (strcmp(ctx->current_key, "connect_timeout") == 0) {
                val = parse_int_strict(value, 0, 86400, "connect_timeout", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->connect_timeout = val;
                }
            } else if (strcmp(ctx->current_key, "max_pending_buffers") == 0) {
                val = parse_int_strict(value, 0, RINETD_MAX_PENDING_BUFFERS_LIMIT, "max_pending_buffers", err_msg,
                                       sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->max_pending_buffers = val;
                }
            } else if (strcmp(ctx->current_key, "max_memory") == 0) {
                if (parse_size_strict(value, &ctx->config->max_memory, "max_memory", err_msg, sizeof(err_msg)) != 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                }
            } else if (strcmp(ctx->current_key, "dns_multi_ip_expand") == 0) {
                ctx->config->dns_multi_ip_expand = parse_bool(value, 1);
            } else if (strcmp(ctx->current_key, "dns_multi_ip_proto") == 0) {
                /* A typo here would silently change which addresses receive traffic */
                if (parse_dns_proto_filter(value, &ctx->config->dns_multi_ip_proto) != 0)
                    yaml_fail(ctx, "invalid dns_multi_ip_proto '%s' (must be 'ipv4', 'ipv6' or 'any')", value);
            } else if (strcmp(ctx->current_key, "stats_log_interval") == 0) {
                val = parse_int_strict(value, 0, 86400, "stats_log_interval", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->stats_log_interval = val;
                }
            } else if (strcmp(ctx->current_key, "status") == 0 || strcmp(ctx->current_key, "access") == 0) {
                /* An empty block is harmless; any other scalar means the intended settings would be lost */
                if (!ctx->value_is_null)
                    yaml_fail(ctx, "'global.%s' must be a mapping", ctx->current_key);
            } else {
                logWarning("Unknown global option at line %zu: %s\n", ctx->line, ctx->current_key);
            }

            free(ctx->current_key);
            ctx->current_key = NULL;
            ctx->state = STATE_GLOBAL;
            break;
        }

        case STATE_STATUS_KEY: {
            if (!ctx->current_key)
                break;

            int val;
            char err_msg[256];

            if (strcmp(ctx->current_key, "enabled") == 0) {
                ctx->config->status.enabled = parse_bool(value, 0);
            } else if (strcmp(ctx->current_key, "file") == 0) {
                free(ctx->config->status.file);
                ctx->config->status.file = config_strdup(ctx, value, 4096, "status.file");
            } else if (strcmp(ctx->current_key, "interval") == 0) {
                val = parse_int_strict(value, 1, 86400, "status.interval", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->config->status.interval = val;
                }
            } else if (strcmp(ctx->current_key, "mode") == 0) {
                /* No setuid, setgid or sticky bits on a data file */
                int m = parse_octal_mode(value, 0777);
                if (m < 0) {
                    logError("invalid status.mode: %s (must be octal 0-777)\n", value);
                    ctx->error = 1;
                } else {
                    ctx->config->status.mode = m;
                }
            } else if (strcmp(ctx->current_key, "format") == 0) {
                if (strcasecmp(value, "json") == 0)
                    ctx->config->status.format_json = 1;
                else if (strcasecmp(value, "text") == 0)
                    ctx->config->status.format_json = 0;
                else
                    logWarning("Unknown status format: %s (using json)\n", value);
            } else {
                logWarning("Unknown status option at line %zu: %s\n", ctx->line, ctx->current_key);
            }

            free(ctx->current_key);
            ctx->current_key = NULL;
            ctx->state = STATE_STATUS;
            break;
        }

        case STATE_RULE_KEY:
            if (!ctx->current_key || !ctx->current_rule)
                break;

            if (strcmp(ctx->current_key, "name") == 0) {
                free(ctx->current_rule->name);
                ctx->current_rule->name = config_strdup(ctx, value, 256, "rule name");
            } else if (strcmp(ctx->current_key, "bind") == 0) {
                /* Single bind address as scalar */
                if (add_listener_to_rule(ctx, value) != 0)
                    ctx->error = 1;
            } else if (strcmp(ctx->current_key, "timeout") == 0) {
                char err_msg[256];
                int val = parse_int_strict(value, 1, 86400, "timeout", err_msg, sizeof(err_msg));
                if (val < 0) { logError("%s\n", err_msg); ctx->error = 1; }
                else ctx->current_rule->timeout = val;
            } else if (strcmp(ctx->current_key, "keepalive") == 0) {
                ctx->current_rule->keepalive = parse_bool(value, 1);
            } else if (strcmp(ctx->current_key, "dns_refresh") == 0) {
                /* Default for the rule's backends; a backend's own dns_refresh wins */
                char err_msg[256];
                int val = parse_int_strict(value, 0, 86400*7, "dns_refresh", err_msg, sizeof(err_msg));
                if (val < 0) { logError("%s\n", err_msg); ctx->error = 1; }
                else ctx->current_rule->dns_refresh_period = val;
            } else if (strcmp(ctx->current_key, "connect_timeout") == 0) {
                char err_msg[256];
                int val = parse_int_strict(value, 0, 86400, "connect_timeout", err_msg, sizeof(err_msg));
                if (val < 0) { logError("%s\n", err_msg); ctx->error = 1; }
                else ctx->current_rule->connect_timeout = val;
            } else if (strcmp(ctx->current_key, "max_pending_buffers") == 0) {
                char err_msg[256];
                int val = parse_int_strict(value, 0, RINETD_MAX_PENDING_BUFFERS_LIMIT, "max_pending_buffers", err_msg,
                                           sizeof(err_msg));
                if (val < 0) { logError("%s\n", err_msg); ctx->error = 1; }
                else ctx->current_rule->max_pending_buffers = val;
            } else if (strcmp(ctx->current_key, "mode") == 0) {
                int m = parse_octal_mode(value, 07777);
                if (m < 0) {
                    logError("invalid socket mode: %s (must be octal 0-7777)\n", value);
                    ctx->error = 1;
                } else {
                    ctx->current_rule->socketMode = m;
                }
            } else if (strcmp(ctx->current_key, "connect") == 0) {
                /* Single connect destination as scalar: connect: "host:port/proto" */
                if (add_backend_from_dest(ctx, value) != 0 || add_backend_to_rule(ctx) != 0)
                    ctx->error = 1;
            } else if (strcmp(ctx->current_key, "access") == 0 || strcmp(ctx->current_key, "load_balancing") == 0) {
                if (!ctx->value_is_null)
                    yaml_fail(ctx, "'%s' must be a mapping", ctx->current_key);
            } else {
                logWarning("Unknown rule option at line %zu: %s\n", ctx->line, ctx->current_key);
            }

            free(ctx->current_key);
            ctx->current_key = NULL;
            ctx->state = STATE_RULE;
            break;

        case STATE_BIND_LIST:
            if (add_listener_to_rule(ctx, value) != 0)
                ctx->error = 1;
            break;

        case STATE_BACKEND_KEY:
            if (!ctx->current_key || !ctx->current_backend)
                break;

            if (strcmp(ctx->current_key, "name") == 0) {
                free(ctx->current_backend->name);
                ctx->current_backend->name = config_strdup(ctx, value, 256, "backend name");
            } else if (strcmp(ctx->current_key, "dest") == 0) {
                /* Parse destination address: "host:port/proto" or "unix:path" */
                char *host = NULL, *port = NULL;
                int protocol = IPPROTO_TCP;
                if (parse_address_string(value, &host, &port, &protocol) == 0) {
                    if (isUnixSocketPath(host)) {
                        char *path = NULL;
                        int is_abstract = 0;
                        if (parseUnixSocketPath(host, &path, &is_abstract) == 0) {
                            ctx->current_backend->unixPath = path;
                            ctx->current_backend->isAbstract = is_abstract;
                        } else {
                            logError("Invalid Unix socket path: %s\n", host);
                            ctx->error = 1;
                        }
                        free(host);
                    } else {
                        ctx->current_backend->host = host;
                        ctx->current_backend->port = port;
                        ctx->current_backend->protocol = protocol;
                    }
                } else {
                    logError("Invalid dest address: %s\n", value);
                    ctx->error = 1;
                }
            } else if (strcmp(ctx->current_key, "weight") == 0) {
                char err_msg[256];
                int val = parse_int_strict(value, 1, 100, "weight", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->current_backend->weight = val;
                }
            } else if (strcmp(ctx->current_key, "dns_refresh") == 0) {
                char err_msg[256];
                int val = parse_int_strict(value, 0, 86400*7, "dns_refresh", err_msg, sizeof(err_msg));
                if (val < 0) { logError("%s\n", err_msg); ctx->error = 1; }
                else ctx->current_backend->dns_refresh_period = val;
            } else if (strcmp(ctx->current_key, "src") == 0) {
                /* Source address for outgoing connections */
                int protocol = IPPROTO_TCP;
                struct addrinfo *ai = NULL;
                if (getAddrInfoWithProto((char *)value, NULL, protocol, &ai) == 0)
                    ctx->current_backend->sourceAddrInfo = ai;
            } else {
                logWarning("Unknown backend option at line %zu: %s\n", ctx->line, ctx->current_key);
            }

            free(ctx->current_key);
            ctx->current_key = NULL;
            ctx->state = STATE_BACKEND;
            break;

        case STATE_LB_KEY: {
            if (!ctx->current_key || !ctx->current_rule)
                break;

            int val;
            char err_msg[256];

            if (strcmp(ctx->current_key, "algorithm") == 0) {
                LbAlgorithm algo = lb_parse_algorithm(value);
                if (algo == LB_INVALID)
                    ctx->error = 1;
                else
                    ctx->current_rule->algorithm = algo;
            } else if (strcmp(ctx->current_key, "health_threshold") == 0) {
                val = parse_int_strict(value, 1, 100, "health_threshold", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->current_rule->health_threshold = val;
                }
            } else if (strcmp(ctx->current_key, "recovery_timeout") == 0) {
                val = parse_int_strict(value, 1, 86400, "recovery_timeout", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->current_rule->recovery_timeout = val;
                }
            } else if (strcmp(ctx->current_key, "affinity_ttl") == 0) {
                val = parse_int_strict(value, 0, 86400*30, "affinity_ttl", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->current_rule->affinity_ttl = val;
                }
            } else if (strcmp(ctx->current_key, "affinity_max_entries") == 0) {
                val = parse_int_strict(value, 100, 10000000, "affinity_max_entries", err_msg, sizeof(err_msg));
                if (val < 0) {
                    logError("%s\n", err_msg);
                    ctx->error = 1;
                } else {
                    ctx->current_rule->affinity_max_entries = val;
                }
            } else {
                logWarning("Unknown load_balancing option at line %zu: %s\n", ctx->line, ctx->current_key);
            }

            free(ctx->current_key);
            ctx->current_key = NULL;
            ctx->state = STATE_LOAD_BALANCING;
            break;
        }

        case STATE_ACCESS_LIST:
            add_access_pattern(ctx, value, 0);
            break;

        case STATE_GLOBAL_ACCESS_LIST:
            add_access_pattern(ctx, value, 1);
            break;

        case STATE_ACCESS_KEY:
        case STATE_GLOBAL_ACCESS_KEY: {
            /* Single pattern given as a scalar instead of a list; null is an empty list */
            int global = ctx->state == STATE_GLOBAL_ACCESS_KEY;
            if (select_access_type(ctx, global) == 0 && !ctx->value_is_null)
                add_access_pattern(ctx, value, global);
            clear_key(ctx);
            ctx->state = global ? STATE_GLOBAL_ACCESS : STATE_ACCESS;
            break;
        }

        default:
            break;
    }
}

/* Keys that only the main configuration file may contain */
static int main_file_only(ParserContext *ctx, char const *key)
{
    if (!ctx->included)
        return 0;
    yaml_fail(ctx, "'%s' is allowed only in the main configuration file (included files may contain only 'rules')", key);
    return 1;
}

static int add_include_pattern(ParserContext *ctx, char const *pattern)
{
    if (!pattern || !*pattern) {
        yaml_fail(ctx, "empty include pattern");
        return -1;
    }
    char **list = realloc(ctx->includes, sizeof(*list) * (size_t)(ctx->include_count + 1));
    char *copy = list ? strdup(pattern) : NULL;
    if (list)
        ctx->includes = list;
    if (!copy) {
        yaml_fail(ctx, "out of memory");
        return -1;
    }
    ctx->includes[ctx->include_count++] = copy;
    return 0;
}

static const char *state_name(ParserState state)
{
    switch (state) {
        case STATE_INITIAL:             return "document";
        case STATE_ROOT:                return "top level";
        case STATE_GLOBAL:
        case STATE_GLOBAL_KEY:          return "global";
        case STATE_STATUS:
        case STATE_STATUS_KEY:          return "global.status";
        case STATE_RULES:               return "rules list";
        case STATE_RULE:
        case STATE_RULE_KEY:            return "rule";
        case STATE_BACKENDS:            return "connect list";
        case STATE_BACKEND:
        case STATE_BACKEND_KEY:         return "connect entry";
        case STATE_BIND_LIST:           return "bind list";
        case STATE_LOAD_BALANCING:
        case STATE_LB_KEY:              return "load_balancing";
        case STATE_ACCESS:
        case STATE_ACCESS_KEY:
        case STATE_ACCESS_LIST:         return "access";
        case STATE_GLOBAL_ACCESS:
        case STATE_GLOBAL_ACCESS_KEY:
        case STATE_GLOBAL_ACCESS_LIST:  return "global.access";
        case STATE_INCLUDE_LIST:        return "include";
    }
    return "configuration";
}

static const char *event_name(yaml_event_type_t type)
{
    switch (type) {
        case YAML_MAPPING_START_EVENT:  return "mapping";
        case YAML_MAPPING_END_EVENT:    return "end of mapping";
        case YAML_SEQUENCE_START_EVENT: return "list";
        case YAML_SEQUENCE_END_EVENT:   return "end of list";
        case YAML_SCALAR_EVENT:         return "scalar value";
        default:                        return "element";
    }
}

/* The parser is a flat state machine without a node stack, so it cannot skip
   a subtree it does not understand: every event it does not expect would be
   misread in the wrong state (which used to drop access rules and whole rule
   lists silently). Any such event therefore aborts loading. */
static int unexpected_event(ParserContext *ctx, const yaml_event_t *event)
{
    if (event->type == YAML_ALIAS_EVENT)
        yaml_fail(ctx, "YAML aliases are not supported");
    else if (ctx->current_key)
        yaml_fail(ctx, "unexpected %s for key '%s' in %s", event_name(event->type), ctx->current_key,
                  state_name(ctx->state));
    else
        yaml_fail(ctx, "unexpected %s in %s", event_name(event->type), state_name(ctx->state));
    return -1;
}

/* Process YAML events */
static int process_event(ParserContext *ctx, yaml_event_t *event)
{
    if (ctx->error)
        return -1;

    ctx->line = event->start_mark.line + 1;

    switch (event->type) {
        case YAML_STREAM_START_EVENT:
        case YAML_DOCUMENT_START_EVENT:
            ctx->state = STATE_INITIAL;
            return 0;

        case YAML_STREAM_END_EVENT:
        case YAML_DOCUMENT_END_EVENT:
            /* Finalize any pending rule */
            if (ctx->current_rule && finalize_rule(ctx) != 0)
                ctx->error = 1;
            return 0;

        case YAML_MAPPING_START_EVENT:
            switch (ctx->state) {
                case STATE_INITIAL:
                    ctx->state = STATE_ROOT;
                    return 0;
                case STATE_ROOT:
                    if (key_is(ctx, "global")) {
                        if (main_file_only(ctx, "global"))
                            return -1;
                        clear_key(ctx);
                        ctx->state = STATE_GLOBAL;
                        return 0;
                    }
                    break;
                case STATE_GLOBAL_KEY:
                    if (key_is(ctx, "status")) {
                        clear_key(ctx);
                        ctx->state = STATE_STATUS;
                        return 0;
                    }
                    if (key_is(ctx, "access")) {
                        clear_key(ctx);
                        ctx->state = STATE_GLOBAL_ACCESS;
                        return 0;
                    }
                    break;
                case STATE_RULES:
                    /* New rule */
                    ctx->current_rule = calloc(1, sizeof(RuleInfo));
                    if (!ctx->current_rule) {
                        logError("out of memory allocating rule\n");
                        ctx->error = 1;
                        return -1;
                    }
                    lb_rule_init(ctx->current_rule);
                    ctx->current_rule->max_pending_buffers = -1;
                    ctx->state = STATE_RULE;
                    return 0;
                case STATE_BACKENDS:
                    /* New backend */
                    if (ctx->current_backend && add_backend_to_rule(ctx) != 0) {
                        ctx->error = 1;
                        return -1;
                    }
                    ctx->current_backend = calloc(1, sizeof(BackendInfo));
                    if (!ctx->current_backend) {
                        logError("out of memory allocating backend\n");
                        ctx->error = 1;
                        return -1;
                    }
                    lb_backend_init(ctx->current_backend);
                    ctx->state = STATE_BACKEND;
                    return 0;
                case STATE_RULE_KEY:
                    if (key_is(ctx, "load_balancing")) {
                        clear_key(ctx);
                        ctx->state = STATE_LOAD_BALANCING;
                        return 0;
                    }
                    if (key_is(ctx, "access")) {
                        clear_key(ctx);
                        ctx->state = STATE_ACCESS;
                        return 0;
                    }
                    break;
                default:
                    break;
            }
            return unexpected_event(ctx, event);

        case YAML_MAPPING_END_EVENT:
            switch (ctx->state) {
                case STATE_GLOBAL:
                    ctx->state = STATE_ROOT;
                    return 0;
                case STATE_STATUS:
                    ctx->state = STATE_GLOBAL;
                    return 0;
                case STATE_RULE:
                    if (finalize_rule(ctx) != 0)
                        ctx->error = 1;
                    ctx->state = STATE_RULES;
                    return 0;
                case STATE_BACKEND:
                    if (add_backend_to_rule(ctx) != 0)
                        ctx->error = 1;
                    ctx->state = STATE_BACKENDS;
                    return 0;
                case STATE_LOAD_BALANCING:
                case STATE_ACCESS:
                    ctx->state = STATE_RULE;
                    return 0;
                case STATE_GLOBAL_ACCESS:
                    ctx->state = STATE_GLOBAL;
                    return 0;
                case STATE_ROOT:
                    if (ctx->current_key)
                        break;
                    ctx->state = STATE_INITIAL;
                    return 0;
                default:
                    break;
            }
            return unexpected_event(ctx, event);

        case YAML_SEQUENCE_START_EVENT:
            switch (ctx->state) {
                case STATE_ROOT:
                    if (key_is(ctx, "rules")) {
                        clear_key(ctx);
                        ctx->state = STATE_RULES;
                        return 0;
                    }
                    if (key_is(ctx, "include")) {
                        if (main_file_only(ctx, "include"))
                            return -1;
                        clear_key(ctx);
                        ctx->state = STATE_INCLUDE_LIST;
                        return 0;
                    }
                    break;
                case STATE_RULE_KEY:
                    if (key_is(ctx, "bind")) {
                        clear_key(ctx);
                        ctx->state = STATE_BIND_LIST;
                        return 0;
                    }
                    if (key_is(ctx, "connect")) {
                        clear_key(ctx);
                        ctx->state = STATE_BACKENDS;
                        return 0;
                    }
                    break;
                case STATE_ACCESS_KEY:
                case STATE_GLOBAL_ACCESS_KEY: {
                    int global = ctx->state == STATE_GLOBAL_ACCESS_KEY;
                    if (select_access_type(ctx, global) != 0)
                        return -1;
                    clear_key(ctx);
                    ctx->state = global ? STATE_GLOBAL_ACCESS_LIST : STATE_ACCESS_LIST;
                    return 0;
                }
                default:
                    break;
            }
            return unexpected_event(ctx, event);

        case YAML_SEQUENCE_END_EVENT:
            switch (ctx->state) {
                case STATE_RULES:
                case STATE_INCLUDE_LIST:
                    ctx->state = STATE_ROOT;
                    return 0;
                case STATE_BIND_LIST:
                    ctx->state = STATE_RULE;
                    return 0;
                case STATE_BACKENDS:
                    if (ctx->current_backend && add_backend_to_rule(ctx) != 0)
                        ctx->error = 1;
                    ctx->state = STATE_RULE;
                    return 0;
                case STATE_ACCESS_LIST:
                    ctx->state = STATE_ACCESS;
                    return 0;
                case STATE_GLOBAL_ACCESS_LIST:
                    ctx->state = STATE_GLOBAL_ACCESS;
                    return 0;
                default:
                    break;
            }
            return unexpected_event(ctx, event);

        case YAML_SCALAR_EVENT: {
            const char *value = (const char *)event->data.scalar.value;
            ctx->value_is_null = is_null_scalar(event);

            switch (ctx->state) {
                case STATE_ROOT:
                    if (!ctx->current_key) {
                        set_key(ctx, value, STATE_ROOT);
                        return 0;
                    }
                    /* Scalar value of a top-level key */
                    if (key_is(ctx, "global") || key_is(ctx, "rules"))
                        break;
                    if (key_is(ctx, "include")) {
                        if (main_file_only(ctx, "include") || add_include_pattern(ctx, value) != 0)
                            return -1;
                        clear_key(ctx);
                        return 0;
                    }
                    if (main_file_only(ctx, ctx->current_key))
                        return -1;
                    logWarning("Unknown root key at line %zu: %s\n", ctx->line, ctx->current_key);
                    clear_key(ctx);
                    return 0;
                case STATE_INCLUDE_LIST:
                    return add_include_pattern(ctx, value);
                case STATE_GLOBAL:
                    set_key(ctx, value, STATE_GLOBAL_KEY);
                    return 0;
                case STATE_STATUS:
                    set_key(ctx, value, STATE_STATUS_KEY);
                    return 0;
                case STATE_RULE:
                    set_key(ctx, value, STATE_RULE_KEY);
                    return 0;
                case STATE_BACKEND:
                    set_key(ctx, value, STATE_BACKEND_KEY);
                    return 0;
                case STATE_LOAD_BALANCING:
                    set_key(ctx, value, STATE_LB_KEY);
                    return 0;
                case STATE_ACCESS:
                    set_key(ctx, value, STATE_ACCESS_KEY);
                    return 0;
                case STATE_GLOBAL_ACCESS:
                    set_key(ctx, value, STATE_GLOBAL_ACCESS_KEY);
                    return 0;
                case STATE_GLOBAL_KEY:
                case STATE_STATUS_KEY:
                case STATE_RULE_KEY:
                case STATE_BIND_LIST:
                case STATE_BACKEND_KEY:
                case STATE_LB_KEY:
                case STATE_ACCESS_KEY:
                case STATE_ACCESS_LIST:
                case STATE_GLOBAL_ACCESS_KEY:
                case STATE_GLOBAL_ACCESS_LIST:
                    process_scalar(ctx, value);
                    return ctx->error ? -1 : 0;
                default:
                    break;
            }
            return unexpected_event(ctx, event);
        }

        case YAML_ALIAS_EVENT:
            return unexpected_event(ctx, event);

        default:
            return 0;
    }
}

static void free_rule_listeners(RuleInfo *rule)
{
    for (int j = 0; j < rule->listener_count; j++) {
        ServerInfo *srv = rule->listeners[j];
        free(srv->fromHost);
        free(srv->logRuleName);
        free(srv->fromUnixPath);
        if (srv->fromAddrInfo) freeaddrinfo(srv->fromAddrInfo);
        free(srv);
    }
    free(rule->listeners);
    rule->listeners = NULL;
    rule->listener_count = 0;
}

int yaml_config_is_legacy_file(const char *filename)
{
    if (!filename)
        return 0;

    size_t len = strlen(filename);
    return len >= 5 && strcasecmp(filename + len - 5, ".conf") == 0;
}

/* Parses one YAML file into ctx (main or included file) and closes it.
   Returns 0, or -1 with ctx->error set. */
static int parse_yaml_file(ParserContext *ctx, FILE *file, char const *filename)
{
    yaml_parser_t parser;
    yaml_event_t event;

    if (!yaml_parser_initialize(&parser)) {
        logError("Failed to initialize YAML parser\n");
        fclose(file);
        ctx->error = 1;
        return -1;
    }
    yaml_parser_set_input_file(&parser, file);
    ctx->file = filename;
    ctx->state = STATE_INITIAL;

    int done = 0;
    while (!done && !ctx->error) {
        if (!yaml_parser_parse(&parser, &event)) {
            logError("YAML parse error at %s:%zu: %s\n", filename, parser.problem_mark.line + 1,
                     parser.problem ? parser.problem : "unknown error");
            ctx->error = 1;
            break;
        }
        if (event.type == YAML_STREAM_END_EVENT)
            done = 1;
        process_event(ctx, &event);
        yaml_event_delete(&event);
    }

    yaml_parser_delete(&parser);
    fclose(file);
    return ctx->error ? -1 : 0;
}

#if !_WIN32
/* Upper bound on files pulled in by include patterns, so that an overly broad
   pattern (a typo) cannot turn into thousands of parse attempts. */
#define YAML_MAX_INCLUDED_FILES 1024

static int is_glob_pattern(char const *s)
{
    return strpbrk(s, "*?[{") != NULL;
}

/* Expands the include patterns of the main file and parses every match, in
   sorted order per pattern. Relative patterns are resolved against the main
   file's directory. Included files may only contain 'rules' (enforced by the
   parser), so they cannot change global settings, loosen global access rules
   or include further files. */
static int process_includes(ParserContext *ctx, char const *main_file)
{
    char base[PATH_MAX];
    snprintf(base, sizeof(base), "%s", main_file);
    char *slash = strrchr(base, '/');
    if (slash)
        slash[1] = '\0';
    else
        snprintf(base, sizeof(base), "./");

    /* Real paths of everything parsed so far: a file may be read only once */
    char **seen = NULL;
    int nseen = 0, error = 0, total = 0;
    char real[PATH_MAX];
    if (realpath(main_file, real)) {
        seen = malloc(sizeof(*seen));
        if (!seen || !(seen[0] = strdup(real))) {
            logError("out of memory processing includes\n");
            free(seen);
            return -1;
        }
        nseen = 1;
    }

    for (int p = 0; p < ctx->include_count && !error; p++) {
        char const *pattern = ctx->includes[p];
        char path[PATH_MAX];
        int n = pattern[0] == '/' ? snprintf(path, sizeof(path), "%s", pattern)
                                  : snprintf(path, sizeof(path), "%s%s", base, pattern);
        if (n < 0 || (size_t)n >= sizeof(path)) {
            logError("YAML config error: include pattern too long: %s\n", pattern);
            error = 1;
            break;
        }

        glob_t g;
#ifdef GLOB_BRACE
        int ret = glob(path, GLOB_BRACE, NULL, &g);
#else
        int ret = glob(path, 0, NULL, &g);
#endif
        if (ret == GLOB_NOMATCH) {
            /* An empty drop-in directory is normal; a named file that is missing is a mistake */
            if (is_glob_pattern(pattern)) {
                logWarning("include pattern matches no files: %s\n", path);
            } else {
                logError("YAML config error: included file not found: %s\n", path);
                error = 1;
            }
            continue;
        }
        if (ret != 0) {
            logError("YAML config error: cannot expand include pattern %s\n", path);
            error = 1;
            continue;
        }

        for (size_t i = 0; i < g.gl_pathc && !error; i++) {
            char const *match = g.gl_pathv[i];
            if (!realpath(match, real)) {
                logError("YAML config error: cannot resolve included file %s: %s\n", match, strerror(errno));
                error = 1;
                break;
            }
            struct stat st;
            if (stat(real, &st) != 0 || !S_ISREG(st.st_mode)) {
                if (is_glob_pattern(pattern))
                    continue;   /* e.g. a subdirectory matched by a wildcard */
                logError("YAML config error: included path is not a regular file: %s\n", match);
                error = 1;
                break;
            }
            for (int k = 0; k < nseen && !error; k++) {
                if (strcmp(seen[k], real) == 0) {
                    logError("YAML config error: %s is included more than once (or includes the main file)\n", match);
                    error = 1;
                }
            }
            if (error)
                break;
            if (++total > YAML_MAX_INCLUDED_FILES) {
                logError("YAML config error: more than %d included files\n", YAML_MAX_INCLUDED_FILES);
                error = 1;
                break;
            }
            char **grown = realloc(seen, sizeof(*seen) * (size_t)(nseen + 1));
            char *copy = grown ? strdup(real) : NULL;
            if (grown)
                seen = grown;
            if (!copy) {
                logError("out of memory processing includes\n");
                error = 1;
                break;
            }
            seen[nseen++] = copy;

            FILE *f = fopen(match, "r");
            if (!f) {
                logError("YAML config error: cannot open included file %s: %s\n", match, strerror(errno));
                error = 1;
                break;
            }
            logInfo("including configuration file: %s\n", match);
            ctx->included = 1;
            /* seen[] owns the path string, which outlives this parse */
            if (parse_yaml_file(ctx, f, copy) != 0)
                error = 1;
        }
        globfree(&g);
    }

    ctx->file = NULL;
    for (int k = 0; k < nseen; k++)
        free(seen[k]);
    free(seen);
    return error ? -1 : 0;
}
#else
static int process_includes(ParserContext *ctx, char const *main_file)
{
    (void)main_file;
    logError("YAML config error: include is not supported on this platform (%s)\n", ctx->includes[0]);
    return -1;
}
#endif

YamlConfig *yaml_config_parse(const char *filename)
{
    FILE *file = fopen(filename, "r");
    if (!file) {
        logError("Cannot open YAML config file: %s\n", filename);
        return NULL;
    }

    YamlConfig *config = calloc(1, sizeof(YamlConfig));
    if (!config) {
        fclose(file);
        return NULL;
    }

    /* Set defaults */
    config->buffer_size = RINETD_DEFAULT_BUFFER_SIZE;
    config->dns_refresh = RINETD_DEFAULT_DNS_REFRESH_PERIOD;
    config->max_udp_connections = RINETD_DEFAULT_MAX_UDP_CONNECTIONS;
    config->listen_backlog = RINETD_DEFAULT_LISTEN_BACKLOG;
    config->pool_min_free = RINETD_DEFAULT_POOL_MIN_FREE;
    config->pool_max_free = RINETD_DEFAULT_POOL_MAX_FREE;
    config->pool_trim_delay = RINETD_DEFAULT_POOL_TRIM_DELAY;

    /* Status reporting defaults */
    config->status.enabled = 0;
    config->status.file = NULL;
    config->status.interval = 30;
    config->status.format_json = 1;
    config->status.mode = RINETD_DEFAULT_STATUS_MODE;
    config->stats_log_interval = 60;

    /* Backend connect timeout */
    config->connect_timeout = RINETD_DEFAULT_CONNECT_TIMEOUT;

    config->max_pending_buffers = RINETD_DEFAULT_MAX_PENDING_BUFFERS;
    config->max_memory = 0;

    /* DNS multi-IP expansion (enabled by default for YAML) */
    config->dns_multi_ip_expand = 1;
    config->dns_multi_ip_proto = DNS_PROTO_IPV4;  /* Default: IPv4 only */

    ParserContext ctx = {
        .config = config,
        .state = STATE_INITIAL,
        .error = 0
    };

    int failed = parse_yaml_file(&ctx, file, filename) != 0;
    file = NULL;  /* closed by parse_yaml_file() */
    if (!failed && ctx.include_count > 0)
        failed = process_includes(&ctx, filename) != 0;

    for (int i = 0; i < ctx.include_count; i++)
        free(ctx.includes[i]);
    free(ctx.includes);

    if (failed) {
        /* Free uncommitted objects not yet added to config */
        free(ctx.current_key);
        if (ctx.current_backend) {
            lb_backend_cleanup(ctx.current_backend);
            free(ctx.current_backend);
        }
        if (ctx.current_rule) {
            /* lb_rule_cleanup() leaves listeners to their owner; this rule never got one */
            free_rule_listeners(ctx.current_rule);
            lb_rule_cleanup(ctx.current_rule);
            free(ctx.current_rule);
        }
        yaml_config_free(config);
        return NULL;
    }

    /* Resolve backends only now, when every global setting and every rule's
       bind protocol is known, whatever the order of keys in the file. */
    for (int i = 0; i < config->rule_count; i++) {
        if (resolve_rule_backends(config, &config->rules[i]) != 0 || complete_rule(&config->rules[i]) != 0) {
            yaml_config_free(config);
            return NULL;
        }
    }

    /* Validate for duplicate bind addresses across all rules */
    for (int i = 0; i < config->rule_count; i++) {
        RuleInfo *rule_i = &config->rules[i];
        for (int li = 0; li < rule_i->listener_count; li++) {
            ServerInfo *srv_i = rule_i->listeners[li];

            /* Check against all subsequent rules */
            for (int j = i; j < config->rule_count; j++) {
                RuleInfo *rule_j = &config->rules[j];
                int start_lj = (j == i) ? li + 1 : 0;  /* Skip same listener */

                for (int lj = start_lj; lj < rule_j->listener_count; lj++) {
                    ServerInfo *srv_j = rule_j->listeners[lj];

                    /* Must be same handle type (TCP, UDP, or PIPE) */
                    if (srv_i->handle_type != srv_j->handle_type)
                        continue;

                    /* Compare Unix socket paths */
                    if (srv_i->fromUnixPath && srv_j->fromUnixPath) {
                        if (strcmp(srv_i->fromUnixPath, srv_j->fromUnixPath) == 0 &&
                            srv_i->fromIsAbstract == srv_j->fromIsAbstract) {

                            logError("Duplicate Unix socket bind '%s' in rules '%s' and '%s'\n",
                                     srv_i->fromUnixPath,
                                     rule_i->name ? rule_i->name : "unnamed",
                                     rule_j->name ? rule_j->name : "unnamed");
                            yaml_config_free(config);
                            return NULL;
                        }
                        continue;
                    }

                    /* Compare network addresses (TCP/UDP) */
                    if (srv_i->fromAddrInfo && srv_j->fromAddrInfo) {
                        struct sockaddr *addr_i = srv_i->fromAddrInfo->ai_addr;
                        struct sockaddr *addr_j = srv_j->fromAddrInfo->ai_addr;

                        /* Must be same address family */
                        if (addr_i->sa_family != addr_j->sa_family)
                            continue;

                        /* Compare IPv4 addresses */
                        if (addr_i->sa_family == AF_INET) {
                            struct sockaddr_in *in_i = (struct sockaddr_in *)addr_i;
                            struct sockaddr_in *in_j = (struct sockaddr_in *)addr_j;

                            if (in_i->sin_addr.s_addr == in_j->sin_addr.s_addr &&
                                in_i->sin_port == in_j->sin_port) {

                                char addr_str[128];
                                snprintf(addr_str, sizeof(addr_str), "%s:%d/%s",
                                         srv_i->fromHost,
                                         ntohs(in_i->sin_port),
                                         srv_i->handle_type == UV_TCP ? "tcp" : "udp");

                                logError("Duplicate bind address '%s' in rules '%s' and '%s'\n",
                                         addr_str,
                                         rule_i->name ? rule_i->name : "unnamed",
                                         rule_j->name ? rule_j->name : "unnamed");
                                yaml_config_free(config);
                                return NULL;
                            }
                        }
                        /* Compare IPv6 addresses */
                        else if (addr_i->sa_family == AF_INET6) {
                            struct sockaddr_in6 *in6_i = (struct sockaddr_in6 *)addr_i;
                            struct sockaddr_in6 *in6_j = (struct sockaddr_in6 *)addr_j;

                            if (memcmp(&in6_i->sin6_addr, &in6_j->sin6_addr, sizeof(struct in6_addr)) == 0 &&
                                in6_i->sin6_port == in6_j->sin6_port) {

                                char addr_str[128];
                                snprintf(addr_str, sizeof(addr_str), "%s:%d/%s",
                                         srv_i->fromHost,
                                         ntohs(in6_i->sin6_port),
                                         srv_i->handle_type == UV_TCP ? "tcp" : "udp");

                                logError("Duplicate bind address '%s' in rules '%s' and '%s'\n",
                                         addr_str,
                                         rule_i->name ? rule_i->name : "unnamed",
                                         rule_j->name ? rule_j->name : "unnamed");
                                yaml_config_free(config);
                                return NULL;
                            }
                        }
                    }
                }
            }
        }
    }

    warn_flow_control(config);
    warn_udp_buffer(config);

    /* Put the global access rules in front of the per-rule ones (whose positions shift by
       as many) */
    if (config->global_rules_count > 0) {
        int n = config->global_rules_count;
        Rule *tmp = realloc(config->acl, (size_t)(config->acl_count + n) * sizeof(Rule));
        if (!tmp) {
            logError("Out of memory prepending global access rules\n");
            yaml_config_free(config);
            return NULL;
        }
        config->acl = tmp;
        if (config->acl_count > 0)
            memmove(&config->acl[n], &config->acl[0], (size_t)config->acl_count * sizeof(Rule));
        memcpy(config->acl, config->global_rules, (size_t)n * sizeof(Rule));
        for (int i = 0; i < config->rule_count; i++)
            config->rules[i].rulesStart += n;
        config->acl_global_count = n;
        config->acl_count += n;

        /* Ownership of the pattern strings moved to acl */
        free(config->global_rules);
        config->global_rules = NULL;
        config->global_rules_count = 0;
        config->global_rules_capacity = 0;
    }

    logInfo("Loaded YAML config: %d rule(s)\n", config->rule_count);
    return config;
}

void yaml_config_free(YamlConfig *config)
{
    if (!config)
        return;

    free(config->log_file);
    free(config->pid_file);
    free(config->status.file);

    /* Free rules */
    for (int i = 0; i < config->rule_count; i++) {
        RuleInfo *rule = &config->rules[i];

        free_rule_listeners(rule);

        /* Free backends */
        for (int j = 0; j < rule->backend_count; j++)
            lb_backend_cleanup(&rule->backends[j]);
        free(rule->backends);

        /* Free affinity table */
        if (rule->affinity_table)
            affinity_table_free(rule->affinity_table);

        free(rule->name);
    }
    free(config->rules);

    /* Free access rules not handed over to allRules */
    for (int i = 0; i < config->global_rules_count; i++)
        free(config->global_rules[i].pattern);
    free(config->global_rules);
    for (int i = 0; i < config->acl_count; i++)
        free(config->acl[i].pattern);
    free(config->acl);

    free(config);
}

void yaml_config_apply_globals(YamlConfig *config)
{
    if (!config)
        return;

    bufferSize = config->buffer_size;
    globalDnsRefreshPeriod = config->dns_refresh;
    globalConnectTimeout = config->connect_timeout;
    globalMaxPendingBuffers = config->max_pending_buffers;
    maxMemory = config->max_memory;
    maxUdpConnections = config->max_udp_connections;
    listenBacklog = config->listen_backlog;
    poolMinFree = config->pool_min_free;
    poolMaxFree = config->pool_max_free;
    poolTrimDelay = config->pool_trim_delay;

    if (config->log_file) {
        extern char *logFileName;
        free(logFileName);
        logFileName = strdup(config->log_file);
        if (!logFileName) { logError("out of memory for log filename\n"); exit(1); }
    }

    if (config->pid_file) {
        free(pidFileName);
        pidFileName = strdup(config->pid_file);
        if (!pidFileName) { logError("out of memory for pid filename\n"); exit(1); }
    }

    /* Set either way: a reload that drops log_common must switch back */
    extern int logFormatCommon;
    logFormatCommon = config->log_common;

    /* Apply status reporting configuration */
    {
        extern StatusConfig statusConfig;
        extern int statsLogInterval;

        statusConfig.enabled = config->status.enabled;
        free(statusConfig.file);
        statusConfig.file = config->status.file ? strdup(config->status.file) : NULL;
        if (config->status.file && !statusConfig.file) { logError("out of memory for status filename\n"); exit(1); }
        statusConfig.interval = config->status.interval;
        statusConfig.format = config->status.format_json ? STATUS_FORMAT_JSON : STATUS_FORMAT_TEXT;
        statusConfig.mode = config->status.mode;
        statsLogInterval = config->stats_log_interval;
    }
}

RuleInfo *yaml_config_get_rules(YamlConfig *config, int *count)
{
    if (!config || !count)
        return NULL;

    *count = config->rule_count;
    return config->rules;
}
