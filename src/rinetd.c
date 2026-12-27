/* Copyright © 1997—1999 Thomas Boutell <boutell@boutell.com>
                         and Boutell.Com, Inc.
             © 2003—2021 Sam Hocevar <sam@hocevar.net>
             © 2026 Marcin Gryszkalis <mg@fork.pl>

   This software is released for free use under the terms of
   the GNU Public License, version 2 or higher. NO WARRANTY
   IS EXPRESSED OR IMPLIED. USE THIS SOFTWARE AT YOUR OWN RISK. */

#if HAVE_CONFIG_H
#   include <config.h>
#endif

#ifndef RETSIGTYPE
#   define RETSIGTYPE void
#endif

#ifdef _MSC_VER
#   include <malloc.h>
#endif

#if _WIN32
#   include "getopt.h"
#else
#   include <getopt.h>
#   include <unistd.h>
#   include <sys/time.h>
#   include <sys/stat.h>
#endif /* _WIN32 */

#ifndef O_NOFOLLOW
#   define O_NOFOLLOW 0
#endif

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <signal.h>
#include <stdlib.h>
#include <fcntl.h>
#include <time.h>
#include <ctype.h>

#include "match.h"
#include "net.h"
#include "types.h"
#include "rinetd.h"
#include "log.h"
#include "buffer_pool.h"
#include "loadbalancer.h"
#include "dns_refresh.h"
#include "affinity.h"
#include "yaml_config.h"
#include "stats.h"

Rule *allRules = NULL;
int allRulesCount = 0;
int globalRulesCount = 0;

ServerInfo *seInfo = NULL;
int seTotal = 0;

/* YAML configuration state */
RuleInfo *yamlRules = NULL;
int yamlRulesCount = 0;

/* Connection management */
static ConnectionInfo *connectionListHead = NULL;
static int activeConnections = 0;

/* UDP hash table for O(1) connection lookup */
#define UDP_HASH_TABLE_SIZE 10007  /* Prime number for better distribution */

typedef struct {
    ConnectionInfo **buckets;
    size_t bucket_count;
} UdpConnectionHashTable;

static UdpConnectionHashTable *udp_hash_table = NULL;

/* libuv event loop */
uv_loop_t *main_loop = NULL;
static int should_exit = 0;  /* Flag to signal graceful shutdown */

/* libuv signal handlers */
static uv_signal_t sighup_handle, sigint_handle, sigterm_handle, sigpipe_handle;

char *pidFileName = NULL;
int bufferSize = RINETD_DEFAULT_BUFFER_SIZE;
int globalDnsRefreshPeriod = RINETD_DEFAULT_DNS_REFRESH_PERIOD;
int poolMinFree = RINETD_DEFAULT_POOL_MIN_FREE;
int poolMaxFree = RINETD_DEFAULT_POOL_MAX_FREE;
int poolTrimDelay = RINETD_DEFAULT_POOL_TRIM_DELAY;
int listenBacklog = RINETD_DEFAULT_LISTEN_BACKLOG;
int maxUdpConnections = RINETD_DEFAULT_MAX_UDP_CONNECTIONS;
int globalConnectTimeout = RINETD_DEFAULT_CONNECT_TIMEOUT;
int globalMaxPendingBuffers = RINETD_DEFAULT_MAX_PENDING_BUFFERS;
uint64_t maxMemory = 0;                    /* bytes waiting to be sent, all connections; 0 = no limit */

static RinetdOptions options = {
    .conf_file = NULL,  /* Will be determined by findConfigFile() if not specified with -c */
    .foreground = 0,
    .debug = 0,
};

static int conf_file_explicit = 0;  /* Set to 1 if -c was used */

static int config_reload_pending = 0;
static YamlConfig *pendingConfig = NULL;   /* loaded by hup(), installed by finishReload() */
static int listeners_closing = 0;          /* clearConfiguration() is closing the listeners */

static void handleClose(ConnectionInfo *cnx, Socket *socket, Socket *other_socket);
static ConnectionInfo *allocateConnection(void);
static void freeUnhandledConnection(ConnectionInfo *cnx);
static void cacheServerInfoForLogging(ConnectionInfo *cnx, ServerInfo const *srv);
static LogEventCode checkConnectionAllowedAddr(struct sockaddr_storage const *addr, ServerInfo const *srv);
static LogEventCode checkConnectionAllowed(ConnectionInfo const *cnx);

/* UDP hash table and LRU functions */
static void init_udp_hash_table(void);
static void cleanup_udp_hash_table(void);
static void hash_remove_udp_connection(ConnectionInfo *cnx);
static void lru_remove(ServerInfo *srv, ConnectionInfo *cnx);
static void cleanup_yaml_rules(void);

static int readArgs(int argc, char **argv, RinetdOptions *options);
static char const *findConfigFile(void);
#if HAVE_DAEMON
static char const *absoluteConfigPath(char const *path);
#endif
static void clearConfiguration(void);
static YamlConfig *loadConfiguration(char const *file);
static void installConfiguration(YamlConfig *config);
static void finishReload(void);

static void registerPID(char const *pid_file_name);
static void unregisterPID(void);

/* Signal handlers */
#if !_WIN32
static RETSIGTYPE hup(int s);
#endif
static RETSIGTYPE quit(int s);

/* libuv functions */
static void signal_cb(uv_signal_t *handle, int signum);
static int startServerListening(ServerInfo *srv);
static void server_handle_close_cb(uv_handle_t *handle);
static void check_all_servers_closed(void);


int main(int argc, char *argv[])
{
    log_init();
    stats_init();
    srand((unsigned)time(NULL) ^ (unsigned)getpid());

#ifdef _WIN32
    WSADATA wsaData;
    int result = WSAStartup(MAKEWORD(1, 1), &wsaData);
    if (result != 0) {
        logError("Your computer was not connected to the Internet at the time that this program was launched, or you do not have a 32-bit connection to the Internet.\n");
        exit(1);
    }
#endif

    readArgs(argc, argv, &options);
    log_set_debug(options.debug);

    /* If -c not specified, find config file in order: .yaml, .yml */
    if (!conf_file_explicit) {
        options.conf_file = findConfigFile();
    }

    /* -t runs the same load as a start or a reload (parse, includes, DNS, access rules) and stops
       there: nothing is bound, no daemon, PID file or log file. Before a SIGHUP it tells whether
       the reload would be accepted. */
    if (options.test) {
        YamlConfig *config = loadConfiguration(options.conf_file);
        if (!config) {
            logError("configuration %s is not usable\n", options.conf_file);
            exit(1);
        }
        yaml_config_free(config);
        logInfo("configuration %s is usable\n", options.conf_file);
        exit(0);
    }

#if !HAVE_DAEMON && !_WIN32
    /* AIX and z/OS (both supported by libuv) have no daemon(). A fork() fallback was dropped: never built or tested
       anywhere, and getting its session and stdio handling wrong goes unnoticed (a terminal's hangup reaching the
       daemon reloads it). There the service manager (SRC on AIX) runs rinetd-uv with -f and detaches it itself. */
    if (!options.foreground) {
        logError("this system has no daemon(): run rinetd-uv with -f, under a service manager to put it in the background\n");
        exit(1);
    }
#endif

#if HAVE_DAEMON
    /* The configuration is loaded before forking: an error is the command's exit status and message, it was only in
       syslog after the parent had exited 0 (SAST-2026-12 I3). The load runs in /, where daemon() used to have moved
       already, so relative paths in the configuration keep their meaning; only -c is taken from the caller's
       directory, as on the command line it should be. */
    if (!options.foreground) {
        options.conf_file = absoluteConfigPath(options.conf_file);
        if (chdir("/") != 0) {
            logError("cannot change to /: %s\n", strerror(errno));
            exit(1);
        }
    }
#endif

    YamlConfig *config = loadConfiguration(options.conf_file);
    if (!config)
        exit(1);
    installConfiguration(config);
    initializeFromYamlRules();

#if HAVE_DAEMON
    /* Nothing runs yet that a fork would break: the libuv loop and its threads are created below */
    if (!options.foreground) {
        if (daemon(0, 0) != 0) {
            logError("daemon() failed: %s\n", strerror(errno));
            exit(1);
        }
        log_set_forked(1);
    }
#endif

    if (pidFileName || !options.foreground)
        registerPID(pidFileName ? pidFileName : RINETD_DEFAULT_PID_FILE);

    /* Initialize libuv event loop */
    main_loop = uv_default_loop();
    if (!main_loop) {
        logError("failed to initialize libuv event loop\n");
        exit(1);
    }

    /* Set up signal handlers using libuv */
    int ret;
#ifndef _WIN32
    /* SIGPIPE - ignore (start with no-op callback) */
    ret = uv_signal_init(main_loop, &sigpipe_handle);
    if (ret != 0) {
        logError("uv_signal_init (SIGPIPE) failed: %s\n", uv_strerror(ret));
        exit(1);
    }
    ret = uv_signal_start(&sigpipe_handle, signal_cb, SIGPIPE);
    if (ret != 0) {
        logError("uv_signal_start (SIGPIPE) failed: %s\n", uv_strerror(ret));
        exit(1);
    }

    /* SIGHUP - reload configuration */
    ret = uv_signal_init(main_loop, &sighup_handle);
    if (ret != 0) {
        logError("uv_signal_init (SIGHUP) failed: %s\n", uv_strerror(ret));
        exit(1);
    }
    ret = uv_signal_start(&sighup_handle, signal_cb, SIGHUP);
    if (ret != 0) {
        logError("uv_signal_start (SIGHUP) failed: %s\n", uv_strerror(ret));
        exit(1);
    }
#endif

    /* SIGINT and SIGTERM - graceful shutdown */
    ret = uv_signal_init(main_loop, &sigint_handle);
    if (ret != 0) {
        logError("uv_signal_init (SIGINT) failed: %s\n", uv_strerror(ret));
        exit(1);
    }
    ret = uv_signal_start(&sigint_handle, signal_cb, SIGINT);
    if (ret != 0) {
        logError("uv_signal_start (SIGINT) failed: %s\n", uv_strerror(ret));
        exit(1);
    }

    ret = uv_signal_init(main_loop, &sigterm_handle);
    if (ret != 0) {
        logError("uv_signal_init (SIGTERM) failed: %s\n", uv_strerror(ret));
        exit(1);
    }
    ret = uv_signal_start(&sigterm_handle, signal_cb, SIGTERM);
    if (ret != 0) {
        logError("uv_signal_start (SIGTERM) failed: %s\n", uv_strerror(ret));
        exit(1);
    }

    /* Initialize UDP hash table for O(1) connection lookup */
    init_udp_hash_table();

    /* Initialize buffer pool */
    buffer_pool_init(bufferSize, poolMinFree, poolMaxFree, poolTrimDelay);
    buffer_pool_warm();

    /* Start status reporting timers */
    stats_start_timers();

    /* Start libuv event handling for all servers */
    for (int i = 0; i < seTotal; ++i)
        if (startServerListening(&seInfo[i]) != 0)
            exit(1);
    dns_refresh_start_yaml();  /* needs main_loop; after every (re)load */

    logInfo("starting redirections...\n");

    /* Run the event loop */
    while (!should_exit) {
        int ret = uv_run(main_loop, UV_RUN_DEFAULT);
        if (ret == 0) {
            /* No more active handles/requests */
            if (should_exit) {
                /* Graceful shutdown requested */
                break;
            }
            /* This shouldn't normally happen since servers are always listening */
            logError("event loop finished unexpectedly\n");
            break;
        }
    }

    /* Perform graceful cleanup (called outside signal callback context) */
    quit(0);

    return 0;
}

static void cleanup_yaml_rules(void)
{
    if (!yamlRules)
        return;

    for (int i = 0; i < yamlRulesCount; i++) {
        RuleInfo *rule = &yamlRules[i];

        /* Free listeners array (the ServerInfo structs themselves are in seInfo,
         * which is freed separately) */
        free(rule->listeners);

        /* Free backends */
        for (int j = 0; j < rule->backend_count; j++)
            lb_backend_cleanup(&rule->backends[j]);
        free(rule->backends);

        /* Free affinity table */
        if (rule->affinity_table)
            affinity_table_free(rule->affinity_table);

        free(rule->name);
    }
    free(yamlRules);
    yamlRules = NULL;
    yamlRulesCount = 0;
}

static void clearConfiguration(void)
{
    /* YAML backend refresh: stop timers and orphan pending lookups before the
       rules and backends they update are freed below. */
    dns_refresh_stop_yaml();

    /* Close UDP connections (they hold server pointers for hash/LRU cleanup).
     * TCP connections survive reload -- they already have cached log info and
     * don't reference server for data forwarding. */
    for (ConnectionInfo *cnx = connectionListHead; cnx; cnx = cnx->next) {
        if (cnx->remote.protocol == IPPROTO_UDP && !cnx->coClosing)
            handleClose(cnx, &cnx->remote, &cnx->local);
        cnx->server = NULL;
        /* cleanup_yaml_rules() below frees all BackendInfo objects.  Null
         * these out now so that callbacks on surviving TCP connections never
         * dereference freed backend/rule memory (use-after-free / heap
         * corruption).  Stats for connections that survive a reload are simply
         * not attributed to any rule after the config changes. */
        cnx->selected_backend = NULL;
        cnx->rule = NULL;
    }
    /* Close existing server libuv handles and sockets. */
    int any_handles_to_close = 0;
    for (int i = 0; i < seTotal; ++i) {
        ServerInfo *srv = &seInfo[i];

        if (srv->handle_initialized) {
            any_handles_to_close = 1;
            /* A listener that failed to start on the last reload is closing already */
            if (uv_is_closing((uv_handle_t*)&srv->uv_handle))
                continue;
            /* Stop listening/recv before closing */
            if (srv->handle_type == UV_TCP) {
                /* TCP: close the handle (this stops accepting) */
                uv_close((uv_handle_t*)&srv->uv_handle.tcp, server_handle_close_cb);
            } else if (srv->handle_type == UV_NAMED_PIPE) {
                /* Unix socket: close the pipe handle */
                uv_close((uv_handle_t*)&srv->uv_handle.pipe, server_handle_close_cb);
            } else {  /* UV_UDP */
                /* UDP: stop receiving before closing */
                uv_udp_recv_stop(&srv->uv_handle.udp);
                uv_close((uv_handle_t*)&srv->uv_handle.udp, server_handle_close_cb);
            }
        } else {
            /* Handle not initialized, just close socket directly */
            if (srv->fd != INVALID_SOCKET) {
                closesocket(srv->fd);
            }
            /* Free resources immediately if handle wasn't initialized */
            free(srv->fromHost);
            free(srv->logRuleName);
            if (srv->fromAddrInfo) freeaddrinfo(srv->fromAddrInfo);
            free(srv->fromUnixPath);
        }
    }
    /* Listeners close asynchronously: after the last one check_all_servers_closed() frees seInfo
       and finishes a pending reload. Without any, both happen here - the reload only after the
       old rules below are freed, as initializeFromYamlRules() reuses the globals. */
    int reload_now = 0;
    if (any_handles_to_close)
        listeners_closing = 1;
    else {
        free(seInfo);
        seInfo = NULL;
        seTotal = 0;
        reload_now = config_reload_pending;
    }

    /* Forget existing rules. */
    for (int i = 0; i < allRulesCount; ++i)
        free(allRules[i].pattern);
    /* Free memory associated with previous set. */
    free(allRules);
    allRules = NULL;
    allRulesCount = globalRulesCount = 0;

    /* Cleanup YAML rules if using YAML config */
    cleanup_yaml_rules();

    /* Free file names */
    free(logFileName);
    logFileName = NULL;
    free(pidFileName);
    pidFileName = NULL;

    if (reload_now)
        finishReload();
}

/* Second half of a reload, once the old listeners are closed: install the configuration hup()
   has loaded and checked, and start it. A listener that cannot be started (address in use or
   gone) is logged and left down until the next reload; the others keep serving. */
static void finishReload(void)
{
    YamlConfig *config = pendingConfig;
    pendingConfig = NULL;
    config_reload_pending = 0;

    installConfiguration(config);
    initializeFromYamlRules();
    /* Update buffer pool config (stale buffers handled on return) */
    buffer_pool_update_config(bufferSize, poolMinFree, poolMaxFree, poolTrimDelay);
    int failed = 0;
    for (int i = 0; i < seTotal; ++i)
        if (startServerListening(&seInfo[i]) != 0)
            failed++;
    dns_refresh_start_yaml();  /* needs main_loop; after every (re)load */
    /* Update stats and restart timers */
    stats_on_config_reload();
    stats_restart_timers_if_needed();
    if (failed)
        logError("configuration reloaded, but %d of %d listener(s) could not be started (see above) and stay down "
                 "until the next reload\n", failed, seTotal);
    else
        logInfo("configuration reloaded, %d server(s) listening\n", seTotal);
}

/* Load-time analysis of allow/deny rules.

   Deny rules always override allow rules and the global and per-rule checks
   must both pass (see checkConnectionAllowedAddr()). With first-match habits
   from nginx or iptables it is easy to write "allow X" plus a catch-all deny,
   which locks everyone out, or an allow that a deny or the global allow list
   makes useless. A scope whose allow rules can admit nobody at all is a
   configuration error; single rules that change nothing are warnings. */

typedef struct {
    char const *scope;          /* "global access rules", "rule 'web'" */
    Rule const *rules;          /* the configuration's access rules, global ones first */
    int globalCount;            /* the global scope is [0, globalCount) */
    int start, count;           /* this scope's slice of rules */
    int global;
    AddrPattern const **deny;   /* scratch, one entry per rule */
    AddrPattern const **limit;  /* scratch, one entry per rule */
} AclScope;

static size_t collectAclPatterns(Rule const *rules, int start, int count, ruleType type, AddrPattern const **out, size_t n)
{
    for (int i = start; i < start + count; ++i)
        if (rules[i].type == type)
            out[n++] = &rules[i].matcher;
    return n;
}

/* Index of another rule of the same type in [start, start + count) that makes
   rule i redundant, or -1. Of two identical rules the later one is redundant. */
static int findCoveringRule(Rule const *rules, int start, int count, int i)
{
    for (int j = start; j < start + count; ++j) {
        if (j == i || rules[j].type != rules[i].type)
            continue;
        if (!addr_pattern_contains(&rules[j].matcher, &rules[i].matcher))
            continue;
        if (addr_pattern_contains(&rules[i].matcher, &rules[j].matcher) && j > i)
            continue;
        return j;
    }
    return -1;
}

static int aclAllowShadowed(AclScope const *s, int i)
{
    size_t nd = 0, nl = 0;
    if (!s->global) {
        nd = collectAclPatterns(s->rules, 0, s->globalCount, denyRule, s->deny, nd);
        nl = collectAclPatterns(s->rules, 0, s->globalCount, allowRule, s->limit, nl);
    }
    nd = collectAclPatterns(s->rules, s->start, s->count, denyRule, s->deny, nd);
    return addr_pattern_shadowed(&s->rules[i].matcher, s->deny, nd, s->limit, nl);
}

static void reportShadowedAllow(AclScope const *s, int i, int fatal)
{
    Rule const *r = &s->rules[i];
    char reason[300];

    snprintf(reason, sizeof(reason), "%s", s->global ? "the deny rules together cover every address it matches"
        : "every address it matches is denied or not admitted by the global allow rules");
    int found = 0;
    for (int pass = 0; pass < 2 && !found; ++pass) {
        int global = (pass == 0);
        if (global && s->global)
            continue;
        int from = global ? 0 : s->start, to = global ? s->globalCount : s->start + s->count;
        for (int j = from; j < to && !found; ++j) {
            if (s->rules[j].type == denyRule && addr_pattern_contains(&s->rules[j].matcher, &r->matcher)) {
                snprintf(reason, sizeof(reason), "it is overridden by %sdeny %s", global ? "global " : "",
                    s->rules[j].pattern);
                found = 1;
            }
        }
    }
    if (!found && !s->global) {
        int globalAllows = 0, outside = 1;
        for (int j = 0; j < s->globalCount; ++j) {
            if (s->rules[j].type != allowRule)
                continue;
            ++globalAllows;
            if (addr_pattern_overlaps(&s->rules[j].matcher, &r->matcher))
                outside = 0;
        }
        if (outside && globalAllows > 0)
            snprintf(reason, sizeof(reason), "%s", "it matches no address admitted by the global allow rules");
    }

    /* Two direct calls rather than a function pointer, so -Wformat checks both. */
    if (fatal)
        logError("%s: allow %s can never admit a client: %s\n", s->scope, r->pattern, reason);
    else
        logWarning("%s: allow %s has no effect: %s\n", s->scope, r->pattern, reason);
}

/* A deny is reachable if some client matching it passes the allow checks of
   its scope and, for a forwarding rule, of the global scope. Prefixes nest or
   are disjoint, so three that overlap pairwise share an address. */
static int aclDenyReachable(AclScope const *s, int i)
{
    AddrPattern const *d = &s->rules[i].matcher;
    int needGlobal = !s->global && collectAclPatterns(s->rules, 0, s->globalCount, allowRule, s->limit, 0) > 0;
    int needScope = 0;

    for (int a = s->start; a < s->start + s->count; ++a) {
        if (s->rules[a].type != allowRule)
            continue;
        needScope = 1;
        if (!addr_pattern_overlaps(&s->rules[a].matcher, d))
            continue;
        if (!needGlobal)
            return 1;
        for (int g = 0; g < s->globalCount; ++g)
            if (s->rules[g].type == allowRule && addr_pattern_overlaps(&s->rules[g].matcher, d)
                && addr_pattern_overlaps(&s->rules[g].matcher, &s->rules[a].matcher))
                return 1;
    }
    if (needScope)
        return 0;
    if (!needGlobal)
        return 1;
    for (int g = 0; g < s->globalCount; ++g)
        if (s->rules[g].type == allowRule && addr_pattern_overlaps(&s->rules[g].matcher, d))
            return 1;
    return 0;
}

/* Returns 1 if the scope admits no client at all. */
static int checkAclScope(AclScope const *s)
{
    int allows = 0, alive = 0;
    for (int i = s->start; i < s->start + s->count; ++i) {
        if (s->rules[i].type != allowRule)
            continue;
        ++allows;
        if (!aclAllowShadowed(s, i))
            ++alive;
    }
    int fatal = allows > 0 && alive == 0;

    for (int i = s->start; i < s->start + s->count; ++i) {
        Rule const *r = &s->rules[i];
        if (r->type == allowRule) {
            if (aclAllowShadowed(s, i)) {
                reportShadowedAllow(s, i, fatal);
                continue;
            }
            int j = findCoveringRule(s->rules, s->start, s->count, i);
            if (j >= 0)
                logWarning("%s: allow %s has no effect: it is already covered by allow %s\n",
                    s->scope, r->pattern, s->rules[j].pattern);
            continue;
        }

        int j = findCoveringRule(s->rules, s->start, s->count, i);
        if (j >= 0) {
            logWarning("%s: deny %s has no effect: it is already covered by deny %s\n",
                s->scope, r->pattern, s->rules[j].pattern);
            continue;
        }
        if (!s->global) {
            j = findCoveringRule(s->rules, 0, s->globalCount, i);
            if (j >= 0) {
                logWarning("%s: deny %s has no effect: it is already covered by global deny %s\n",
                    s->scope, r->pattern, s->rules[j].pattern);
                continue;
            }
        }
        if (!aclDenyReachable(s, i))
            logWarning("%s: deny %s has no effect: it matches no client admitted by the allow rules\n",
                s->scope, r->pattern);
    }

    if (fatal)
        logError("%s: no client can connect: every allow rule is overridden by a deny rule or lies outside the global "
            "allow rules (deny rules always take precedence over allow rules; a whitelist needs only allow rules)\n",
            s->scope);
    return fatal;
}

/* Returns 0 if the configuration's access rules are usable, -1 (after logging why) if not */
static int checkAccessRules(YamlConfig const *config)
{
    if (config->acl_count == 0)
        return 0;

    AddrPattern const **deny = malloc(sizeof(*deny) * (size_t)config->acl_count);
    AddrPattern const **limit = malloc(sizeof(*limit) * (size_t)config->acl_count);
    if (!deny || !limit) {
        logError("out of memory while checking access rules\n");
        free(deny);
        free(limit);
        return -1;
    }

    AclScope s = { .scope = "global access rules", .rules = config->acl, .globalCount = config->acl_global_count,
                   .start = 0, .count = config->acl_global_count, .global = 1, .deny = deny, .limit = limit };
    int errors = checkAclScope(&s);

    char scope[300];
    s.scope = scope;
    s.global = 0;
    for (int i = 0; i < config->rule_count; ++i) {
        RuleInfo const *rule = &config->rules[i];
        if (rule->rulesCount == 0)
            continue;
        snprintf(scope, sizeof(scope), "rule '%s'", rule->name ? rule->name : "?");
        s.start = rule->rulesStart;
        s.count = rule->rulesCount;
        errors += checkAclScope(&s);
    }

    free(deny);
    free(limit);
    if (errors) {
        logError("invalid access rules in configuration\n");
        return -1;
    }
    return 0;
}

/* Reads, resolves and checks a configuration without changing the running one, so that a reload
   can reject a broken file and keep serving (SAST-2026-12 M4). Returns NULL, after logging why,
   if the configuration cannot be used. */
static YamlConfig *loadConfiguration(char const *file)
{
    logInfo("loading configuration from: %s\n", file);

    /* The line-based legacy format was removed in 3.0; reading such a file as
       YAML would only produce confusing syntax errors. */
    if (yaml_config_is_legacy_file(file)) {
        logError("%s: the legacy configuration format is no longer supported (since rinetd-uv 3.0); "
                 "convert it with tools/conf2yaml.py and use the .yaml file\n", file);
        return NULL;
    }

    YamlConfig *config = yaml_config_parse(file);
    if (!config) {
        logError("Failed to parse YAML configuration: %s\n", file);
        return NULL;
    }
    if (checkAccessRules(config) != 0) {
        yaml_config_free(config);
        return NULL;
    }
    return config;
}

/* Makes a loaded configuration the running one and takes ownership of it. The previous one must
   already be cleared (clearConfiguration() and the close of its listeners). */
static void installConfiguration(YamlConfig *config)
{
    yaml_config_apply_globals(config);

    yamlRules = config->rules;
    yamlRulesCount = config->rule_count;
    allRules = config->acl;
    allRulesCount = config->acl_count;
    globalRulesCount = config->acl_global_count;

    /* Transfer ownership - free only the config wrapper */
    config->rules = NULL;
    config->rule_count = 0;
    config->acl = NULL;
    config->acl_count = 0;
    yaml_config_free(config);

    /* Open the log file */
    if (logFd != -1) {
        uv_fs_t req;
        int ret = uv_fs_close(NULL, &req, logFd, NULL);
        uv_fs_req_cleanup(&req);
        if (ret < 0) {
            logWarning("uv_fs_close failed: %s\n", uv_strerror(ret));
        }
        logFd = -1;
    }
    if (logFileName) {
        uv_fs_t req;
        /* Not through a symlink: whoever can write the log directory could point it at any file, which root would
           then append to (SAST-2026-12 L3). libuv adds O_CLOEXEC. */
        logFd = uv_fs_open(NULL, &req, logFileName, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644, NULL);
        uv_fs_req_cleanup(&req);
        if (logFd == UV_ELOOP)
            logError("could not open %s to append: it is a symbolic link (give the file's real path)\n", logFileName);
        else if (logFd < 0)
            logError("could not open %s to append: %s\n", logFileName, uv_strerror((int)logFd));
        if (logFd < 0)
            logFd = -1;
    }
}

/* Allocate a new connection dynamically */
static ConnectionInfo *allocateConnection(void)
{
    ConnectionInfo *cnx = (ConnectionInfo*)malloc(sizeof(ConnectionInfo));
    if (!cnx) {
        logError("malloc failed for ConnectionInfo\n");
        return NULL;
    }

    /* Initialize all fields to zero */
    memset(cnx, 0, sizeof(*cnx));

    /* Initialize socket state */
    cnx->local.fd = INVALID_SOCKET;
    cnx->remote.fd = INVALID_SOCKET;
    cnx->coLog = logUnknownError;

    /* Add to doubly-linked list (head insertion) */
    cnx->prev = NULL;
    cnx->next = connectionListHead;
    if (connectionListHead)
        connectionListHead->prev = cnx;
    connectionListHead = cnx;

    activeConnections++;

    return cnx;
}

/* Remove connection from linked list and free it.
 * Only for connections with NO initialized uv handles -- those must go through
 * handle_close_cb instead (which waits for pending I/O to complete). */
static void freeUnhandledConnection(ConnectionInfo *cnx)
{
    if (cnx->prev)
        cnx->prev->next = cnx->next;
    else
        connectionListHead = cnx->next;
    if (cnx->next)
        cnx->next->prev = cnx->prev;
    activeConnections--;
    free(cnx->log_fromHost);
    free(cnx->log_toHost);
    free(cnx);
}

/* Cache server info for logging - survives server reload/removal */
static void cacheServerInfoForLogging(ConnectionInfo *cnx, ServerInfo const *srv)
{
    if (!cnx || !srv)
        return;

    cnx->log_fromHost = srv->fromHost ? strdup(srv->fromHost) : NULL;
    cnx->log_fromPort = srv->fromAddrInfo ? getPort(srv->fromAddrInfo) : 0;
    /* The rule name stands in for the destination until cacheBackendInfoForLogging() */
    cnx->log_toHost = srv->logRuleName ? strdup(srv->logRuleName) : NULL;
    cnx->log_toPort = 0;
    if ((srv->fromHost && !cnx->log_fromHost) || (srv->logRuleName && !cnx->log_toHost))
        logWarning("strdup failed in cacheServerInfoForLogging, log entries may be incomplete\n");
}

/* Replace the rule name cached by cacheServerInfoForLogging() with the selected backend.
 * Call this after lb_select_backend() so log messages show the chosen backend. */
static void cacheBackendInfoForLogging(ConnectionInfo *cnx, BackendInfo const *backend)
{
    if (!cnx || !backend)
        return;

    free(cnx->log_toHost);
    cnx->log_toHost = NULL;
    cnx->log_toPort = 0;

    if (backend->unixPath) {
        cnx->log_toHost = strdup(backend->unixPath);
    } else if (backend->host) {
        cnx->log_toHost = strdup(backend->host);
        cnx->log_toPort = backend->addrInfo ? getPort(backend->addrInfo) : 0;
    }
}

/* libuv callback forward declarations */
static void tcp_server_accept_cb(uv_stream_t *server, int status);
static void unix_server_accept_cb(uv_stream_t *server, int status);
static void unix_connect_cb(uv_connect_t *req, int status);
static void connect_timeout_cb(uv_timer_t *timer);

static void udp_server_recv_cb(uv_udp_t *handle, ssize_t nread, const uv_buf_t *buf, const struct sockaddr *addr, unsigned flags);
static void alloc_buffer_udp_server_cb(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf);
static void alloc_buffer_cb(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf);

static void set_socket_buffer_sizes(uv_handle_t *handle)
{
    /*
     * Setting the sizes turns the kernel's autotuning off, so they must not follow a small buffer_size down: a TCP
     * window below one segment (about 64 KiB on Linux loopback, 9 KiB with jumbo frames) leaves the sender waiting
     * for delayed-ACK and persist timers, and a transfer drops from hundreds of MiB/s to a few KiB/s. buffer_size is
     * the size of one read, not of the window; the default buffer_size gives a window that holds a loopback segment,
     * and the floor keeps the kernel memory of a socket bounded (no more than with the default) instead of autotuned.
     *
     * Linux kernel doubles the requested buffer size and returns the doubled value.
     * Other platforms (FreeBSD, macOS) set exactly what's requested.
     * To get consistent behavior, request 2x on non-Linux platforms.
     * see: man socket(7)
     */
    int size = (bufferSize > RINETD_DEFAULT_BUFFER_SIZE) ? bufferSize : RINETD_DEFAULT_BUFFER_SIZE;
#ifdef __linux__
    int requested = size;
#else
    int requested = (size <= INT_MAX / 2) ? size * 2 : INT_MAX;
#endif

    int send_size = requested;
    int ret = uv_send_buffer_size(handle, &send_size);
    if (ret != 0)
        logError("uv_send_buffer_size failed: %s\n", uv_strerror(ret));
    else if (send_size < bufferSize)
        logError("send buffer size %d less than requested %d\n", send_size, bufferSize);

    int recv_size = requested;
    ret = uv_recv_buffer_size(handle, &recv_size);
    if (ret != 0)
        logError("uv_recv_buffer_size failed: %s\n", uv_strerror(ret));
    else if (recv_size < bufferSize)
        logError("recv buffer size %d less than requested %d\n", recv_size, bufferSize);
}

/* libuv signal handler callback */
static void signal_cb(uv_signal_t *handle, int signum)
{
    (void)handle;  /* Unused parameter */
    if (signum == SIGHUP) {
        hup(signum);
    } else if (signum == SIGINT || signum == SIGTERM) {
        logInfo("received %s signal - initiating graceful shutdown\n", signum == SIGINT ? "INT" : "TERM");
        should_exit = 1;
        uv_stop(main_loop);  /* Interrupt current UV_RUN_DEFAULT iteration */
    } else if (signum == SIGPIPE) {
        /* SIGPIPE is ignored (no-op callback) */
        /* This prevents the process from terminating on broken pipes */
        logInfo("received SIGPIPE signal - ignored\n");
    }
}

/* Socket name for uv_pipe_bind2()/uv_pipe_connect2(). An abstract name ("@name") is copied to
   name_buf with the '@' replaced by the leading NUL; a filesystem path is used as it is. Both are
   passed with UV_PIPE_NO_TRUNCATE, so a name that does not fit sun_path is refused instead of
   being bound or connected to in shortened form (SAST-2026-12 M1).
   Returns the name length, or 0 if the name is invalid or longer than name_buf. */
static size_t pipeSocketName(char const *path, int is_abstract, char *name_buf, size_t buf_size, char const **name)
{
    size_t len = path ? strlen(path) : 0;
    if (!is_abstract) {
        *name = path;
        return len;
    }
    if (len < 2 || path[0] != '@' || len > buf_size) {
        logError("Invalid abstract socket name: %s\n", path ? path : "(null)");
        return 0;
    }
    name_buf[0] = '\0';
    memcpy(name_buf + 1, path + 1, len - 1);
    *name = name_buf;
    return len;
}

/* Device and inode of the socket file at path (not of a symlink's target); UV_ENOTSOCK if it is something else */
static int socket_identity(char const *path, uint64_t *dev, uint64_t *ino)
{
#if !_WIN32
    struct stat st;
    if (lstat(path, &st) != 0)
        return uv_translate_sys_error(errno);
    if (!S_ISSOCK(st.st_mode))
        return UV_ENOTSOCK;
    *dev = (uint64_t)st.st_dev;
    *ino = (uint64_t)st.st_ino;
    return 0;
#else
    (void)path;
    *dev = *ino = 0;
    return 0;
#endif
}

/*
 * A socket file left by an earlier run would make the bind fail, so it is removed first - but only a socket: the path
 * is unlinked as root, and a wrong one used to delete whatever file it named (SAST-2026-12 L3). Between the check and
 * the unlink the file could be swapped only by someone who can write the directory, who could delete it anyway.
 */
static int remove_stale_socket(char const *path)
{
#if !_WIN32
    uint64_t dev, ino;
    int ret = socket_identity(path, &dev, &ino);
    if (ret == UV_ENOENT)
        return 0;
    if (ret != 0)
        return ret;
    uv_fs_t req;
    ret = uv_fs_unlink(NULL, &req, path, NULL);
    uv_fs_req_cleanup(&req);
    return ret == UV_ENOENT ? 0 : ret;
#else
    (void)path;
    return 0;
#endif
}

/* Initialize and start libuv event handling for a server.
   Returns 0, or -1 after logging why. A handle that was initialized is then already being closed
   (server_handle_close_cb() releases the listener); at startup the caller exits, on a reload the
   other listeners keep running. */
static int startServerListening(ServerInfo *srv)
{
    if (srv->handle_initialized)
        return 0;  /* Already initialized */

    int ret;
    char const *what;

    if (srv->handle_type == UV_NAMED_PIPE) {
        /* Initialize Unix domain socket (pipe) handle */
        ret = uv_pipe_init(main_loop, &srv->uv_handle.pipe, 0);
        if (ret != 0) {
            logError("uv_pipe_init() failed: %s\n", uv_strerror(ret));
            return -1;
        }
        srv->uv_handle.pipe.data = srv;
        srv->handle_initialized = 1;

        /* For filesystem sockets, remove a socket file an earlier run left behind */
        if (!srv->fromIsAbstract && srv->fromUnixPath) {
            ret = remove_stale_socket(srv->fromUnixPath);
            if (ret != 0) {
                what = "removing the old socket file";
                goto fail;
            }
        }

        /* Bind to Unix socket path */
        /* Set umask before bind to avoid race condition with chmod */
        mode_t old_umask = 0;
        if (srv->socketMode >= 0)
            old_umask = umask(~(mode_t)srv->socketMode & 0777);

        char name_buf[UNIX_PATH_MAX + 2];
        char const *name = NULL;
        size_t name_len = pipeSocketName(srv->fromUnixPath, srv->fromIsAbstract, name_buf, sizeof(name_buf), &name);
        ret = name_len ? uv_pipe_bind2(&srv->uv_handle.pipe, name, name_len, UV_PIPE_NO_TRUNCATE) : UV_EINVAL;

        /* Restore umask immediately after bind */
        if (srv->socketMode >= 0)
            umask(old_umask);

        if (ret != 0) {
            what = "uv_pipe_bind()";
            goto fail;
        }
        srv->socketFileCreated = !srv->fromIsAbstract;
        if (srv->socketFileCreated)
            socket_identity(srv->fromUnixPath, &srv->socketDev, &srv->socketIno);

        set_socket_buffer_sizes((uv_handle_t *)&srv->uv_handle.pipe);

        /* Start listening for connections */
        ret = uv_listen((uv_stream_t*)&srv->uv_handle.pipe, listenBacklog, unix_server_accept_cb);
        if (ret != 0) {
            what = "uv_listen()";
            goto fail;
        }

        /* Get the actual fd for logging/cleanup */
        uv_os_fd_t fd = INVALID_SOCKET;
        uv_fileno((uv_handle_t*)&srv->uv_handle.pipe, &fd);
        srv->fd = fd;
    }
    else if (srv->handle_type == UV_TCP) {
        /* Initialize TCP handle */
        ret = uv_tcp_init(main_loop, &srv->uv_handle.tcp);
        if (ret != 0) {
            logError("uv_tcp_init() failed: %s\n", uv_strerror(ret));
            return -1;
        }
        srv->uv_handle.tcp.data = srv;
        srv->handle_initialized = 1;

        /* Bind to address (libuv sets SO_REUSEADDR automatically) */
        ret = uv_tcp_bind(&srv->uv_handle.tcp, srv->fromAddrInfo->ai_addr, 0);
        if (ret != 0) {
            what = "uv_tcp_bind()";
            goto fail;
        }

        set_socket_buffer_sizes((uv_handle_t *)&srv->uv_handle.tcp);

        /* Start listening for connections */
        ret = uv_listen((uv_stream_t*)&srv->uv_handle.tcp, listenBacklog, tcp_server_accept_cb);
        if (ret != 0) {
            what = "uv_listen()";
            goto fail;
        }

        /* Get the actual fd for logging/cleanup */
        uv_os_fd_t fd = INVALID_SOCKET;
        uv_fileno((uv_handle_t*)&srv->uv_handle.tcp, &fd);
        srv->fd = fd;
    }
    else {  /* UV_UDP */
        /* Initialize UDP handle */
        ret = uv_udp_init(main_loop, &srv->uv_handle.udp);
        if (ret != 0) {
            logError("uv_udp_init() failed: %s\n", uv_strerror(ret));
            return -1;
        }
        srv->uv_handle.udp.data = srv;
        srv->handle_initialized = 1;

        /* No UV_UDP_REUSEADDR: on UDP it lets any local process that sets it too bind the same port (or a more specific
           address on it) and receive the clients' datagrams instead of us (SAST-2026-12 M6). UDP has no TIME_WAIT,
           and a reload closes the old listeners before binding, so nothing needs it. */
        ret = uv_udp_bind(&srv->uv_handle.udp, srv->fromAddrInfo->ai_addr, 0);
        if (ret != 0) {
            what = "uv_udp_bind()";
            goto fail;
        }

        set_socket_buffer_sizes((uv_handle_t *)&srv->uv_handle.udp);

        /* Start receiving datagrams */
        ret = uv_udp_recv_start(&srv->uv_handle.udp, alloc_buffer_udp_server_cb, udp_server_recv_cb);
        if (ret != 0) {
            what = "uv_udp_recv_start()";
            goto fail;
        }

        /* Get the actual fd for logging/cleanup */
        uv_os_fd_t fd = INVALID_SOCKET;
        uv_fileno((uv_handle_t*)&srv->uv_handle.udp, &fd);
        srv->fd = fd;
    }

    return 0;

fail:
    if (srv->fromAddrInfo)
        logError("%s failed for %s:%d: %s\n", what, srv->fromHost, getPort(srv->fromAddrInfo), uv_strerror(ret));
    else
        logError("%s failed for %s: %s\n", what, srv->fromHost, uv_strerror(ret));
    uv_close((uv_handle_t*)&srv->uv_handle, server_handle_close_cb);
    return -1;
}

/* Check if all server handles are closed - if so, free seInfo and reload */
static void check_all_servers_closed(void)
{
    /* Only while clearConfiguration() tears the listeners down: a listener that failed to start
       closes on its own, and must not free the array of the running ones */
    if (!seInfo || !listeners_closing)
        return;

    for (int i = 0; i < seTotal; ++i)
        if (seInfo[i].handle_initialized)
            return;

    listeners_closing = 0;
    free(seInfo);
    seInfo = NULL;
    seTotal = 0;

    if (config_reload_pending)
        finishReload();
}

/* Server handle close callback - frees server resources */
static void server_handle_close_cb(uv_handle_t *handle)
{
    if (!handle || !handle->data)
        return;

    ServerInfo *srv = (ServerInfo*)handle->data;

    /* Mark handle as no longer initialized */
    srv->handle_initialized = 0;

    /* libuv has already closed the socket, just clear the fd */
    srv->fd = INVALID_SOCKET;

    /* Unlink the socket file we created; after a failed bind the path may belong to someone else. libuv's uv_close()
       has usually unlinked it already (unconditionally, which rinetd cannot prevent): from then until this callback
       another process may bind the path, and its socket must stay. */
    if (srv->fromUnixPath && srv->socketFileCreated) {
        uint64_t dev = 0, ino = 0;
        if (socket_identity(srv->fromUnixPath, &dev, &ino) == 0 && dev == srv->socketDev && ino == srv->socketIno) {
            uv_fs_t req;
            uv_fs_unlink(NULL, &req, srv->fromUnixPath, NULL);
            uv_fs_req_cleanup(&req);
        }
        srv->socketFileCreated = 0;
    }

    /* Free server resources */
    free(srv->fromHost);
    srv->fromHost = NULL;
    free(srv->logRuleName);
    srv->logRuleName = NULL;
    if (srv->fromAddrInfo) {
        freeaddrinfo(srv->fromAddrInfo);
        srv->fromAddrInfo = NULL;
    }

    free(srv->fromUnixPath);
    srv->fromUnixPath = NULL;

    /* Check if all server handles are closed */
    check_all_servers_closed();
}

/* Forward declarations for connection handling */
static void handle_close_cb(uv_handle_t *handle);
static void freeConnectionIfDone(ConnectionInfo *cnx);
static void tcp_read_cb(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf);

/*
 * A backend connect failed: the callback reported an error, the connect timeout fired, or uv_tcp_connect() failed at
 * once. Every path does the same accounting: the backend is charged the failure (health, failover) and the connection
 * counted at selection ends. The connection never opened, so no close event or close statistics follow (coClosing).
 */
static void backend_connect_failed(ConnectionInfo *cnx)
{
    stats_error_connect();
    logEvent(cnx, cnx->server, logLocalConnectFailed);
    cnx->coClosing = 1;
    if (cnx->selected_backend) {
        lb_backend_mark_failure(cnx->selected_backend, cnx->rule);
        lb_backend_connection_end(cnx->selected_backend, 0, 0);
        cnx->selected_backend = NULL;
    }
}

/* Arm the backend connect timeout: the rule's, else the listener's, else the global one */
static void start_connect_timer(ConnectionInfo *cnx, ServerInfo const *srv)
{
    int ct = 0;
    if (srv->rule && srv->rule->connect_timeout > 0)
        ct = srv->rule->connect_timeout;
    else if (srv->connectTimeout > 0)
        ct = srv->connectTimeout;
    else if (globalConnectTimeout > 0)
        ct = globalConnectTimeout;
    if (ct <= 0)
        return;

    if (uv_timer_init(main_loop, &cnx->connect_timer) != 0)
        return;
    cnx->connect_timer.data = cnx;
    cnx->connect_timer_initialized = 1;
    if (uv_timer_start(&cnx->connect_timer, connect_timeout_cb, (uint64_t)ct * 1000, 0) != 0) {
        cnx->connect_timer_closing = 1;
        uv_close((uv_handle_t*)&cnx->connect_timer, handle_close_cb);
    }
}

/* Backend connect timeout callback - fires when TCP connect takes too long */
static void connect_timeout_cb(uv_timer_t *timer)
{
    ConnectionInfo *cnx = (ConnectionInfo*)timer->data;
    logErrorConn(cnx, "backend connect timeout\n");
    backend_connect_failed(cnx);

    /* Close connect timer */
    cnx->connect_timer_closing = 1;
    uv_close((uv_handle_t*)&cnx->connect_timer, handle_close_cb);

    /* Close local (backend) handle */
    if (cnx->local_handle_initialized && !cnx->local_handle_closing) {
        cnx->local_handle_closing = 1;
        if (cnx->local_handle_type == UV_TCP)
            uv_close((uv_handle_t*)&cnx->local_uv_handle.tcp, handle_close_cb);
        else if (cnx->local_handle_type == UV_NAMED_PIPE)
            uv_close((uv_handle_t*)&cnx->local_uv_handle.pipe, handle_close_cb);
    }

    /* Close remote (client) handle */
    if (cnx->remote_handle_initialized && !cnx->remote_handle_closing) {
        cnx->remote_handle_closing = 1;
        if (cnx->remote_handle_type == UV_TCP)
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
        else if (cnx->remote_handle_type == UV_NAMED_PIPE)
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
    }
}

/* TCP backend connection callback */
static void tcp_connect_cb(uv_connect_t *req, int status)
{
    ConnectionInfo *cnx = (ConnectionInfo*)req->data;
    free(req);

    /* Stop connect timeout timer (connection completed - success or failure) */
    if (cnx->connect_timer_initialized && !cnx->connect_timer_closing) {
        uv_timer_stop(&cnx->connect_timer);
        cnx->connect_timer_closing = 1;
        uv_close((uv_handle_t*)&cnx->connect_timer, handle_close_cb);
    }

    /* If handles are already closing, connect_timeout_cb already handled cleanup.
       This happens when the timeout fires, closes the local TCP handle, and libuv
       then calls this callback with UV_ECANCELED. */
    if (cnx->local_handle_closing)
        return;

    if (status < 0) {
        logErrorConn(cnx, "connect error: %s\n", uv_strerror(status));
        backend_connect_failed(cnx);

        /* Close local handle that was initialized but failed to connect */
        cnx->local_handle_closing = 1;  /* Set BEFORE uv_close() */
        uv_close((uv_handle_t*)&cnx->local_uv_handle.tcp, handle_close_cb);
        /* Close remote handle */
        if (cnx->remote_handle_initialized && !cnx->remote_handle_closing) {
            cnx->remote_handle_closing = 1;  /* Set BEFORE uv_close() */
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
        }
        return;
    }

    /* Extract fd for Socket struct */
    uv_os_fd_t fd = INVALID_SOCKET;
    uv_fileno((uv_handle_t*)&cnx->local_uv_handle.tcp, &fd);
    cnx->local.fd = fd;

    set_socket_buffer_sizes((uv_handle_t *)&cnx->local_uv_handle.tcp);

    /* Enable TCP keepalive on backend connection if configured */
    if (cnx->server && cnx->server->keepalive) {
        /* Use 60 second delay before first keepalive probe */
        int ret = uv_tcp_keepalive(&cnx->local_uv_handle.tcp, 1, 60);
        if (ret != 0) {
            logErrorConn(cnx, "uv_tcp_keepalive (local) error: %s\n", uv_strerror(ret));
            /* Continue anyway - keepalive is optional */
        }
    }

    /* Start reading from local (backend) */
    int ret = uv_read_start((uv_stream_t*)&cnx->local_uv_handle.tcp, alloc_buffer_cb, tcp_read_cb);
    if (ret != 0) {
        logErrorConn(cnx, "uv_read_start (local) error: %s\n", uv_strerror(ret));
        /* Close both handles - local read failed, remote never started */
        handleClose(cnx, &cnx->local, &cnx->remote);
        return;
    }

    /* NOW start reading from remote (client) - backend is connected */
    ret = uv_read_start((uv_stream_t*)&cnx->remote_uv_handle.tcp, alloc_buffer_cb, tcp_read_cb);
    if (ret != 0) {
        logErrorConn(cnx, "uv_read_start (remote) error: %s\n", uv_strerror(ret));
        /* Stop reading on local handle since remote read failed */
        uv_read_stop((uv_stream_t*)&cnx->local_uv_handle.tcp);
        /* Close both handles */
        handleClose(cnx, &cnx->local, &cnx->remote);
        return;
    }

    logEvent(cnx, cnx->server, logOpened);
    /* By the client's protocol, as stats_connection_closed() counts it: a Unix client may reach a TCP backend */
    stats_connection_accepted(cnx->remote.protocol);

    /* Mark backend healthy on successful connection (load balancing) */
    if (cnx->selected_backend && cnx->rule)
        lb_backend_mark_success(cnx->selected_backend, cnx->rule);
}

/* TCP server accept callback */
static void tcp_server_accept_cb(uv_stream_t *server, int status)
{
    if (status < 0) {
        logError("accept error: %s\n", uv_strerror(status));
        stats_error_accept();
        return;
    }

    ServerInfo *srv = (ServerInfo*)server->data;
    ConnectionInfo *cnx = allocateConnection();
    if (!cnx)
        return;

    /* Initialize remote handle (client connection) */
    int ret = uv_tcp_init(main_loop, &cnx->remote_uv_handle.tcp);
    if (ret != 0) {
        logError("uv_tcp_init error: %s\n", uv_strerror(ret));
        freeUnhandledConnection(cnx);
        return;
    }
    cnx->remote_handle_type = UV_TCP;
    cnx->remote_handle_initialized = 1;
    cnx->remote_uv_handle.tcp.data = cnx;

    /* Accept the connection */
    ret = uv_accept(server, (uv_stream_t*)&cnx->remote_uv_handle.tcp);
    if (ret != 0) {
        logError("uv_accept error: %s\n", uv_strerror(ret));
        cnx->remote_handle_closing = 1;  /* Set BEFORE uv_close() */
        uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
        return;
    }

    set_socket_buffer_sizes((uv_handle_t *)&cnx->remote_uv_handle.tcp);

    /* Get remote address immediately after accept */
    struct sockaddr_storage addr;
    memset(&addr, 0, sizeof(addr));
    int addrlen = sizeof(addr);
    ret = uv_tcp_getpeername(&cnx->remote_uv_handle.tcp, (struct sockaddr*)&addr, &addrlen);
    if (ret != 0) {
        logError("uv_tcp_getpeername error: %s\n", uv_strerror(ret));
        cnx->remote_handle_closing = 1;
        uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
        return;
    }
    cnx->remoteAddress = addr;
    cnx->server = srv;  /* Needed for checkConnectionAllowed */

    LogEventCode logCode = checkConnectionAllowed(cnx);
    if (logCode != logAllowed) {
        stats_connection_denied();
        cnx->remote_handle_closing = 1;  /* Set BEFORE uv_close() */
        uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
        logEvent(cnx, srv, logCode);
        return;
    }

    /* Enable TCP keepalive on client connection if configured */
    if (srv->keepalive) {
        /* Use 60 second delay before first keepalive probe */
        ret = uv_tcp_keepalive(&cnx->remote_uv_handle.tcp, 1, 60);
        if (ret != 0) {
            logErrorConn(cnx, "uv_tcp_keepalive (remote) error: %s\n", uv_strerror(ret));
            /* Continue anyway - keepalive is optional */
        }
    }

    /* Extract fd for Socket struct */
    uv_os_fd_t remote_fd = INVALID_SOCKET;
    uv_fileno((uv_handle_t*)&cnx->remote_uv_handle.tcp, &remote_fd);
    cnx->remote.fd = remote_fd;

    /* Initialize connection state */
    cnx->remote.family = srv->fromAddrInfo->ai_family;
    cnx->remote.protocol = IPPROTO_TCP;
    cnx->remote.totalBytesIn = cnx->remote.totalBytesOut = 0;

    cnx->local.fd = INVALID_SOCKET;
    /* local.family will be set after backend selection */
    cnx->local.totalBytesIn = cnx->local.totalBytesOut = 0;

    cnx->coClosing = 0;
    cnx->coLog = logUnknownError;
    cacheServerInfoForLogging(cnx, srv);
    cnx->maxPendingBuffers = srv->maxPendingBuffers >= 0 ? srv->maxPendingBuffers : globalMaxPendingBuffers;
    cnx->timer_initialized = 0;

    /* Load balancing: select backend if rule has multiple backends */
    BackendInfo *backend = NULL;
    struct addrinfo *backend_addr = NULL;
    char *backend_unix_path = NULL;
    int backend_is_abstract = 0;
    struct addrinfo *backend_source = NULL;

    if (srv->rule && srv->rule->backend_count > 0) {
        /* YAML config with load balancing */
        backend = lb_select_backend(srv->rule, &cnx->remoteAddress);
        if (backend) {
            cnx->selected_backend = backend;
            cnx->rule = srv->rule;
            lb_backend_connection_start(backend);
            cacheBackendInfoForLogging(cnx, backend);
            backend_addr = backend->addrInfo;
            backend_unix_path = backend->unixPath;
            backend_is_abstract = backend->isAbstract;
            backend_source = backend->sourceAddrInfo;

            /* Log connection details for debugging */
            if (backend_addr) {
                char dest_ip[INET6_ADDRSTRLEN];
                format_addr_ip(backend_addr, dest_ip, sizeof(dest_ip));
                logDebug("New connection -> backend=%s host=%s ip=%s port=%s\n",
                        backend->name ? backend->name : "unknown",
                        backend->host ? backend->host : "N/A",
                        dest_ip,
                        backend->port ? backend->port : "N/A");
            } else if (backend_unix_path) {
                logDebug("New connection -> backend=%s unix=%s%s\n",
                        backend->name ? backend->name : "unknown",
                        backend_is_abstract ? "@" : "",
                        backend_unix_path);
            }
        }
    }

    /* Set local family/protocol based on backend type */
    if (backend_unix_path) {
        cnx->local.family = AF_UNIX;
        cnx->local.protocol = 0;
    } else if (backend_addr) {
        cnx->local.family = backend_addr->ai_family;
        cnx->local.protocol = IPPROTO_TCP;
    } else {
        /* No backend available - this shouldn't happen */
        logErrorConn(cnx, "No backend address available\n");
        cnx->remote_handle_closing = 1;
        uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
        return;
    }

    /* Connect to backend - either TCP or Unix socket */
    if (backend_unix_path) {
        /* Backend is Unix socket */
        ret = uv_pipe_init(main_loop, &cnx->local_uv_handle.pipe, 0);
        if (ret != 0) {
            logErrorConn(cnx, "uv_pipe_init error: %s\n", uv_strerror(ret));
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
            return;
        }
        cnx->local_handle_type = UV_NAMED_PIPE;
        cnx->local_handle_initialized = 1;
        cnx->local_uv_handle.pipe.data = cnx;

        uv_connect_t *connect_req = malloc(sizeof(uv_connect_t));
        if (!connect_req) {
            logErrorConn(cnx, "malloc failed for Unix connect request\n");
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->local_handle_closing = 1;
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->local_uv_handle.pipe, handle_close_cb);
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
            return;
        }
        connect_req->data = cnx;

        /* Connect to Unix socket backend. uv_pipe_connect2() reports an invalid name only through its
           return value, without calling unix_connect_cb. */
        char name_buf[UNIX_PATH_MAX + 2];
        char const *name = NULL;
        size_t name_len = pipeSocketName(backend_unix_path, backend_is_abstract, name_buf, sizeof(name_buf), &name);
        int cret = name_len ? uv_pipe_connect2(connect_req, &cnx->local_uv_handle.pipe, name, name_len,
                                               UV_PIPE_NO_TRUNCATE, unix_connect_cb) : UV_EINVAL;
        if (cret != 0) {
            logErrorConn(cnx, "Unix socket connect to %s failed: %s\n", backend_unix_path, uv_strerror(cret));
            free(connect_req);
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->local_handle_closing = 1;
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->local_uv_handle.pipe, handle_close_cb);
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
            return;
        }
    } else {
        /* Backend is TCP */
        ret = uv_tcp_init(main_loop, &cnx->local_uv_handle.tcp);
        if (ret != 0) {
            logErrorConn(cnx, "uv_tcp_init error: %s\n", uv_strerror(ret));
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
            return;
        }
        cnx->local_handle_type = UV_TCP;
        cnx->local_handle_initialized = 1;
        cnx->local_uv_handle.tcp.data = cnx;

        /* Bind to the backend's source address if specified */
        struct addrinfo *source = backend_source;
        if (source) {
            ret = uv_tcp_bind(&cnx->local_uv_handle.tcp, source->ai_addr, 0);
            if (ret != 0) {
                logErrorConn(cnx, "bind (source) error: %s\n", uv_strerror(ret));
                /* Continue anyway - binding is optional */
            }
        }

        /* Connect to backend (async) */
        uv_connect_t *connect_req = malloc(sizeof(uv_connect_t));
        if (!connect_req) {
            logErrorConn(cnx, "malloc failed for connect request\n");
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->local_handle_closing = 1;
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->local_uv_handle.tcp, handle_close_cb);
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
            return;
        }
        connect_req->data = cnx;

        ret = uv_tcp_connect(connect_req, &cnx->local_uv_handle.tcp, backend_addr->ai_addr, tcp_connect_cb);
        if (ret != 0) {
            logErrorConn(cnx, "uv_tcp_connect error: %s\n", uv_strerror(ret));
            free(connect_req);
            backend_connect_failed(cnx);
            cnx->local_handle_closing = 1;
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->local_uv_handle.tcp, handle_close_cb);
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
            return;
        }
        start_connect_timer(cnx, srv);
    }

    /* DON'T start reading from remote yet - wait for backend connection to complete */
    /* This will be done in tcp_connect_cb or unix_connect_cb */
}

/* Unix backend connection callback */
static void unix_connect_cb(uv_connect_t *req, int status)
{
    ConnectionInfo *cnx = (ConnectionInfo*)req->data;
    free(req);

    /* Closed while connecting (shutdown): libuv reports UV_ECANCELED here, and both handles are already closing */
    if (cnx->local_handle_closing)
        return;

    if (status < 0) {
        logErrorConn(cnx, "Unix connect error: %s\n", uv_strerror(status));
        backend_connect_failed(cnx);

        /* Close local handle that was initialized but failed to connect */
        cnx->local_handle_closing = 1;
        uv_close((uv_handle_t*)&cnx->local_uv_handle.pipe, handle_close_cb);
        /* Close remote handle */
        if (cnx->remote_handle_initialized && !cnx->remote_handle_closing) {
            cnx->remote_handle_closing = 1;
            if (cnx->remote_handle_type == UV_NAMED_PIPE) {
                uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
            } else {
                uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
            }
        }
        return;
    }

    /* Extract fd for Socket struct */
    uv_os_fd_t fd = INVALID_SOCKET;
    uv_fileno((uv_handle_t*)&cnx->local_uv_handle.pipe, &fd);
    cnx->local.fd = fd;

    set_socket_buffer_sizes((uv_handle_t *)&cnx->local_uv_handle.pipe);

    /* Start reading from local (backend) - pipe is a stream, tcp_read_cb works */
    int ret = uv_read_start((uv_stream_t*)&cnx->local_uv_handle.pipe, alloc_buffer_cb, tcp_read_cb);
    if (ret != 0) {
        logErrorConn(cnx, "uv_read_start (local unix) error: %s\n", uv_strerror(ret));
        handleClose(cnx, &cnx->local, &cnx->remote);
        return;
    }

    /* NOW start reading from remote (client) - backend is connected */
    uv_stream_t *remote_stream;
    if (cnx->remote_handle_type == UV_NAMED_PIPE) {
        remote_stream = (uv_stream_t*)&cnx->remote_uv_handle.pipe;
    } else {
        remote_stream = (uv_stream_t*)&cnx->remote_uv_handle.tcp;
    }

    ret = uv_read_start(remote_stream, alloc_buffer_cb, tcp_read_cb);
    if (ret != 0) {
        logErrorConn(cnx, "uv_read_start (remote) error: %s\n", uv_strerror(ret));
        uv_read_stop((uv_stream_t*)&cnx->local_uv_handle.pipe);
        handleClose(cnx, &cnx->local, &cnx->remote);
        return;
    }

    logEvent(cnx, cnx->server, logOpened);
    stats_connection_accepted(cnx->remote.protocol);

    if (cnx->selected_backend)
        lb_backend_mark_success(cnx->selected_backend, cnx->rule);
}

/* Unix server accept callback */
static void unix_server_accept_cb(uv_stream_t *server, int status)
{
    if (status < 0) {
        logError("Unix accept error: %s\n", uv_strerror(status));
        stats_error_accept();
        return;
    }

    ServerInfo *srv = (ServerInfo*)server->data;
    ConnectionInfo *cnx = allocateConnection();
    if (!cnx)
        return;

    /* Initialize remote handle (client connection) - it's a Unix pipe */
    int ret = uv_pipe_init(main_loop, &cnx->remote_uv_handle.pipe, 0);
    if (ret != 0) {
        logError("uv_pipe_init error: %s\n", uv_strerror(ret));
        freeUnhandledConnection(cnx);
        return;
    }
    cnx->remote_handle_type = UV_NAMED_PIPE;
    cnx->remote_handle_initialized = 1;
    cnx->remote_uv_handle.pipe.data = cnx;

    /* Accept the connection */
    ret = uv_accept(server, (uv_stream_t*)&cnx->remote_uv_handle.pipe);
    if (ret != 0) {
        logErrorConn(cnx, "uv_accept (Unix) error: %s\n", uv_strerror(ret));
        cnx->remote_handle_closing = 1;
        uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
        return;
    }

    set_socket_buffer_sizes((uv_handle_t *)&cnx->remote_uv_handle.pipe);

    /* Extract fd for Socket struct */
    uv_os_fd_t remote_fd = INVALID_SOCKET;
    uv_fileno((uv_handle_t*)&cnx->remote_uv_handle.pipe, &remote_fd);
    cnx->remote.fd = remote_fd;

    /* Initialize connection state */
    cnx->remote.family = AF_UNIX;
    cnx->remote.protocol = 0;  /* Unix socket doesn't use IPPROTO */
    cnx->remote.totalBytesIn = cnx->remote.totalBytesOut = 0;

    /* Unix sockets don't have IP addresses - clear remote address */
    memset(&cnx->remoteAddress, 0, sizeof(cnx->remoteAddress));
    cnx->remoteAddress.ss_family = AF_UNIX;

    cnx->local.fd = INVALID_SOCKET;
    cnx->local.protocol = 0;  /* Will be set based on backend type */
    cnx->local.totalBytesIn = cnx->local.totalBytesOut = 0;

    cnx->coClosing = 0;
    cnx->coLog = logUnknownError;
    cnx->server = srv;
    cacheServerInfoForLogging(cnx, srv);
    cnx->maxPendingBuffers = srv->maxPendingBuffers >= 0 ? srv->maxPendingBuffers : globalMaxPendingBuffers;
    cnx->timer_initialized = 0;

    /* No IP-based access control for Unix sockets - filesystem permissions apply */
    /* Skip checkConnectionAllowed() */

    /* Load balancing: select backend if rule has multiple backends */
    BackendInfo *backend = NULL;
    struct addrinfo *backend_addr = NULL;
    char *backend_unix_path = NULL;
    int backend_is_abstract = 0;
    struct addrinfo *backend_source = NULL;

    if (srv->rule && srv->rule->backend_count > 0) {
        /* YAML config with load balancing */
        backend = lb_select_backend(srv->rule, &cnx->remoteAddress);
        if (backend) {
            cnx->selected_backend = backend;
            cnx->rule = srv->rule;
            lb_backend_connection_start(backend);
            cacheBackendInfoForLogging(cnx, backend);
            backend_addr = backend->addrInfo;
            backend_unix_path = backend->unixPath;
            backend_is_abstract = backend->isAbstract;
            backend_source = backend->sourceAddrInfo;

            /* Log connection details for debugging */
            if (backend_addr) {
                char dest_ip[INET6_ADDRSTRLEN];
                format_addr_ip(backend_addr, dest_ip, sizeof(dest_ip));
                logDebug("New connection -> backend=%s host=%s ip=%s port=%s\n",
                        backend->name ? backend->name : "unknown",
                        backend->host ? backend->host : "N/A",
                        dest_ip,
                        backend->port ? backend->port : "N/A");
            } else if (backend_unix_path) {
                logDebug("New connection -> backend=%s unix=%s%s\n",
                        backend->name ? backend->name : "unknown",
                        backend_is_abstract ? "@" : "",
                        backend_unix_path);
            }
        }
    }

    /* Set local family/protocol based on backend type */
    if (backend_unix_path) {
        cnx->local.family = AF_UNIX;
        cnx->local.protocol = 0;
    } else if (backend_addr) {
        cnx->local.family = backend_addr->ai_family;
        cnx->local.protocol = IPPROTO_TCP;
    } else {
        /* No backend available */
        logErrorConn(cnx, "No backend address available\n");
        cnx->remote_handle_closing = 1;
        uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
        return;
    }

    /* Connect to backend - either TCP or Unix */
    if (backend_unix_path) {
        /* Backend is Unix socket */
        ret = uv_pipe_init(main_loop, &cnx->local_uv_handle.pipe, 0);
        if (ret != 0) {
            logErrorConn(cnx, "uv_pipe_init error: %s\n", uv_strerror(ret));
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
            return;
        }
        cnx->local_handle_type = UV_NAMED_PIPE;
        cnx->local_handle_initialized = 1;
        cnx->local_uv_handle.pipe.data = cnx;

        uv_connect_t *connect_req = malloc(sizeof(uv_connect_t));
        if (!connect_req) {
            logErrorConn(cnx, "malloc failed for Unix connect request\n");
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->local_handle_closing = 1;
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->local_uv_handle.pipe, handle_close_cb);
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
            return;
        }
        connect_req->data = cnx;

        /* Connect to Unix socket backend. uv_pipe_connect2() reports an invalid name only through its
           return value, without calling unix_connect_cb. */
        char name_buf[UNIX_PATH_MAX + 2];
        char const *name = NULL;
        size_t name_len = pipeSocketName(backend_unix_path, backend_is_abstract, name_buf, sizeof(name_buf), &name);
        int cret = name_len ? uv_pipe_connect2(connect_req, &cnx->local_uv_handle.pipe, name, name_len,
                                               UV_PIPE_NO_TRUNCATE, unix_connect_cb) : UV_EINVAL;
        if (cret != 0) {
            logErrorConn(cnx, "Unix socket connect to %s failed: %s\n", backend_unix_path, uv_strerror(cret));
            free(connect_req);
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->local_handle_closing = 1;
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->local_uv_handle.pipe, handle_close_cb);
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
            return;
        }
    } else {
        /* Backend is TCP */
        ret = uv_tcp_init(main_loop, &cnx->local_uv_handle.tcp);
        if (ret != 0) {
            logErrorConn(cnx, "uv_tcp_init error: %s\n", uv_strerror(ret));
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
            return;
        }
        cnx->local_handle_type = UV_TCP;
        cnx->local_handle_initialized = 1;
        cnx->local_uv_handle.tcp.data = cnx;

        /* Bind to source address if specified */
        if (backend_source) {
            ret = uv_tcp_bind(&cnx->local_uv_handle.tcp, backend_source->ai_addr, 0);
            if (ret != 0)
                logErrorConn(cnx, "bind (source) error: %s\n", uv_strerror(ret));
        }

        uv_connect_t *connect_req = malloc(sizeof(uv_connect_t));
        if (!connect_req) {
            logErrorConn(cnx, "malloc failed for TCP connect request\n");
            if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
            cnx->local_handle_closing = 1;
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->local_uv_handle.tcp, handle_close_cb);
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
            return;
        }
        connect_req->data = cnx;

        ret = uv_tcp_connect(connect_req, &cnx->local_uv_handle.tcp, backend_addr->ai_addr, tcp_connect_cb);
        if (ret != 0) {
            logErrorConn(cnx, "uv_tcp_connect error: %s\n", uv_strerror(ret));
            free(connect_req);
            backend_connect_failed(cnx);
            cnx->local_handle_closing = 1;
            cnx->remote_handle_closing = 1;
            uv_close((uv_handle_t*)&cnx->local_uv_handle.tcp, handle_close_cb);
            uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
            return;
        }
        start_connect_timer(cnx, srv);
    }
}

/* Buffer allocation callback for UDP server sockets */
static void alloc_buffer_udp_server_cb(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf)
{
    (void)handle;
    (void)suggested_size;

    /* Allocate buffer for UDP datagrams from pool */
    buf->base = buffer_pool_alloc();
    if (!buf->base) {
        buf->len = 0;
    } else {
        buf->len = bufferSize;
    }
}

/* Buffer allocation callback for libuv reads (connections) */
static void alloc_buffer_cb(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf)
{
    (void)handle;  /* Unused - we don't need connection info to allocate */
    (void)suggested_size;  /* Use configured bufferSize instead */

    /* Allocate buffer from pool - will be freed in write callback */
    char *buffer = buffer_pool_alloc();
    if (!buffer) {
        logError("buffer_pool_alloc failed for read buffer\n");
        buf->base = NULL;
        buf->len = 0;
        return;
    }

    buf->base = buffer;
    buf->len = bufferSize;
}

/* Forward declaration for write callback */
static void tcp_write_cb(uv_write_t *req, int status);

/* Forward declaration for shutdown callback */
static void shutdown_cb(uv_shutdown_t *req, int status);

/* ===== Flow control (SAST-2026-12 H1) =====
   Every read is queued as a write to the other socket. Without a limit a receiver slower than its
   sender (or one that does not read at all) makes rinetd hold everything the sender sends, and TCP
   cannot slow the sender down because rinetd keeps reading. So reading from a socket stops while
   the other socket has max_pending_buffers queued, and starts again when half of them are sent:
   the data then waits in the kernel socket buffers and the sender's TCP window closes.

   The limit counts buffers, not bytes: every read takes a whole buffer of buffer_size, however
   few bytes it got, so a sender of small segments would hold far more memory than a byte limit
   allowed. max_memory caps the buffers of all connections together. */

static void setReadPaused(ConnectionInfo *cnx, Socket *socket, int paused)
{
    if (socket->readPaused == paused)
        return;
    socket->readPaused = paused;
    if (!paused) {
        stats_stream_resumed();
        return;
    }
    stats_stream_paused();
    /* Once per side: a long transfer to a slow receiver pauses many times */
    if (++socket->pauseCount == 1)
        logDebugConn(cnx, "flow control: stopped reading from %s, %d buffers wait to be sent to %s\n",
                     socket == &cnx->local ? "backend" : "client",
                     socket == &cnx->local ? cnx->remote.pendingBuffers : cnx->local.pendingBuffers,
                     socket == &cnx->local ? "client" : "backend");
}

static uv_stream_t *connectionStream(ConnectionInfo *cnx, Socket const *socket)
{
    if (socket == &cnx->local)
        return cnx->local_handle_type == UV_TCP
            ? (uv_stream_t*)&cnx->local_uv_handle.tcp : (uv_stream_t*)&cnx->local_uv_handle.pipe;
    return cnx->remote_handle_type == UV_TCP
        ? (uv_stream_t*)&cnx->remote_uv_handle.tcp : (uv_stream_t*)&cnx->remote_uv_handle.pipe;
}

/* Helper: finalize connection statistics and cleanup (called once per connection) */
static void finalizeConnection(ConnectionInfo *cnx, int logReason)
{
    if (cnx->coClosing)
        return;

    cnx->coLog = logReason;
    logEvent(cnx, cnx->server, cnx->coLog);
    cnx->coClosing = 1;

    /* The queued writes are cancelled when the handles close, later in this loop iteration. They
       stop counting now, so that enforceMemoryLimit() does not close more connections than needed;
       tcp_write_cb() does not subtract them again once coClosing is set. */
    stats_pending_sub(cnx->pendingBytes);
    setReadPaused(cnx, &cnx->local, 0);
    setReadPaused(cnx, &cnx->remote, 0);
    if (cnx->local.pauseCount || cnx->remote.pauseCount)
        logDebugConn(cnx, "flow control: reading stopped %llu time(s) from client, %llu time(s) from backend\n",
                     (unsigned long long)cnx->remote.pauseCount, (unsigned long long)cnx->local.pauseCount);

    /* Update global statistics */
    uint64_t bytes_in = cnx->local.totalBytesIn + cnx->remote.totalBytesIn;
    uint64_t bytes_out = cnx->local.totalBytesOut + cnx->remote.totalBytesOut;
    stats_connection_closed(cnx->remote.protocol, bytes_in, bytes_out);

    /* Update load balancing statistics */
    if (cnx->selected_backend)
        lb_backend_connection_end(cnx->selected_backend, bytes_in, bytes_out);

    /* Cleanup UDP connection: remove from hash table and LRU list */
    if (cnx->remote.protocol == IPPROTO_UDP && cnx->server) {
        hash_remove_udp_connection(cnx);
        ServerInfo *srv = (ServerInfo*)cnx->server;
        lru_remove(srv, cnx);
        if (srv->udp_connection_count > 0)
            srv->udp_connection_count--;
    }
}

/* Helper: check if connection can be fully closed (both sides EOF) */
static void tryFullClose(ConnectionInfo *cnx)
{
    /* Only close when both sides have received EOF */
    if (!cnx->local_read_eof || !cnx->remote_read_eof)
        return;

    /* ...and everything queued for both sides was sent: uv_close() cancels queued writes, which cut off
       e.g. the end of a response to a slow client that had half-closed first. A shutdown completes
       only once the writes before it are done. */
    if (!cnx->shutdown_failed && (!cnx->local_shutdown_done || !cnx->remote_shutdown_done))
        return;

    /* Both sides have EOF - finalize stats before closing handles */
    finalizeConnection(cnx, logLocalClosedFirst);  /* Arbitrary log reason for dual-EOF */

    /* Close local handle if not already closing */
    if (cnx->local_handle_initialized && !cnx->local_handle_closing) {
        uv_handle_t *handle = (cnx->local_handle_type == UV_TCP)
            ? (uv_handle_t*)&cnx->local_uv_handle.tcp
            : (cnx->local_handle_type == UV_NAMED_PIPE)
            ? (uv_handle_t*)&cnx->local_uv_handle.pipe
            : (uv_handle_t*)&cnx->local_uv_handle.udp;
        if (!uv_is_closing(handle)) {
            uv_read_stop((uv_stream_t*)handle);
            cnx->local_handle_closing = 1;
            uv_close(handle, handle_close_cb);
        }
        cnx->local.fd = INVALID_SOCKET;
    }

    /* Close remote handle if not already closing */
    if (cnx->remote_handle_initialized && !cnx->remote_handle_closing) {
        uv_handle_t *handle = (cnx->remote_handle_type == UV_TCP)
            ? (uv_handle_t*)&cnx->remote_uv_handle.tcp
            : (cnx->remote_handle_type == UV_NAMED_PIPE)
            ? (uv_handle_t*)&cnx->remote_uv_handle.pipe
            : (uv_handle_t*)&cnx->remote_uv_handle.udp;
        if (!uv_is_closing(handle)) {
            uv_read_stop((uv_stream_t*)handle);
            cnx->remote_handle_closing = 1;
            uv_close(handle, handle_close_cb);
        }
        cnx->remote.fd = INVALID_SOCKET;
    }

    /* Close timer if active */
    if (cnx->timer_initialized && !cnx->timer_closing &&
        !uv_is_closing((uv_handle_t*)&cnx->timeout_timer)) {
        cnx->timer_closing = 1;
        uv_close((uv_handle_t*)&cnx->timeout_timer, handle_close_cb);
    }
}

/* Shutdown callback - called when uv_shutdown completes (pending writes flushed, FIN sent) */
static void shutdown_cb(uv_shutdown_t *req, int status)
{
    ConnectionInfo *cnx = (ConnectionInfo*)req->data;
    if (!cnx)
        return;

    if (status < 0 && status != UV_ECANCELED && status != UV_ENOTCONN) {
        logErrorConn(cnx, "shutdown error: %s\n", uv_strerror(status));
    }

    if (req == &cnx->local_shutdown_req)
        cnx->local_shutdown_done = 1;
    else
        cnx->remote_shutdown_done = 1;

    /* On error (especially ENOTCONN on FreeBSD Unix sockets), force both EOFs */
    if (status < 0 && status != UV_ECANCELED) {
        cnx->local_read_eof = 1;
        cnx->remote_read_eof = 1;
        cnx->shutdown_failed = 1;
    }

    /* Shutdown complete - check if we can fully close now */
    tryFullClose(cnx);
}

/* Handle EOF on a stream with half-close semantics */
static void handleReadEOF(ConnectionInfo *cnx, Socket *socket,
                          Socket *other_socket __attribute__((unused)),
                          uv_stream_t *stream, uv_stream_t *other_stream)
{
    int is_local = (socket == &cnx->local);
    int *my_eof = is_local ? &cnx->local_read_eof : &cnx->remote_read_eof;
    int *other_shutdown = is_local ? &cnx->remote_shutdown_sent : &cnx->local_shutdown_sent;
    int *other_shutdown_done = is_local ? &cnx->remote_shutdown_done : &cnx->local_shutdown_done;
    uv_shutdown_t *shutdown_req = is_local ? &cnx->remote_shutdown_req : &cnx->local_shutdown_req;

    /* Mark this side as EOF */
    *my_eof = 1;

    /* Stop reading from this side */
    uv_read_stop(stream);

    /* Pass the EOF on (FIN) once the data queued for the other side is sent, and keep reading
       from the other side so its data still reaches this one. Also when the other side is at EOF
       too: the connection then closes when both shutdowns are done (tryFullClose). */
    if (!*other_shutdown) {
        *other_shutdown = 1;
        if (uv_is_closing((uv_handle_t*)other_stream)) {
            *other_shutdown_done = 1;
        } else {
            shutdown_req->data = cnx;
            int ret = uv_shutdown(shutdown_req, other_stream, shutdown_cb);
            if (ret != 0) {
                logErrorConn(cnx, "uv_shutdown error: %s\n", uv_strerror(ret));
                /* Shutdown failed - force close */
                cnx->local_read_eof = 1;
                cnx->remote_read_eof = 1;
                cnx->shutdown_failed = 1;
            }
        }
    }
    tryFullClose(cnx);
}

/* max_memory: close the connections holding the most queued data until the total is within the limit.
   finalizeConnection() takes a closed connection's buffers off the total at once, so each round sees
   what is left; a round without a candidate ends the loop even if the accounting were off. */
static void enforceMemoryLimit(void)
{
    while (maxMemory > 0 && globalStats.pending_bytes > maxMemory) {
        ConnectionInfo *victim = NULL;
        for (ConnectionInfo *c = connectionListHead; c; c = c->next)
            if (!c->coClosing && c->pendingBytes > 0 && (!victim || c->pendingBytes > victim->pendingBytes))
                victim = c;
        if (!victim)
            break;

        logWarningConn(victim, "closing connection: %llu bytes wait to be sent, %llu for all connections, more than max_memory %llu\n",
                       (unsigned long long)victim->pendingBytes, (unsigned long long)globalStats.pending_bytes,
                       (unsigned long long)maxMemory);
        stats_memory_limit_closed();
        finalizeConnection(victim, logMemoryLimit);
        handleClose(victim, &victim->remote, &victim->local);
    }
}

/* Start reading again from a socket stopped by flow control - unless the connection has meanwhile
   started to close or that side has reached EOF, where reading must stay stopped */
static void resumeReading(ConnectionInfo *cnx, Socket *socket)
{
    setReadPaused(cnx, socket, 0);

    int is_local = (socket == &cnx->local);
    int initialized = is_local ? cnx->local_handle_initialized : cnx->remote_handle_initialized;
    int closing = is_local ? cnx->local_handle_closing : cnx->remote_handle_closing;
    int eof = is_local ? cnx->local_read_eof : cnx->remote_read_eof;
    uv_stream_t *stream = connectionStream(cnx, socket);
    if (cnx->coClosing || !initialized || closing || eof || uv_is_closing((uv_handle_t*)stream))
        return;

    int ret = uv_read_start(stream, alloc_buffer_cb, tcp_read_cb);
    if (ret != 0) {
        logErrorConn(cnx, "uv_read_start (flow control) error: %s\n", uv_strerror(ret));
        handleClose(cnx, socket, is_local ? &cnx->remote : &cnx->local);
    }
}

/* TCP read callback */
static void tcp_read_cb(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf)
{
    ConnectionInfo *cnx = (ConnectionInfo*)stream->data;

    /* Defensive null check */
    if (!cnx) {
        if (buf->base)
            buffer_pool_free(buf->base, buf->len);
        return;
    }

    /* Determine which socket and the other socket */
    Socket *socket, *other_socket;
    uv_stream_t *other_stream;

    /* Get proper stream pointers based on handle type */
    uv_stream_t *local_stream = (cnx->local_handle_type == UV_TCP)
        ? (uv_stream_t*)&cnx->local_uv_handle.tcp
        : (uv_stream_t*)&cnx->local_uv_handle.pipe;

    uv_stream_t *remote_stream = (cnx->remote_handle_type == UV_TCP)
        ? (uv_stream_t*)&cnx->remote_uv_handle.tcp
        : (uv_stream_t*)&cnx->remote_uv_handle.pipe;

    if (stream == local_stream) {
        socket = &cnx->local;
        other_socket = &cnx->remote;
        other_stream = remote_stream;
    } else {
        socket = &cnx->remote;
        other_socket = &cnx->local;
        other_stream = local_stream;
    }

    if (nread < 0) {
        /* Error or EOF - free buffer */
        if (buf->base)
            buffer_pool_free(buf->base, buf->len);

        if (nread == UV_EOF) {
            /* Clean EOF - use half-close semantics for TCP/Unix streams */
            if (socket->protocol == IPPROTO_TCP || socket->family == AF_UNIX) {
                handleReadEOF(cnx, socket, other_socket, stream, other_stream);
                return;
            }
        } else {
            /* Actual error - log it */
            logErrorConn(cnx, "read error: %s\n", uv_strerror((int)nread));
        }
        /* For errors or UDP, do immediate close */
        handleClose(cnx, socket, other_socket);
        return;
    }

    if (nread == 0) {
        /* EAGAIN - free buffer and try again later */
        if (buf->base)
            buffer_pool_free(buf->base, buf->len);
        return;
    }

    /* Update statistics */
    socket->totalBytesIn += nread;

    /* Check if the other socket is still open before writing */
    int *other_closing = (other_socket == &cnx->local)
        ? &cnx->local_handle_closing
        : &cnx->remote_handle_closing;

    if (*other_closing || uv_is_closing((uv_handle_t*)other_stream)) {
        /* Other side is closing, discard this data */
        buffer_pool_free(buf->base, buf->len);
        return;
    }

    /* Create write request with buffer info */
    WriteReq *wreq = (WriteReq*)malloc(sizeof(WriteReq));
    if (!wreq) {
        logErrorConn(cnx, "malloc failed for WriteReq\n");
        buffer_pool_free(buf->base, buf->len);
        handleClose(cnx, socket, other_socket);
        return;
    }

    wreq->cnx = cnx;
    wreq->buffer = buf->base;   /* Take ownership of buffer */
    wreq->buffer_size = nread;  /* Bytes being written (for stats) */
    wreq->alloc_size = buf->len; /* Allocated size (for pool) */
    wreq->socket = other_socket; /* Writing to OTHER socket */

    /* Set up uv_write request */
    uv_buf_t wrbuf = uv_buf_init(buf->base, nread);
    int ret = uv_write(&wreq->req, other_stream, &wrbuf, 1, tcp_write_cb);
    if (ret != 0) {
        logErrorConn(cnx, "uv_write error: %s\n", uv_strerror(ret));
        buffer_pool_free(wreq->buffer, wreq->alloc_size);
        free(wreq);
        handleClose(cnx, socket, other_socket);
        return;
    }

    /* Buffer and wreq will be freed in tcp_write_cb */
    other_socket->pendingBuffers++;
    cnx->pendingBytes += wreq->alloc_size;
    /* Same condition as the subtraction in tcp_write_cb(), so the total cannot drift */
    if (!cnx->coClosing)
        stats_pending_add(wreq->alloc_size);

    if (maxMemory > 0 && globalStats.pending_bytes > maxMemory) {
        enforceMemoryLimit();
        if (cnx->coClosing)
            return;
    }

    /* uv_write() writes at once when the kernel takes the data, but tcp_write_cb() runs only in the
       next loop iteration, so pendingBuffers alone also counts data that is already sent. Only data
       libuv still holds (write queue size > 0) means the receiver is behind. */
    if (cnx->maxPendingBuffers > 0 && other_socket->pendingBuffers >= cnx->maxPendingBuffers &&
        uv_stream_get_write_queue_size(other_stream) > 0) {
        uv_read_stop(stream);
        setReadPaused(cnx, socket, 1);
    }
}

/* TCP write completion callback */
static void tcp_write_cb(uv_write_t *req, int status)
{
    /* Get WriteReq which contains the connection and buffer */
    WriteReq *wreq = (WriteReq*)req;
    ConnectionInfo *cnx = wreq->cnx;

    /* Update statistics */
    wreq->socket->totalBytesOut += wreq->buffer_size;

    Socket *dst = wreq->socket;
    Socket *src = (dst == &cnx->local) ? &cnx->remote : &cnx->local;
    dst->pendingBuffers--;
    cnx->pendingBytes -= wreq->alloc_size;
    if (!cnx->coClosing)
        stats_pending_sub(wreq->alloc_size);

    /* Return buffer to pool */
    buffer_pool_free(wreq->buffer, wreq->alloc_size);

    /* Handle write errors */
    if (status < 0) {
        /* UV_ECANCELED: the handle was closed with writes still queued, nothing to report */
        if (status != UV_ECANCELED)
            logErrorConn(cnx, "write error: %s\n", uv_strerror(status));
        /* Determine which socket failed based on handle */
        Socket *socket, *other_socket;

        /* Get proper stream pointer based on handle type */
        uv_stream_t *local_stream = (cnx->local_handle_type == UV_TCP)
            ? (uv_stream_t*)&cnx->local_uv_handle.tcp
            : (uv_stream_t*)&cnx->local_uv_handle.pipe;

        if (req->handle == local_stream) {
            socket = &cnx->local;
            other_socket = &cnx->remote;
        } else {
            socket = &cnx->remote;
            other_socket = &cnx->local;
        }
        free(wreq);
        handleClose(cnx, socket, other_socket);
        return;
    }

    free(wreq);

    /* Resume at half the limit, not at zero: the kernel send buffer still holds data for the
       receiver, so the link stays busy while new data is read */
    if (src->readPaused && dst->pendingBuffers <= cnx->maxPendingBuffers / 2)
        resumeReading(cnx, src);
}

/* Handle close callback */
static void handle_close_cb(uv_handle_t *handle)
{
    /* Called after handle fully closed */
    if (!handle || !handle->data)
        return;

    ConnectionInfo *cnx = (ConnectionInfo*)handle->data;

    /* Mark the specific handle as closed */
    if ((uv_handle_t*)&cnx->local_uv_handle == handle) {
        cnx->local_handle_closing = 0;
        cnx->local_handle_initialized = 0;
    } else if ((uv_handle_t*)&cnx->remote_uv_handle == handle) {
        cnx->remote_handle_closing = 0;
        cnx->remote_handle_initialized = 0;
    } else if ((uv_handle_t*)&cnx->timeout_timer == handle) {
        cnx->timer_closing = 0;
        cnx->timer_initialized = 0;
    } else if ((uv_handle_t*)&cnx->connect_timer == handle) {
        cnx->connect_timer_closing = 0;
        cnx->connect_timer_initialized = 0;
    }

    freeConnectionIfDone(cnx);
}

/* Free a connection once nothing refers to it any more. Requests on the connection's own handles are
   finished before their handle's close callback; UDP replies to the client are queued on the
   listener's socket instead, and udp_sends_pending covers those. */
static void freeConnectionIfDone(ConnectionInfo *cnx)
{
    if (!cnx->local_handle_initialized && !cnx->local_handle_closing &&
        !cnx->remote_handle_initialized && !cnx->remote_handle_closing &&
        !cnx->timer_initialized && !cnx->timer_closing &&
        !cnx->connect_timer_initialized && !cnx->connect_timer_closing &&
        cnx->udp_sends_pending == 0) {
        /* Remove from doubly-linked list */
        if (cnx->prev) {
            cnx->prev->next = cnx->next;
        } else {
            connectionListHead = cnx->next;
        }
        if (cnx->next)
            cnx->next->prev = cnx->prev;

        activeConnections--;

        /* Clear all handle->data pointers AFTER removing from list but BEFORE freeing.
           This ensures any subsequent callbacks will see NULL and return early. */
        cnx->local_uv_handle.tcp.data = NULL;   /* Union - sets both tcp.data and udp.data */
        cnx->remote_uv_handle.tcp.data = NULL;  /* Union - sets both tcp.data and udp.data */
        cnx->timeout_timer.data = NULL;
        cnx->connect_timer.data = NULL;

        /* Free cached logging info */
        free(cnx->log_fromHost);
        free(cnx->log_toHost);

        /* Now safe to free the connection (no fixed buffers to free) */
        free(cnx);
    }
}

/* Forward declarations for UDP */
static void udp_send_cb(uv_udp_send_t *req, int status);
static void udp_timeout_cb(uv_timer_t *timer);
static void udp_local_recv_cb(uv_udp_t *handle, ssize_t nread, const uv_buf_t *buf, const struct sockaddr *addr, unsigned flags);
static int sockaddr_equal(struct sockaddr_storage const *a, struct sockaddr_storage const *b);

/* Connect the session's backend socket. The kernel then delivers only datagrams from the
   backend address and port (SAST-2026-12 H5: the unconnected socket forwarded anyone's
   datagrams to the client), fixes the local address to the backend-facing one, and reports
   ICMP errors. A connected socket must be disconnected before connecting to a new address. */
static int udp_connect_backend(ConnectionInfo *cnx, struct addrinfo const *ai)
{
    if (ai->ai_addrlen > sizeof(cnx->udp_peer))
        return UV_EINVAL;

    uv_udp_t *handle = &cnx->local_uv_handle.udp;
    if (cnx->udp_peer.ss_family != AF_UNSPEC) {
        int ret = uv_udp_connect(handle, NULL);
        if (ret != 0)
            return ret;
        memset(&cnx->udp_peer, 0, sizeof(cnx->udp_peer));
    }

    int ret = uv_udp_connect(handle, ai->ai_addr);
    if (ret == 0)
        memcpy(&cnx->udp_peer, ai->ai_addr, ai->ai_addrlen);
    return ret;
}

/* ICMP errors (port or host unreachable) of the connected backend socket. The session stays
   open, as it did when these errors were invisible: a restarted backend answers again. Report
   once per session - a client sending to a dead backend must not produce a line per datagram,
   and closing the session would only make every datagram open a new one and log again. */
static void udp_backend_error(ConnectionInfo *cnx, char const *what, int err)
{
    if (cnx->udp_error_logged || cnx->coClosing)
        return;
    cnx->udp_error_logged = 1;
    logErrorConn(cnx, "UDP %s: %s\n", what, uv_strerror(err));
}

/* A datagram longer than buffer_size arrives cut short (UV_UDP_PARTIAL). Forwarded, the receiver would take the
   part that fit for the whole message (e.g. a DNS answer with EDNS), so it is dropped and counted (SAST-2026-12 L11).
   Any client can send such datagrams: report the first, then at most one line a minute with the number dropped
   in between. Returns 1 if the datagram was dropped (buffer freed). */
static int udp_drop_if_partial(unsigned flags, uv_buf_t const *buf, ServerInfo const *srv, ConnectionInfo const *cnx,
                               struct sockaddr const *addr)
{
    static int reported;
    static uint64_t last_report_ms;
    static uint64_t unreported;

    if (!(flags & UV_UDP_PARTIAL))
        return 0;

    buffer_pool_free(buf->base, buf->len);
    stats_udp_oversized();

    uint64_t now = uv_now(main_loop);
    if (reported && now - last_report_ms < 60000) {
        unreported++;
        return 1;
    }
    reported = 1;
    last_report_ms = now;
    unsigned long long before = (unsigned long long)unreported;
    unreported = 0;

    if (cnx) {
        logWarningConn(cnx, "UDP datagram from backend longer than buffer_size %d dropped (%llu more since the last report)\n",
                       bufferSize, before);
        return 1;
    }
    char host[INET6_ADDRSTRLEN] = "?";
    unsigned port = 0;
    if (addr && uv_ip_name(addr, host, sizeof(host)) == 0)
        port = ntohs(addr->sa_family == AF_INET6 ? ((struct sockaddr_in6 const *)addr)->sin6_port
                                                 : ((struct sockaddr_in const *)addr)->sin_port);
    logWarning("rule '%s': UDP datagram from %s port %u longer than buffer_size %d dropped (%llu more since the last report)\n",
               srv && srv->logRuleName ? srv->logRuleName : "unnamed", host, port, bufferSize, before);
    return 1;
}

/* UDP send to backend - takes ownership of buffer */
static void udp_send_to_backend(ConnectionInfo *cnx, char *data, int data_len, int alloc_size)
{
    /* Check if local handle is closing */
    if (cnx->local_handle_closing || !cnx->local_handle_initialized ||
        uv_is_closing((uv_handle_t*)&cnx->local_uv_handle.udp)) {
        buffer_pool_free(data, alloc_size);  /* Can't send, return to pool */
        return;
    }

    /* Create send request with buffer info */
    UdpSendReq *sreq = (UdpSendReq*)malloc(sizeof(UdpSendReq));
    if (!sreq) {
        logErrorConn(cnx, "malloc failed for UdpSendReq\n");
        buffer_pool_free(data, alloc_size);
        return;
    }

    sreq->cnx = cnx;
    sreq->buffer = data;        /* Take ownership */
    sreq->buffer_size = data_len; /* Bytes being sent (for stats) */
    sreq->alloc_size = alloc_size; /* Allocated size (for pool) */
    sreq->is_to_backend = 1;

    struct addrinfo *backend_addr = cnx->selected_backend ? cnx->selected_backend->addrInfo : NULL;
    if (!backend_addr) {
        /* No valid destination -- server removed during config reload */
        logDebug("UDP send dropped: no backend address (server removed?)\n");
        buffer_pool_free(data, alloc_size);
        free(sreq);
        return;
    }

    /* DNS refresh may have moved the backend; follow it as the unconnected socket used to */
    if (!sockaddr_equal(&cnx->udp_peer, (struct sockaddr_storage const *)backend_addr->ai_addr)) {
        int ret = udp_connect_backend(cnx, backend_addr);
        if (ret != 0) {
            /* The socket may be left unconnected: close the session, the next datagram
               starts a new one (with a socket of the new address family, if it changed) */
            buffer_pool_free(data, alloc_size);
            free(sreq);
            logErrorConn(cnx, "UDP reconnect to changed backend address failed: %s, closing session\n",
                         uv_strerror(ret));
            handleClose(cnx, &cnx->local, &cnx->remote);
            return;
        }
    }

    /* Set up buffer for sending */
    uv_buf_t wrbuf = uv_buf_init(data, data_len);

    /* Connected socket: libuv rejects an explicit destination (UV_EISCONN) */
    cnx->udp_sends_pending++;
    int ret = uv_udp_send(&sreq->req, &cnx->local_uv_handle.udp, &wrbuf, 1, NULL, udp_send_cb);
    if (ret != 0) {
        cnx->udp_sends_pending--;
        logErrorConn(cnx, "uv_udp_send (to backend) error: %s\n", uv_strerror(ret));
        buffer_pool_free(sreq->buffer, sreq->alloc_size);
        free(sreq);
    }
}

/* UDP send to client - takes ownership of buffer */
static void udp_send_to_client(ConnectionInfo *cnx, char *data, int data_len, int alloc_size)
{
    ServerInfo *srv = (ServerInfo *)cnx->server;
    if (!srv) {
        buffer_pool_free(data, alloc_size);  /* Server gone, return to pool */
        return;
    }

    /* Check if server UDP handle is closing */
    if (!srv->handle_initialized || uv_is_closing((uv_handle_t*)&srv->uv_handle.udp)) {
        buffer_pool_free(data, alloc_size);  /* Can't send, return to pool */
        return;
    }

    /* Create send request with buffer info */
    UdpSendReq *sreq = (UdpSendReq*)malloc(sizeof(UdpSendReq));
    if (!sreq) {
        logErrorConn(cnx, "malloc failed for UdpSendReq\n");
        buffer_pool_free(data, alloc_size);
        return;
    }

    sreq->cnx = cnx;
    sreq->buffer = data;        /* Take ownership */
    sreq->buffer_size = data_len; /* Bytes being sent (for stats) */
    sreq->alloc_size = alloc_size; /* Allocated size (for pool) */
    sreq->is_to_backend = 0;
    sreq->dest_addr = cnx->remoteAddress;

    /* Set up buffer for sending */
    uv_buf_t wrbuf = uv_buf_init(data, data_len);

    /* The listener's socket outlives the session: a reply the kernel could not take yet (EAGAIN) stays
       queued after the session is evicted or timed out, and its callback must still find the session */
    cnx->udp_sends_pending++;
    int ret = uv_udp_send(&sreq->req, &srv->uv_handle.udp, &wrbuf, 1, (struct sockaddr*)&cnx->remoteAddress, udp_send_cb);
    if (ret != 0) {
        cnx->udp_sends_pending--;
        logErrorConn(cnx, "uv_udp_send (to client) error: %s\n", uv_strerror(ret));
        buffer_pool_free(sreq->buffer, sreq->alloc_size);
        free(sreq);
    }
}

/* UDP send completion callback */
static void udp_send_cb(uv_udp_send_t *req, int status)
{
    UdpSendReq *sreq = (UdpSendReq*)req;
    ConnectionInfo *cnx = sreq->cnx;

    /* Update statistics */
    if (sreq->is_to_backend) {
        cnx->local.totalBytesOut += sreq->buffer_size;
    } else {
        cnx->remote.totalBytesOut += sreq->buffer_size;
    }

    /* Return buffer to pool */
    buffer_pool_free(sreq->buffer, sreq->alloc_size);

    /* UV_ECANCELED: the handle is closing and the send was dropped, nothing to report */
    if (status < 0 && status != UV_ECANCELED) {
        /* The connected backend socket reports ICMP errors (port unreachable) on send too */
        if (sreq->is_to_backend)
            udp_backend_error(cnx, "send to backend failed", status);
        else
            logErrorConn(cnx, "UDP send error: %s\n", uv_strerror(status));
    }

    free(sreq);

    /* The session may have been closed while this send waited; it was kept for this callback */
    cnx->udp_sends_pending--;
    freeConnectionIfDone(cnx);
}

/* ===== UDP Hash Table and LRU Functions ===== */

/* Compare two socket addresses for equality */
static int sockaddr_equal(struct sockaddr_storage const *a, struct sockaddr_storage const *b)
{
    if (a->ss_family != b->ss_family) return 0;

    if (a->ss_family == AF_INET) {
        struct sockaddr_in const *sin_a = (struct sockaddr_in const *)a;
        struct sockaddr_in const *sin_b = (struct sockaddr_in const *)b;
        return sin_a->sin_addr.s_addr == sin_b->sin_addr.s_addr &&
               sin_a->sin_port == sin_b->sin_port;
    } else if (a->ss_family == AF_INET6) {
        struct sockaddr_in6 const *sin6_a = (struct sockaddr_in6 const *)a;
        struct sockaddr_in6 const *sin6_b = (struct sockaddr_in6 const *)b;
        return memcmp(&sin6_a->sin6_addr, &sin6_b->sin6_addr, 16) == 0 &&
               sin6_a->sin6_port == sin6_b->sin6_port;
    }

    return 0;
}

/* Hash function for (server, remote_address) tuple - DJB2 algorithm */
static uint32_t hash_udp_connection(ServerInfo const *srv, struct sockaddr_storage const *addr)
{
    uint32_t hash = 5381;  /* DJB2 hash initialization */

    /* Hash server pointer, folding its upper half in. Widened first: shifting a 32-bit uintptr_t by 32 is undefined
       behaviour (SAST-2026-12 L8); with 32-bit pointers the upper half is zero and the fold changes nothing. */
    uint64_t p = (uint64_t)(uintptr_t)srv;
    hash = ((hash << 5) + hash) + (uint32_t)(p ^ (p >> 32));

    /* Hash address based on family */
    if (addr->ss_family == AF_INET) {
        struct sockaddr_in const *sin = (struct sockaddr_in const *)addr;
        hash = ((hash << 5) + hash) + sin->sin_addr.s_addr;
        hash = ((hash << 5) + hash) + sin->sin_port;
    } else if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 const *sin6 = (struct sockaddr_in6 const *)addr;
        for (int i = 0; i < 16; i++) {
            hash = ((hash << 5) + hash) + sin6->sin6_addr.s6_addr[i];
        }
        hash = ((hash << 5) + hash) + sin6->sin6_port;
    }

    return hash % UDP_HASH_TABLE_SIZE;
}

/* Initialize UDP hash table */
static void init_udp_hash_table(void)
{
    if (udp_hash_table) return;  /* Already initialized */

    udp_hash_table = malloc(sizeof(UdpConnectionHashTable));
    if (!udp_hash_table) {
        logError("Failed to allocate UDP hash table\n");
        exit(1);
    }

    udp_hash_table->bucket_count = UDP_HASH_TABLE_SIZE;
    udp_hash_table->buckets = calloc(UDP_HASH_TABLE_SIZE, sizeof(ConnectionInfo*));
    if (!udp_hash_table->buckets) {
        logError("Failed to allocate UDP hash table buckets\n");
        exit(1);
    }
}

/* Lookup UDP connection in hash table by server and remote address */
static ConnectionInfo *lookup_udp_connection(ServerInfo const *srv, struct sockaddr_storage const *addr)
{
    if (!udp_hash_table) return NULL;

    uint32_t hash = hash_udp_connection(srv, addr);
    ConnectionInfo *conn = udp_hash_table->buckets[hash];

    /* Walk hash bucket chain */
    while (conn) {
        if (conn->server == srv &&
            conn->remote.protocol == IPPROTO_UDP &&
            sockaddr_equal(&conn->remoteAddress, addr)) {
            return conn;
        }
        conn = conn->hash_next;
    }

    return NULL;
}

/* Insert UDP connection into hash table */
static void hash_insert_udp_connection(ConnectionInfo *conn)
{
    if (!udp_hash_table) init_udp_hash_table();

    uint32_t hash = hash_udp_connection(conn->server, &conn->remoteAddress);

    /* Insert at head of bucket chain */
    conn->hash_next = udp_hash_table->buckets[hash];
    udp_hash_table->buckets[hash] = conn;
}

/* Remove UDP connection from hash table */
static void hash_remove_udp_connection(ConnectionInfo *conn)
{
    if (!udp_hash_table) return;

    uint32_t hash = hash_udp_connection(conn->server, &conn->remoteAddress);

    /* Find and remove from bucket chain */
    ConnectionInfo **pp = &udp_hash_table->buckets[hash];
    while (*pp && *pp != conn)
        pp = &(*pp)->hash_next;
    if (*pp) {
        *pp = conn->hash_next;
        conn->hash_next = NULL;
    }
}

/* Insert at head of LRU list (most recently used) */
static void lru_insert_head(ServerInfo *srv, ConnectionInfo *conn)
{
    conn->lru_prev = NULL;
    conn->lru_next = srv->udp_lru_head;

    if (srv->udp_lru_head) {
        srv->udp_lru_head->lru_prev = conn;
    } else {
        /* List was empty */
        srv->udp_lru_tail = conn;
    }

    srv->udp_lru_head = conn;
}

/* Remove from LRU list */
static void lru_remove(ServerInfo *srv, ConnectionInfo *conn)
{
    if (conn->lru_prev) {
        conn->lru_prev->lru_next = conn->lru_next;
    } else {
        /* Was at head */
        srv->udp_lru_head = conn->lru_next;
    }

    if (conn->lru_next) {
        conn->lru_next->lru_prev = conn->lru_prev;
    } else {
        /* Was at tail */
        srv->udp_lru_tail = conn->lru_prev;
    }

    conn->lru_prev = conn->lru_next = NULL;
}

/* Move to head of LRU list (mark as recently used) */
static void lru_touch(ServerInfo *srv, ConnectionInfo *conn)
{
    if (srv->udp_lru_head == conn) return;  /* Already at head */

    lru_remove(srv, conn);
    lru_insert_head(srv, conn);
}

/* Cleanup UDP hash table */
static void cleanup_udp_hash_table(void)
{
    if (!udp_hash_table) return;

    free(udp_hash_table->buckets);
    free(udp_hash_table);
    udp_hash_table = NULL;
}

/* ===== End of UDP Hash Table and LRU Functions ===== */

/* Find and close the oldest UDP connection for a given server (LRU eviction) */
static void close_oldest_udp_connection(ServerInfo *srv)
{
    /* O(1) - just get tail of LRU list */
    ConnectionInfo *oldest = srv->udp_lru_tail;

    if (oldest && !oldest->coClosing)
        handleClose(oldest, &oldest->remote, &oldest->local);
}

/* UDP timeout callback */
static void udp_timeout_cb(uv_timer_t *timer)
{
    ConnectionInfo *cnx = (ConnectionInfo*)timer->data;
    handleClose(cnx, &cnx->remote, &cnx->local);
}

/* UDP local (backend) receive callback */
static void udp_local_recv_cb(uv_udp_t *handle, ssize_t nread, const uv_buf_t *buf, const struct sockaddr *addr, unsigned flags)
{
    ConnectionInfo *cnx = (ConnectionInfo*)handle->data;

    if (nread < 0) {
        if (buf->base)
            buffer_pool_free(buf->base, buf->len);
        udp_backend_error(cnx, "backend receive failed", (int)nread);
        return;
    }

    /* The kernel filters a connected socket, but datagrams queued between bind and connect,
       or while reconnecting after a DNS change, came from anyone: drop all but the backend's
       (SAST-2026-12 H5). Silently - logging would let any sender flood the log. */
    if (nread == 0 || !addr || !sockaddr_equal(&cnx->udp_peer, (struct sockaddr_storage const *)addr)) {
        if (buf->base)
            buffer_pool_free(buf->base, buf->len);
        return;
    }

    if (udp_drop_if_partial(flags, buf, NULL, cnx, addr))
        return;

    /* Update statistics */
    cnx->local.totalBytesIn += nread;

    /* Send immediately to client - udp_send_to_client takes ownership of buf->base */
    udp_send_to_client(cnx, buf->base, (int)nread, buf->len);
}

/* Undo a new UDP session whose backend socket exists but which is not yet in the hash table or
   LRU list. handleClose() must not be used here: removing a session that was never inserted
   from the LRU list would clear the list head and tail and decrement another session's count. */
static void udp_session_setup_failed(ConnectionInfo *cnx, uv_buf_t const *buf)
{
    cnx->coClosing = 1;    /* never opened: no close event, and a reload must not finalize it */
    if (cnx->selected_backend)
        lb_backend_connection_end(cnx->selected_backend, 0, 0);
    cnx->local_handle_closing = 1;
    uv_close((uv_handle_t*)&cnx->local_uv_handle.udp, handle_close_cb);
    cnx->timer_closing = 1;
    uv_close((uv_handle_t*)&cnx->timeout_timer, handle_close_cb);
    buffer_pool_free(buf->base, buf->len);
}

/* UDP server receive callback */
static void udp_server_recv_cb(uv_udp_t *handle, ssize_t nread, const uv_buf_t *buf, const struct sockaddr *addr, unsigned flags)
{
    if (nread < 0) {
        logError("UDP server recv error: %s\n", uv_strerror((int)nread));
        if (buf->base)
            buffer_pool_free(buf->base, buf->len);
        return;
    }

    if (nread == 0 || addr == NULL) {
        if (buf->base)
            buffer_pool_free(buf->base, buf->len);
        return;
    }

    ServerInfo *srv = (ServerInfo*)handle->data;

    /* Before the session lookup: a cut datagram must neither open a session nor evict one */
    if (udp_drop_if_partial(flags, buf, srv, NULL, addr))
        return;

    uv_os_fd_t server_fd = INVALID_SOCKET;
    uv_fileno((uv_handle_t*)handle, &server_fd);

    /* Reject unknown address families */
    if (addr->sa_family != AF_INET && addr->sa_family != AF_INET6) {
        buffer_pool_free(buf->base, buf->len);
        return;
    }

    /* Convert to sockaddr_storage for hashing (zero-init to avoid uninitialized padding) */
    struct sockaddr_storage addr_storage;
    memset(&addr_storage, 0, sizeof(addr_storage));
    memcpy(&addr_storage, addr, addr->sa_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6));

    /* O(1) hash lookup instead of O(n) list scan */
    ConnectionInfo *cnx = lookup_udp_connection(srv, &addr_storage);

    if (cnx) {
        /* Existing connection - mark as recently used */
        lru_touch(srv, cnx);

        /* Refresh timeout (note: uv_timer_again is a no-op with repeat=0) */
        cnx->remoteTimeout = time(NULL) + srv->serverTimeout;
        uv_timer_stop(&cnx->timeout_timer);
        int timer_ret = uv_timer_start(&cnx->timeout_timer, udp_timeout_cb, (uint64_t)srv->serverTimeout * 1000, 0);
        if (timer_ret != 0)
            logErrorConn(cnx, "uv_timer_start error: %s\n", uv_strerror(timer_ret));

        /* Update statistics */
        cnx->remote.totalBytesIn += nread;

        /* Send immediately to backend - udp_send_to_backend takes ownership of buf->base */
        udp_send_to_backend(cnx, buf->base, (int)nread, buf->len);
        return;
    }

    /* New connection - check if we've reached the limit */
    if (srv->udp_connection_count >= (uint64_t)maxUdpConnections) {
        /* Close oldest connection to make room */
        close_oldest_udp_connection((ServerInfo*)srv);
    }

    cnx = allocateConnection();
    if (!cnx) {
        buffer_pool_free(buf->base, buf->len);
        return;
    }

    /* Setup minimal state needed for rule check */
    /* Copy address with correct size based on family (not full sockaddr_storage) */
    memset(&cnx->remoteAddress, 0, sizeof(cnx->remoteAddress));
    size_t addr_len = (addr->sa_family == AF_INET) ? sizeof(struct sockaddr_in) :
                      (addr->sa_family == AF_INET6) ? sizeof(struct sockaddr_in6) :
                      sizeof(struct sockaddr);
    memcpy(&cnx->remoteAddress, addr, addr_len);
    cnx->server = srv;

    LogEventCode logCode = checkConnectionAllowed(cnx);
    if (logCode != logAllowed) {
        stats_connection_denied();
        logEvent(cnx, srv, logCode);
        buffer_pool_free(buf->base, buf->len);
        freeUnhandledConnection(cnx);
        return;
    }

    /* Connection allowed - continue with full setup */
    cnx->remote.fd = server_fd;
    cnx->remote.family = srv->fromAddrInfo->ai_family;
    cnx->remote.protocol = IPPROTO_UDP;
    cnx->remoteTimeout = time(NULL) + srv->serverTimeout;
    cacheServerInfoForLogging(cnx, srv);

    /* Load balancing: select backend if rule has multiple backends */
    BackendInfo *backend = NULL;
    struct addrinfo *backend_addr = NULL;
    struct addrinfo *backend_source = NULL;

    if (srv->rule && srv->rule->backend_count > 0) {
        backend = lb_select_backend(srv->rule, &cnx->remoteAddress);
        if (backend) {
            cnx->selected_backend = backend;
            cnx->rule = srv->rule;
            lb_backend_connection_start(backend);
            cacheBackendInfoForLogging(cnx, backend);
            backend_addr = backend->addrInfo;
            backend_source = backend->sourceAddrInfo;

            /* Log connection details for debugging */
            if (backend_addr) {
                char dest_ip[INET6_ADDRSTRLEN];
                format_addr_ip(backend_addr, dest_ip, sizeof(dest_ip));
                logDebug("New UDP session -> backend=%s host=%s ip=%s port=%s\n",
                        backend->name ? backend->name : "unknown",
                        backend->host ? backend->host : "N/A",
                        dest_ip,
                        backend->port ? backend->port : "N/A");
            }
        }
    }

    /* No backend: every one of the rule was removed from DNS (see dns_refresh.c) */
    if (!backend_addr) {
        logErrorConn(cnx, "No backend address available\n");
        buffer_pool_free(buf->base, buf->len);
        freeUnhandledConnection(cnx);
        return;
    }

    /* Remote handle shared with server (don't initialize separate handle) */
    cnx->remote_handle_initialized = 0;

    /* Initialize timeout timer */
    int ret = uv_timer_init(main_loop, &cnx->timeout_timer);
    if (ret != 0) {
        logErrorConn(cnx, "uv_timer_init error: %s\n", uv_strerror(ret));
        if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
        buffer_pool_free(buf->base, buf->len);
        freeUnhandledConnection(cnx);
        return;
    }
    cnx->timeout_timer.data = cnx;
    ret = uv_timer_start(&cnx->timeout_timer, udp_timeout_cb, (uint64_t)srv->serverTimeout * 1000, 0);
    if (ret != 0) {
        logErrorConn(cnx, "uv_timer_start error: %s\n", uv_strerror(ret));
        if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
        uv_close((uv_handle_t*)&cnx->timeout_timer, handle_close_cb);
        buffer_pool_free(buf->base, buf->len);
        return;
    }
    cnx->timer_initialized = 1;

    /* Create local UDP socket for backend */
    ret = uv_udp_init(main_loop, &cnx->local_uv_handle.udp);
    if (ret != 0) {
        logErrorConn(cnx, "uv_udp_init error: %s\n", uv_strerror(ret));
        if (cnx->selected_backend) lb_backend_connection_end(cnx->selected_backend, 0, 0);
        cnx->timer_closing = 1;
        uv_close((uv_handle_t*)&cnx->timeout_timer, handle_close_cb);
        buffer_pool_free(buf->base, buf->len);
        return;
    }
    cnx->local_handle_type = UV_UDP;
    cnx->local_handle_initialized = 1;
    cnx->local_uv_handle.udp.data = cnx;

    cnx->local.family = backend_addr->ai_family;
    cnx->local.protocol = IPPROTO_UDP;
    cnx->local.totalBytesIn = cnx->local.totalBytesOut = 0;

    /* Bind socket - required to get fd for buffer size setting */
    if (backend_source) {
        ret = uv_udp_bind(&cnx->local_uv_handle.udp, backend_source->ai_addr, 0);
    } else {
        struct sockaddr_storage any_addr;
        memset(&any_addr, 0, sizeof(any_addr));
        if (backend_addr->ai_family == AF_INET6) {
            struct sockaddr_in6 *a = (struct sockaddr_in6 *)&any_addr;
            a->sin6_family = AF_INET6;
        } else {
            struct sockaddr_in *a = (struct sockaddr_in *)&any_addr;
            a->sin_family = AF_INET;
        }
        ret = uv_udp_bind(&cnx->local_uv_handle.udp, (struct sockaddr *)&any_addr, 0);
    }
    /* Continuing would let connect() bind any address, ignoring a configured source */
    if (ret != 0) {
        logErrorConn(cnx, "UDP bind error: %s\n", uv_strerror(ret));
        udp_session_setup_failed(cnx, buf);
        return;
    }

    set_socket_buffer_sizes((uv_handle_t *)&cnx->local_uv_handle.udp);

    /* Extract fd */
    uv_os_fd_t local_fd = INVALID_SOCKET;
    uv_fileno((uv_handle_t*)&cnx->local_uv_handle.udp, &local_fd);
    cnx->local.fd = local_fd;

    /* Connect before receiving, so nothing but the backend's replies is read (H5) */
    ret = udp_connect_backend(cnx, backend_addr);
    if (ret != 0) {
        logErrorConn(cnx, "UDP connect to backend failed: %s\n", uv_strerror(ret));
        udp_session_setup_failed(cnx, buf);
        return;
    }

    /* Start receiving on local socket */
    ret = uv_udp_recv_start(&cnx->local_uv_handle.udp, alloc_buffer_udp_server_cb, udp_local_recv_cb);
    if (ret != 0) {
        logErrorConn(cnx, "uv_udp_recv_start (local) error: %s\n", uv_strerror(ret));
        udp_session_setup_failed(cnx, buf);
        return;
    }

    /* Update statistics for initial data */
    cnx->remote.totalBytesIn += nread;

    /* Send initial data to backend - udp_send_to_backend takes ownership of buf->base */
    udp_send_to_backend(cnx, buf->base, (int)nread, buf->len);

    logEvent(cnx, srv, logOpened);
    stats_connection_accepted(IPPROTO_UDP);

    /* Add to both hash table and LRU list */
    hash_insert_udp_connection(cnx);
    lru_insert_head(srv, cnx);

    /* Increment UDP connection count for this forwarding rule */
    ((ServerInfo*)srv)->udp_connection_count++;
}

static void handleClose(ConnectionInfo *cnx, Socket *socket, Socket *other_socket)
{
    /* Finalize stats on first call (handleClose may be called twice, once per socket) */
    int logReason = (socket == &cnx->local) ? logLocalClosedFirst : logRemoteClosedFirst;
    finalizeConnection(cnx, logReason);

    /* Close the socket's libuv handle */
    if (socket->fd != INVALID_SOCKET) {
        uv_handle_t *handle = NULL;
        int *closing_flag = NULL;

        if (socket == &cnx->local && cnx->local_handle_initialized) {
            if (cnx->local_handle_type == UV_TCP) {
                handle = (uv_handle_t*)&cnx->local_uv_handle.tcp;
            } else if (cnx->local_handle_type == UV_NAMED_PIPE) {
                handle = (uv_handle_t*)&cnx->local_uv_handle.pipe;
            } else {
                handle = (uv_handle_t*)&cnx->local_uv_handle.udp;
            }
            closing_flag = &cnx->local_handle_closing;
        } else if (socket == &cnx->remote && cnx->remote_handle_initialized) {
            if (cnx->remote_handle_type == UV_TCP) {
                handle = (uv_handle_t*)&cnx->remote_uv_handle.tcp;
            } else if (cnx->remote_handle_type == UV_NAMED_PIPE) {
                handle = (uv_handle_t*)&cnx->remote_uv_handle.pipe;
            } else {
                handle = (uv_handle_t*)&cnx->remote_uv_handle.udp;
            }
            closing_flag = &cnx->remote_handle_closing;
        }

        if (handle && closing_flag && !(*closing_flag) && !uv_is_closing(handle)) {
            /* Stop reading/recv before closing (libuv best practice) */
            if (socket->protocol == IPPROTO_TCP || socket->family == AF_UNIX) {
                uv_read_stop((uv_stream_t*)handle);
            } else if (socket->protocol == IPPROTO_UDP) {
                uv_udp_recv_stop((uv_udp_t*)handle);
            }
            *closing_flag = 1;  /* Set BEFORE calling uv_close() */
            uv_close(handle, handle_close_cb);
        }

        socket->fd = INVALID_SOCKET;
    }

    /* Close timer if active */
    if (cnx->timer_initialized && !cnx->timer_closing && !uv_is_closing((uv_handle_t*)&cnx->timeout_timer)) {
        cnx->timer_closing = 1;  /* Set BEFORE calling uv_close() */
        uv_close((uv_handle_t*)&cnx->timeout_timer, handle_close_cb);
    }

    /* Close connect timer if active */
    if (cnx->connect_timer_initialized && !cnx->connect_timer_closing && !uv_is_closing((uv_handle_t*)&cnx->connect_timer)) {
        uv_timer_stop(&cnx->connect_timer);
        cnx->connect_timer_closing = 1;
        uv_close((uv_handle_t*)&cnx->connect_timer, handle_close_cb);
    }

    /* Close the other socket as well - no need to wait for buffers to drain */
    /* uv_close() will wait for pending I/O operations to complete */
    if (other_socket->fd != INVALID_SOCKET) {
        uv_handle_t *other_handle = NULL;
        int *other_closing_flag = NULL;

        if (other_socket == &cnx->local && cnx->local_handle_initialized) {
            if (cnx->local_handle_type == UV_TCP) {
                other_handle = (uv_handle_t*)&cnx->local_uv_handle.tcp;
            } else if (cnx->local_handle_type == UV_NAMED_PIPE) {
                other_handle = (uv_handle_t*)&cnx->local_uv_handle.pipe;
            } else {
                other_handle = (uv_handle_t*)&cnx->local_uv_handle.udp;
            }
            other_closing_flag = &cnx->local_handle_closing;
        } else if (other_socket == &cnx->remote && cnx->remote_handle_initialized) {
            if (cnx->remote_handle_type == UV_TCP) {
                other_handle = (uv_handle_t*)&cnx->remote_uv_handle.tcp;
            } else if (cnx->remote_handle_type == UV_NAMED_PIPE) {
                other_handle = (uv_handle_t*)&cnx->remote_uv_handle.pipe;
            } else {
                other_handle = (uv_handle_t*)&cnx->remote_uv_handle.udp;
            }
            other_closing_flag = &cnx->remote_handle_closing;
        }

        if (other_handle && other_closing_flag && !(*other_closing_flag) && !uv_is_closing(other_handle)) {
            /* Stop reading/recv before closing (libuv best practice) */
            if (other_socket->protocol == IPPROTO_TCP || other_socket->family == AF_UNIX) {
                uv_read_stop((uv_stream_t*)other_handle);
            } else if (other_socket->protocol == IPPROTO_UDP) {
                uv_udp_recv_stop((uv_udp_t*)other_handle);
            }
            *other_closing_flag = 1;  /* Set BEFORE calling uv_close() */
            uv_close(other_handle, handle_close_cb);
            other_socket->fd = INVALID_SOCKET;
        }
    }
}

static LogEventCode checkConnectionAllowedAddr(struct sockaddr_storage const *addr, ServerInfo const *srv)
{
    AddrPatternSubject subj;
    if (addr_pattern_subject_init(&subj, addr) != 0) {
        logError("access check: unsupported address family %d\n", (int)addr->ss_family);
        return logDenied;
    }

    /* 1. Check global allow rules. If there are no
        global allow rules, it's presumed OK at
        this step. If there are any, and it doesn't
        match at least one, kick it out. */
    int good = 1;
    for (int j = 0; j < globalRulesCount; ++j) {
        if (allRules[j].type == allowRule) {
            good = 0;
            if (addr_pattern_match(&allRules[j].matcher, &subj)) {
                good = 1;
                break;
            }
        }
    }
    if (!good)
        return logNotAllowed;
    /* 2. Check global deny rules. If it matches
        any of the global deny rules, kick it out. */
    for (int j = 0; j < globalRulesCount; ++j) {
        if (allRules[j].type == denyRule
            && addr_pattern_match(&allRules[j].matcher, &subj)) {
            return logDenied;
        }
    }
    /* 3. Check allow rules specific to this forwarding rule.
        If there are none, it's OK. If there are any,
        it must match at least one. */
    good = 1;
    for (int j = 0; j < srv->rulesCount; ++j) {
        if (allRules[srv->rulesStart + j].type == allowRule) {
            good = 0;
            if (addr_pattern_match(&allRules[srv->rulesStart + j].matcher, &subj)) {
                good = 1;
                break;
            }
        }
    }
    if (!good)
        return logNotAllowed;
    /* 4. Check deny rules specific to this forwarding rule. If
        it matches any of the deny rules, kick it out. */
    for (int j = 0; j < srv->rulesCount; ++j) {
        if (allRules[srv->rulesStart + j].type == denyRule
            && addr_pattern_match(&allRules[srv->rulesStart + j].matcher, &subj)) {
            return logDenied;
        }
    }

    return logAllowed;
}

static LogEventCode checkConnectionAllowed(ConnectionInfo const *cnx)
{
    return checkConnectionAllowedAddr(&cnx->remoteAddress, cnx->server);
}

#if !_WIN32
RETSIGTYPE hup(int s)
{
    (void)s;

    /* Ignore if reload is already in progress */
    if (config_reload_pending)
        return;

    logInfo("received SIGHUP, reloading configuration...\n");
    /* Load and check the new configuration while the current one keeps running: a typo, a
       missing include or a failed DNS lookup must not take the service down (SAST-2026-12 M4) */
    YamlConfig *config = loadConfiguration(options.conf_file);
    if (!config) {
        logError("configuration not reloaded, %s has errors: keeping the current configuration\n",
                 options.conf_file);
        return;
    }
    pendingConfig = config;
    /* Stop stats timers before reload */
    stats_stop_timers();
    /* Set flag - finishReload() runs after all listeners are closed */
    config_reload_pending = 1;
    /* Clear old configuration - this starts async close of server handles */
    clearConfiguration();
}
#endif /* _WIN32 */

/* Debug: walk all handles and print their type/state */
static void debug_walk_cb(uv_handle_t* handle, void* arg)
{
    int *count = (int*)arg;
    const char *type_name = uv_handle_type_name(handle->type);
    if (!type_name)
        type_name = "unknown";

    logDebug("  handle %d: type=%s, closing=%d, data=%p\n", *count, type_name, uv_is_closing(handle), handle->data);
    (*count)++;
}

/* Signal handle close callback - called when signal handle finishes closing */
static void signal_handle_close_cb(uv_handle_t* handle)
{
    logDebug("signal handle close callback\n");
    (void)handle;
    /* Nothing to do - just allows the close to complete properly */
}

RETSIGTYPE quit(int s)
{
    (void)s;

    logInfo("forced quit - closing connections gracefully\n");

    /* Stop and close signal handlers to allow loop to exit cleanly */
    uv_signal_stop(&sighup_handle);
    uv_signal_stop(&sigint_handle);
    uv_signal_stop(&sigterm_handle);
    uv_signal_stop(&sigpipe_handle);
    uv_close((uv_handle_t*)&sighup_handle, signal_handle_close_cb);
    uv_close((uv_handle_t*)&sigint_handle, signal_handle_close_cb);
    uv_close((uv_handle_t*)&sigterm_handle, signal_handle_close_cb);
    uv_close((uv_handle_t*)&sigpipe_handle, signal_handle_close_cb);

    /* Stop and close stats timers */
    stats_shutdown();

    /* Close buffer pool trim timer (keeps loop alive if not closed) */
    buffer_pool_close_timer();

    /* A reload still waiting for the old listeners to close must not start new ones */
    config_reload_pending = 0;
    yaml_config_free(pendingConfig);
    pendingConfig = NULL;

    /* Close all server listeners (stops accepting new connections) */
    clearConfiguration();

    /* Close all active connection handles (iterate carefully as list may be modified) */
    ConnectionInfo *cnx = connectionListHead;
    while (cnx) {
        ConnectionInfo *next = cnx->next;  /* Save next before async close */

        /* Close local handle if initialized and not already closing */
        if (cnx->local_handle_initialized && !cnx->local_handle_closing) {
            cnx->local_handle_closing = 1;
            if (cnx->local_handle_type == UV_TCP)
                uv_close((uv_handle_t*)&cnx->local_uv_handle.tcp, handle_close_cb);
            else if (cnx->local_handle_type == UV_UDP)
                uv_close((uv_handle_t*)&cnx->local_uv_handle.udp, handle_close_cb);
            else if (cnx->local_handle_type == UV_NAMED_PIPE)
                uv_close((uv_handle_t*)&cnx->local_uv_handle.pipe, handle_close_cb);
        }

        /* Close remote handle if initialized and not already closing */
        if (cnx->remote_handle_initialized && !cnx->remote_handle_closing) {
            cnx->remote_handle_closing = 1;
            if (cnx->remote_handle_type == UV_TCP)
                uv_close((uv_handle_t*)&cnx->remote_uv_handle.tcp, handle_close_cb);
            else if (cnx->remote_handle_type == UV_UDP)
                uv_close((uv_handle_t*)&cnx->remote_uv_handle.udp, handle_close_cb);
            else if (cnx->remote_handle_type == UV_NAMED_PIPE)
                uv_close((uv_handle_t*)&cnx->remote_uv_handle.pipe, handle_close_cb);
        }

        /* Close timeout timer if initialized and not already closing */
        if (cnx->timer_initialized && !cnx->timer_closing) {
            cnx->timer_closing = 1;
            uv_close((uv_handle_t*)&cnx->timeout_timer, handle_close_cb);
        }

        /* Close connect timer if initialized and not already closing */
        if (cnx->connect_timer_initialized && !cnx->connect_timer_closing) {
            cnx->connect_timer_closing = 1;
            uv_close((uv_handle_t*)&cnx->connect_timer, handle_close_cb);
        }

        cnx = next;
    }

    /* Run event loop to process close callbacks
     * Hybrid approach: UV_RUN_NOWAIT (fast) + periodic UV_RUN_ONCE (ensures close callbacks) */
    logDebug("processing close callbacks...\n");
    int iterations = 0;

    while (uv_loop_alive(main_loop) && iterations < RINETD_CLEANUP_MAX_ITERATIONS) {
        /* Use UV_RUN_ONCE to wait for events (including close callbacks)
         * This ensures close callbacks are processed without busy-waiting */
        uv_run(main_loop, UV_RUN_ONCE);

        iterations++;

        /* Diagnostic logging */
        if (iterations % 10 == 0) {
            uv_metrics_t metrics;
            uv_metrics_info(main_loop, &metrics);
            logDebug("closing: iteration %d -- %llu events -- alive=%d -- handles=%u\n",
                     iterations, (unsigned long long)metrics.events_waiting, uv_loop_alive(main_loop),
                     main_loop->active_handles);
        }
    }

    if (iterations >= RINETD_CLEANUP_MAX_ITERATIONS) {
        logWarning("some handles may not have closed cleanly\n");
        /* Debug: enumerate all remaining handles */
        int handle_count = 0;
        logDebug("enumerating remaining handles:\n");
        uv_walk(main_loop, debug_walk_cb, &handle_count);
        logDebug("total handles: %d\n", handle_count);
    } else {
        logDebug("all handles closed successfully\n");
    }

    /* Flush the log before closing */
    if (logFd != -1) {
        uv_fs_t req;
        int ret = uv_fs_close(NULL, &req, logFd, NULL);
        uv_fs_req_cleanup(&req);
        if (ret < 0) {
            /* Don't use logWarning here - log file is being closed */
            fprintf(stderr, "uv_fs_close failed during shutdown: %s\n", uv_strerror(ret));
        }
        logFd = -1;
    }

    /* Shutdown buffer pool */
    buffer_pool_shutdown();

    /* Cleanup UDP hash table */
    cleanup_udp_hash_table();

    /* Cleanup YAML rules */
    cleanup_yaml_rules();

    /* Close the event loop */
    uv_loop_close(main_loop);

    unregisterPID();

    logInfo("graceful shutdown complete\n");
    exit(0);
}

#if !_WIN32
/* Open for the process lifetime: the lock on it tells a second instance that this one is running */
static int pidFd = -1;
static char *pidFilePath = NULL;
#endif

/*
 * fopen("w") as root followed a symlink and truncated its target, and let a second instance overwrite the PID of the
 * first (SAST-2026-12 L3). The file is opened without following a symlink and without truncating, locked, and only
 * then truncated and written; the lock is held until exit. Failing to write it is not fatal (non-Linux may lack
 * /var/run), another instance holding it is; a filesystem without locks gets the file written unlocked.
 */
void registerPID(char const *pid_file_name)
{
#if !_WIN32
    int fd = open(pid_file_name, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        if (errno == ELOOP)
            logError("PID file %s is a symbolic link: PID was not logged\n", pid_file_name);
        else
            logError("couldn't write to %s. PID was not logged (%m).\n", pid_file_name);
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        logError("PID file %s is not a regular file: PID was not logged\n", pid_file_name);
        close(fd);
        return;
    }
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    if (fcntl(fd, F_SETLK, &lock) != 0) {
        int err = errno;
        if (err == EACCES || err == EAGAIN) {
            logError("PID file %s is locked: another rinetd-uv is running with it (each instance needs a pid_file of its own)\n",
                     pid_file_name);
            exit(1);
        }
        /* No lock support (NFSv3 without lockd: ENOLCK, some FUSE and network filesystems: EOPNOTSUPP, EINVAL):
           write the PID as before 3.0 rather than not at all; only the second-instance check is lost */
        logWarning("couldn't lock %s (%s): PID is logged, but a second instance using it would not be detected\n",
                   pid_file_name, strerror(err));
    }
    char text[32];
    int len = snprintf(text, sizeof(text), "%ld\n", (long)getpid());
    if (ftruncate(fd, 0) != 0 || write(fd, text, (size_t)len) != len) {
        logError("couldn't write to %s. PID was not logged (%m).\n", pid_file_name);
        close(fd);
        return;
    }
    pidFd = fd;
    pidFilePath = strdup(pid_file_name);
#else
    /* add other systems with wherever they register processes */
    (void)pid_file_name;
#endif
}

/* Remove the PID file at exit, if the path still names the file this process wrote */
static void unregisterPID(void)
{
#if !_WIN32
    if (pidFd < 0)
        return;
    struct stat ours, now;
    if (pidFilePath && fstat(pidFd, &ours) == 0 && lstat(pidFilePath, &now) == 0 && ours.st_dev == now.st_dev
        && ours.st_ino == now.st_ino)
        unlink(pidFilePath);
    close(pidFd);   /* releases the lock, after the unlink: a new instance cannot lock the file being removed */
    pidFd = -1;
    free(pidFilePath);
    pidFilePath = NULL;
#endif
}

/* Initialize servers from YAML rules (called after yaml_config_parse) */
void initializeFromYamlRules(void)
{
    if (!yamlRules)
        return;

    /* Collect all listeners from all rules into seInfo array */
    for (int r = 0; r < yamlRulesCount; r++) {
        RuleInfo *rule = &yamlRules[r];

        for (int l = 0; l < rule->listener_count; l++) {
            ServerInfo *srv_original = rule->listeners[l];

            /* Link listener to its rule */
            srv_original->rule = rule;

            /* Copy access rules reference */
            srv_original->rulesStart = rule->rulesStart;
            srv_original->rulesCount = rule->rulesCount;

            /* Add to global seInfo array */
            seInfo = (ServerInfo *)realloc(seInfo, sizeof(ServerInfo) * (seTotal + 1));
            if (!seInfo) {
                logError("realloc failed for ServerInfo\n");
                exit(1);
            }

            /* Copy ServerInfo (but keep pointer to rule) */
            seInfo[seTotal] = *srv_original;
            seInfo[seTotal].rule = rule;

            /* Update the rule's listener pointer to point to seInfo entry */
            rule->listeners[l] = &seInfo[seTotal];

            /* Free the original ServerInfo shell (fields now owned by seInfo) */
            free(srv_original);

            seTotal++;
        }

        logInfo("Rule '%s': %d listener(s), %d backend(s), algorithm=%s\n",
                rule->name ? rule->name : "unnamed",
                rule->listener_count,
                rule->backend_count,
                lb_algorithm_name(rule->algorithm));
    }

}

#if HAVE_DAEMON
/*
 * The daemon runs in /, so a relative -c path is made absolute before it goes there: the start, every reload and the
 * include patterns (relative to the main file's directory) use it. Not realpath(): a symlinked configuration is followed
 * again at each reload, so that pointing the link elsewhere and sending SIGHUP loads the new file.
 */
static char const *absoluteConfigPath(char const *path)
{
    if (!path || path[0] == '/')
        return path;
    char *cwd = getcwd(NULL, 0);
    if (!cwd) {
        logError("cannot make %s absolute, the current directory is unknown: %s\n", path, strerror(errno));
        exit(1);
    }
    size_t len = strlen(cwd) + 1 + strlen(path) + 1;
    char *absolute = malloc(len);
    if (!absolute) {
        logError("malloc failed for the configuration path\n");
        exit(1);
    }
    snprintf(absolute, len, "%s/%s", cwd, path);
    free(cwd);
    return absolute;
}
#endif

static char const *findConfigFile(void)
{
    /* Check for config files in order: .yaml, .yml */
    static char const *candidates[] = {
        RINETD_CONFIG_FILE_YAML,
        RINETD_CONFIG_FILE_YML,
        NULL
    };

    char const *selected = NULL;
    for (int i = 0; candidates[i] != NULL; i++) {
        if (access(candidates[i], R_OK) != 0)
            continue;
        if (!selected) {
            selected = candidates[i];
        } else {
            logWarning("multiple config files found: using %s, ignoring %s\n", selected, candidates[i]);
        }
    }

    if (selected)
        return selected;
    /* Only a pre-3.0 file: return it so that readConfiguration() explains how to convert it */
    if (access(RINETD_CONFIG_FILE_CONF, R_OK) == 0)
        return RINETD_CONFIG_FILE_CONF;
    /* None found - the default name gives a clear "cannot open" error */
    return RINETD_CONFIG_FILE_YAML;
}

static int readArgs (int argc, char **argv, RinetdOptions *options)
{
    for (;;) {
        int option_index = 0;
        static struct option long_options[] = {
            {"conf-file",  1, 0, 'c'},
            {"debug",      0, 0, 'd'},
            {"foreground", 0, 0, 'f'},
            {"help",       0, 0, 'h'},
            {"test",       0, 0, 't'},
            {"version",    0, 0, 'v'},
            {0, 0, 0, 0}
        };

        int c = getopt_long(argc, argv, "c:dfhtv", long_options, &option_index);
        if (c == -1)
            break;

        switch (c) {
            case 'c':
                options->conf_file = optarg;
                conf_file_explicit = 1;
                if (!options->conf_file) {
                    logError("configuration filename not accepted\n");
                    exit(1);
                }
                break;
            case 'd':
                options->debug = 1;
                break;
            case 'f':
                options->foreground = 1;
                break;
            case 't':
                options->test = 1;
                break;
            case 'h':
                printf("Usage: rinetd-uv [OPTION]\n"
                    "  -c, --conf-file FILE   read configuration from FILE\n"
                    "  -d, --debug            enable debug logging\n"
                    "  -f, --foreground       do not run in the background\n"
                    "  -h, --help             display this help\n"
                    "  -t, --test             check the configuration and exit (0 if usable, 1 if not)\n"
                    "  -v, --version          display version number\n\n"
                    "Without -c, searches for config in order:\n"
                    "  " RINETD_CONFIG_FILE_YAML "\n"
                    "  " RINETD_CONFIG_FILE_YML "\n\n"
                    "Most options are controlled through the configuration file.\n"
                    "See the rinetd-uv(8) manpage for more information.\n");
                exit(0);
            case 'v':
                printf ("rinetd-uv %s\n", PACKAGE_VERSION);
                exit(0);
            case '?':
            default:
                exit(1);
        }
    }
    return 0;
}
