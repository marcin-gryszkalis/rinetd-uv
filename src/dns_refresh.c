/* Copyright © 2026 Marcin Gryszkalis <mg@fork.pl>

   This software is released for free use under the terms of
   the GNU Public License, version 2 or higher. NO WARRANTY
   IS EXPRESSED OR IMPLIED. USE THIS SOFTWARE AT YOUR OWN RISK. */

#if HAVE_CONFIG_H
#   include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_refresh.h"
#include "loadbalancer.h"
#include "log.h"
#include "net.h"
#include "rinetd.h"

/* ---------------------------------------------------------------------------
   DnsQuery: a lookup that outlives its owner safely (SAST-2026-12 H6)
   --------------------------------------------------------------------------- */

struct _dns_query {
    uv_getaddrinfo_t req;       /* req.data = this */
    DnsQuery **slot;            /* owner's pointer to this query; NULL once detached */
    void *owner;
    DnsQueryCb cb;
};

static void dns_query_done(uv_getaddrinfo_t *req, int status, struct addrinfo *res)
{
    DnsQuery *q = (DnsQuery *)req->data;

    if (q->slot) {
        *q->slot = NULL;
        q->cb(q->owner, status, status < 0 ? NULL : res);
        if (status < 0 && res)
            uv_freeaddrinfo(res);
    } else {
        logDebug("DNS lookup finished after its owner was released, result discarded\n");
        if (res)
            uv_freeaddrinfo(res);
    }
    free(q);
}

int dns_query_start(DnsQuery **slot, void *owner, DnsQueryCb cb,
                    char const *host, char const *port, int protocol)
{
    *slot = NULL;
    if (!host)
        return -1;

    DnsQuery *q = calloc(1, sizeof(*q));
    if (!q) {
        logError("out of memory starting DNS lookup for %s\n", host);
        return -1;
    }
    q->req.data = q;
    q->slot = slot;
    q->owner = owner;
    q->cb = cb;

    struct addrinfo hints = {
        .ai_family = AF_UNSPEC,
        .ai_protocol = protocol,
        .ai_socktype = protocol == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM,
        .ai_flags = AI_PASSIVE,
    };
    int ret = uv_getaddrinfo(main_loop, &q->req, dns_query_done, host, port, &hints);
    if (ret != 0) {
        logError("uv_getaddrinfo failed for %s: %s\n", host, uv_strerror(ret));
        free(q);
        return -1;
    }
    *slot = q;
    return 0;
}

void dns_query_detach(DnsQuery **slot)
{
    DnsQuery *q = *slot;
    if (!q)
        return;
    *slot = NULL;
    q->slot = NULL;
    /* Best effort: frees the thread-pool slot if the lookup has not started
       yet; either way dns_query_done() runs later and frees q. */
    uv_cancel((uv_req_t *)&q->req);
}

/* ---------------------------------------------------------------------------
   YAML backend refresh (SAST-2026-12 M5)

   One DnsTarget per refreshed name: an explicit backend, or all implicit
   backends expanded from one multi-IP name (a "group"). Targets are allocated
   separately because they contain a libuv timer, which must not move, while
   rule->backends is an array. Backends of a group are never moved or freed
   at run time either: connections keep BackendInfo pointers and the affinity
   table keeps indices. An address that left DNS disables its backend (no new
   connections, existing ones drain); a new address reuses an idle disabled
   backend or is appended into capacity reserved at start-up.
   --------------------------------------------------------------------------- */

struct _dns_target {
    uv_timer_t timer;           /* timer.data = this */
    DnsQuery *query;
    RuleInfo *rule;             /* NULL once released */
    char *host, *port;
    int protocol;
    int period;                 /* seconds, > 0 */
    int group;                  /* 1: implicit backends of a multi-IP name */
    DnsProtoFilter proto;       /* family filter the name was resolved with at load */
    int backend_index;          /* group == 0: index of the backend in rule->backends */
};

static int effective_period(RuleInfo const *rule, BackendInfo const *b)
{
    if (b->dns_refresh_period >= 0)
        return b->dns_refresh_period;
    if (rule->dns_refresh_period >= 0)
        return rule->dns_refresh_period;
    return globalDnsRefreshPeriod;
}

static int is_refreshable(RuleInfo const *rule, BackendInfo const *b)
{
    return b->host && !b->unixPath && !isIpAddress(b->host) && effective_period(rule, b) > 0;
}

static char const *backend_label(BackendInfo const *b)
{
    return b->name ? b->name : (b->host ? b->host : "?");
}

/* Same family, address and port; protocol and flags do not matter. */
static int same_address(struct addrinfo const *a, struct addrinfo const *b)
{
    if (!a || !b || !a->ai_addr || !b->ai_addr || a->ai_family != b->ai_family)
        return 0;
    if (a->ai_family == AF_INET) {
        struct sockaddr_in const *x = (struct sockaddr_in const *)a->ai_addr;
        struct sockaddr_in const *y = (struct sockaddr_in const *)b->ai_addr;
        return x->sin_addr.s_addr == y->sin_addr.s_addr && x->sin_port == y->sin_port;
    }
    if (a->ai_family == AF_INET6) {
        struct sockaddr_in6 const *x = (struct sockaddr_in6 const *)a->ai_addr;
        struct sockaddr_in6 const *y = (struct sockaddr_in6 const *)b->ai_addr;
        return memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr)) == 0 && x->sin6_port == y->sin6_port;
    }
    return 0;
}

static void free_backend_addr(BackendInfo *b)
{
    if (!b->addrInfo)
        return;
    if (b->addrInfo_is_dup)
        lb_free_dup_addrinfo(b->addrInfo);
    else
        freeaddrinfo(b->addrInfo);
    b->addrInfo = NULL;
}

static void enable_backend(BackendInfo *b)
{
    b->disabled = 0;
    b->healthy = 1;
    b->consecutive_failures = 0;
    b->current_weight = 0;
}

/* Explicit backend: the first address the family filter accepts, as at load. */
static void apply_single(DnsTarget *t, struct addrinfo *res)
{
    RuleInfo *rule = t->rule;
    BackendInfo *b = &rule->backends[t->backend_index];

    struct addrinfo *pick = NULL;
    for (struct addrinfo *ai = res; ai && !pick; ai = ai->ai_next)
        if (dns_proto_accepts(t->proto, ai->ai_family))
            pick = ai;
    if (!pick) {
        logWarning("DNS refresh for %s returned no usable address, keeping %s\n", t->host, backend_label(b));
        return;
    }
    if (same_address(pick, b->addrInfo))
        return;

    struct addrinfo *first = lb_dup_addrinfo(pick);
    if (!first) {
        logError("out of memory applying DNS refresh for %s\n", t->host);
        return;
    }
    char old_ip[INET6_ADDRSTRLEN], new_ip[INET6_ADDRSTRLEN];
    format_addr_ip(b->addrInfo, old_ip, sizeof(old_ip));
    format_addr_ip(first, new_ip, sizeof(new_ip));
    logInfo("DNS refresh: backend %s of rule '%s' now resolves to %s (was %s)\n",
            backend_label(b), rule->name ? rule->name : "?", new_ip, old_ip);

    free_backend_addr(b);
    b->addrInfo = first;
    b->addrInfo_is_dup = 1;
    enable_backend(b);
    lb_rule_update_stats(rule);
}

/* Appends a backend for addr, modelled on an existing member of the group. */
static int append_member(DnsTarget *t, BackendInfo const *model, struct addrinfo const *addr)
{
    RuleInfo *rule = t->rule;
    if (rule->backend_count >= rule->backend_capacity)
        return -1;

    int index = 0;
    for (int i = 0; i < rule->backend_count; ++i)
        if (rule->backends[i].dns_target == t && rule->backends[i].dns_ip_index >= index)
            index = rule->backends[i].dns_ip_index + 1;

    BackendInfo nb;
    lb_backend_init(&nb);
    char name[300];
    snprintf(name, sizeof(name), "%s[%d]", model->dns_parent_name ? model->dns_parent_name : t->host, index);
    nb.name = strdup(name);
    nb.host = strdup(t->host);
    nb.port = t->port ? strdup(t->port) : NULL;
    nb.dns_parent_name = strdup(model->dns_parent_name ? model->dns_parent_name : t->host);
    nb.addrInfo = lb_dup_addrinfo(addr);
    nb.addrInfo_is_dup = 1;
    if (model->sourceAddrInfo) {
        nb.sourceAddrInfo = lb_dup_addrinfo(model->sourceAddrInfo);
        nb.sourceAddrInfo_is_dup = 1;
    }
    if (!nb.name || !nb.host || (t->port && !nb.port) || !nb.dns_parent_name || !nb.addrInfo
            || (model->sourceAddrInfo && !nb.sourceAddrInfo)) {
        lb_backend_cleanup(&nb);
        return -1;
    }
    nb.protocol = model->protocol;
    nb.weight = model->weight;
    nb.effective_weight = model->weight;
    nb.dns_refresh_period = model->dns_refresh_period;
    nb.dns_target = t;
    nb.is_implicit = 1;
    nb.dns_ip_index = index;
    nb.dns_proto = model->dns_proto;
    rule->backends[rule->backend_count++] = nb;
    return 0;
}

/* LB_MAX_BACKENDS_PER_RULE is a const int, not a C99 constant expression. */
enum { GROUP_MAX_ADDRESSES = 256 };

static void apply_group(DnsTarget *t, struct addrinfo *res)
{
    RuleInfo *rule = t->rule;
    struct addrinfo *cand[GROUP_MAX_ADDRESSES];
    int matched[GROUP_MAX_ADDRESSES] = { 0 };
    int ncand = 0;
    int limit = LB_MAX_BACKENDS_PER_RULE < GROUP_MAX_ADDRESSES ? LB_MAX_BACKENDS_PER_RULE : GROUP_MAX_ADDRESSES;

    for (struct addrinfo *ai = res; ai && ncand < limit; ai = ai->ai_next) {
        if (!dns_proto_accepts(t->proto, ai->ai_family))
            continue;
        int dup = 0;
        for (int c = 0; c < ncand && !dup; ++c)
            dup = same_address(cand[c], ai);
        if (!dup)
            cand[ncand++] = ai;
    }
    /* An answer without usable addresses is more likely a resolver or zone
       problem than a real change; keep serving the known addresses. */
    if (ncand == 0) {
        logWarning("DNS refresh for %s returned no usable address, keeping current backends\n", t->host);
        return;
    }

    BackendInfo const *model = NULL;
    for (int i = 0; i < rule->backend_count; ++i) {
        BackendInfo *b = &rule->backends[i];
        if (b->dns_target != t)
            continue;
        model = model ? model : b;
        int found = -1;
        for (int c = 0; c < ncand && found < 0; ++c)
            if (!matched[c] && same_address(b->addrInfo, cand[c]))
                found = c;
        if (found >= 0) {
            matched[found] = 1;
            if (b->disabled) {
                enable_backend(b);
                logInfo("DNS refresh: re-enabling implicit backend %s - address is back in DNS\n", backend_label(b));
            }
        } else if (!b->disabled) {
            char ip[INET6_ADDRSTRLEN];
            format_addr_ip(b->addrInfo, ip, sizeof(ip));
            b->disabled = 1;
            b->healthy = 0;
            logInfo("DNS refresh: removing implicit backend %s - IP %s no longer in DNS\n", backend_label(b), ip);
        }
    }
    if (!model)
        return;

    for (int c = 0; c < ncand; ++c) {
        if (matched[c])
            continue;
        char ip[INET6_ADDRSTRLEN];
        format_addr_ip(cand[c], ip, sizeof(ip));

        /* Prefer a disabled backend without connections, so no traffic of a
           live UDP session moves to the new address; then free capacity; a
           busy disabled backend only as the last resort. */
        BackendInfo *slot = NULL, *busy = NULL;
        for (int i = 0; i < rule->backend_count && !slot; ++i) {
            BackendInfo *b = &rule->backends[i];
            if (b->dns_target != t || !b->disabled)
                continue;
            if (b->active_connections == 0)
                slot = b;
            else if (!busy)
                busy = b;
        }
        if (!slot && append_member(t, model, cand[c]) == 0) {
            logInfo("DNS refresh: adding implicit backend %s -> %s\n", backend_label(&rule->backends[rule->backend_count - 1]),
                    ip);
            continue;
        }
        slot = slot ? slot : busy;
        if (!slot) {
            logWarning("DNS refresh: no room for new address %s of %s (at most %d backends per rule)\n",
                       ip, t->host, LB_MAX_BACKENDS_PER_RULE);
            continue;
        }
        struct addrinfo *copy = lb_dup_addrinfo(cand[c]);
        if (!copy) {
            logError("out of memory applying DNS refresh for %s\n", t->host);
            continue;
        }
        free_backend_addr(slot);
        slot->addrInfo = copy;
        slot->addrInfo_is_dup = 1;
        enable_backend(slot);
        logInfo("DNS refresh: implicit backend %s now points to new IP %s\n", backend_label(slot), ip);
    }
    lb_rule_update_stats(rule);
}

static void target_resolved(void *owner, int status, struct addrinfo *res)
{
    DnsTarget *t = (DnsTarget *)owner;

    if (status < 0) {
        logWarning("DNS refresh failed for %s: %s; keeping current address(es)\n", t->host, uv_strerror(status));
        return;
    }
    if (t->group)
        apply_group(t, res);
    else if (res)
        apply_single(t, res);
    if (res)
        uv_freeaddrinfo(res);
}

static void refresh_target(DnsTarget *t)
{
    if (!t->rule || t->query)
        return;
    dns_query_start(&t->query, t, target_resolved, t->host, t->port, t->protocol);
}

static void target_timer_cb(uv_timer_t *timer)
{
    DnsTarget *t = (DnsTarget *)timer->data;
    logDebug("Periodic DNS refresh for %s (rule '%s', interval: %ds)\n",
             t->host, t->rule && t->rule->name ? t->rule->name : "?", t->period);
    refresh_target(t);
}

static void target_close_cb(uv_handle_t *handle)
{
    DnsTarget *t = (DnsTarget *)handle->data;
    free(t->host);
    free(t->port);
    free(t);
}

static void target_release(DnsTarget *t)
{
    dns_query_detach(&t->query);
    t->rule = NULL;
    uv_timer_stop(&t->timer);
    uv_close((uv_handle_t *)&t->timer, target_close_cb);
}

static DnsTarget *target_new(RuleInfo *rule, BackendInfo const *b, int index)
{
    DnsTarget *t = calloc(1, sizeof(*t));
    if (!t)
        return NULL;
    t->host = strdup(b->host);
    t->port = b->port ? strdup(b->port) : NULL;
    if (!t->host || (b->port && !t->port)) {
        free(t->host);
        free(t->port);
        free(t);
        return NULL;
    }
    t->rule = rule;
    t->protocol = b->protocol;
    t->period = effective_period(rule, b);
    t->group = b->is_implicit;
    t->proto = b->dns_proto;
    t->backend_index = index;

    int ret = uv_timer_init(main_loop, &t->timer);
    if (ret != 0) {
        logError("uv_timer_init() failed for DNS refresh: %s\n", uv_strerror(ret));
        free(t->host);
        free(t->port);
        free(t);
        return NULL;
    }
    t->timer.data = t;
    uint64_t ms = (uint64_t)t->period * 1000;
    ret = uv_timer_start(&t->timer, target_timer_cb, ms, ms);
    if (ret != 0) {
        logError("uv_timer_start() failed for DNS refresh: %s\n", uv_strerror(ret));
        target_release(t);
        return NULL;
    }
    return t;
}

static int same_group(BackendInfo const *a, BackendInfo const *b)
{
    if (!a->is_implicit || !b->is_implicit || !a->dns_parent_name || !b->dns_parent_name)
        return 0;
    if (strcmp(a->dns_parent_name, b->dns_parent_name) != 0)
        return 0;
    if (!a->port || !b->port)
        return a->port == b->port;
    return strcmp(a->port, b->port) == 0;
}

static void start_rule(RuleInfo *rule)
{
    int groups = 0;
    for (int i = 0; i < rule->backend_count; ++i)
        if (rule->backends[i].is_implicit && is_refreshable(rule, &rule->backends[i]))
            groups = 1;

    /* New addresses of a group are appended at run time, when connections
       already point into the array, so it must never be reallocated then.
       Reserve the maximum now, while nothing references it yet. */
    if (groups && rule->backend_capacity < LB_MAX_BACKENDS_PER_RULE) {
        BackendInfo *nb = realloc(rule->backends, sizeof(BackendInfo) * (size_t)LB_MAX_BACKENDS_PER_RULE);
        if (nb) {
            rule->backends = nb;
            rule->backend_capacity = LB_MAX_BACKENDS_PER_RULE;
        } else {
            logWarning("rule '%s': out of memory reserving backends, new DNS addresses need a reload\n",
                       rule->name ? rule->name : "?");
        }
    }

    for (int i = 0; i < rule->backend_count; ++i) {
        BackendInfo *b = &rule->backends[i];
        if (!is_refreshable(rule, b))
            continue;
        if (i > 0 && same_group(&rule->backends[i - 1], b) && rule->backends[i - 1].dns_target) {
            b->dns_target = rule->backends[i - 1].dns_target;
            continue;
        }
        DnsTarget **targets = realloc(rule->dns_targets, sizeof(*targets) * (size_t)(rule->dns_target_count + 1));
        DnsTarget *t = targets ? target_new(rule, b, i) : NULL;
        if (targets)
            rule->dns_targets = targets;
        if (!t) {
            logError("rule '%s': cannot enable DNS refresh for %s\n", rule->name ? rule->name : "?", b->host);
            continue;
        }
        rule->dns_targets[rule->dns_target_count++] = t;
        b->dns_target = t;
        logDebug("DNS refresh enabled for %s in rule '%s' (interval: %ds)\n",
                 b->host, rule->name ? rule->name : "?", t->period);
    }
}

void dns_refresh_start_yaml(void)
{
    if (!usingYamlConfig || !yamlRules)
        return;
    for (int r = 0; r < yamlRulesCount; ++r)
        start_rule(&yamlRules[r]);
}

void dns_refresh_stop_yaml(void)
{
    if (!usingYamlConfig || !yamlRules)
        return;
    for (int r = 0; r < yamlRulesCount; ++r) {
        RuleInfo *rule = &yamlRules[r];
        for (int i = 0; i < rule->dns_target_count; ++i)
            target_release(rule->dns_targets[i]);
        free(rule->dns_targets);
        rule->dns_targets = NULL;
        rule->dns_target_count = 0;
        for (int i = 0; i < rule->backend_count; ++i)
            rule->backends[i].dns_target = NULL;
    }
}

void dns_refresh_backend_failed(BackendInfo *backend)
{
    if (!backend || !backend->dns_target)
        return;
    logDebug("Backend %s reached the failure threshold, triggering DNS refresh\n", backend_label(backend));
    refresh_target(backend->dns_target);
}
