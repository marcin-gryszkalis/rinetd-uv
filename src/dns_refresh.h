/* Copyright © 2026 Marcin Gryszkalis <mg@fork.pl>

   This software is released for free use under the terms of
   the GNU Public License, version 2 or higher. NO WARRANTY
   IS EXPRESSED OR IMPLIED. USE THIS SOFTWARE AT YOUR OWN RISK. */

#pragma once

#include "types.h"

/* Asynchronous DNS lookups whose owner may disappear first.

   libuv always runs the callback of a uv_getaddrinfo() request, also after
   uv_cancel() (with UV_EAI_CANCELED) and also when the lookup was already
   running in the thread pool and could not be cancelled. The owner (a
   ServerInfo or a DnsTarget) is freed on reload and shutdown without waiting
   for that, so the request must not point at the owner directly: it points
   at a DnsQuery, and the owner detaches the query before it goes away. A
   detached query only frees the result and itself when the lookup ends. */

/* Called with the result unless the query was detached; takes ownership of
   res (free it with uv_freeaddrinfo()), which is NULL when status < 0. */
typedef void (*DnsQueryCb)(void *owner, int status, struct addrinfo *res);

/* Starts a lookup and stores it in *slot, which must stay at the same address
   until the callback runs or dns_query_detach(slot) is called. Returns 0, or
   -1 when the lookup could not be started (*slot is left NULL). */
int dns_query_start(DnsQuery **slot, void *owner, DnsQueryCb cb,
                    char const *host, char const *port, int protocol);

/* Forgets the pending lookup in *slot (if any): its result will be discarded. */
void dns_query_detach(DnsQuery **slot);

/* Periodic re-resolution of YAML backend host names (see DOCUMENTATION.md,
   "DNS Refresh" and "DNS Multi-IP Automatic Load Balancing"). Start after
   initializeFromYamlRules(); stop before the rules are freed. */
void dns_refresh_start_yaml(void);
void dns_refresh_stop_yaml(void);

/* A backend was just marked unhealthy: re-resolve its name now. */
void dns_refresh_backend_failed(BackendInfo *backend);
