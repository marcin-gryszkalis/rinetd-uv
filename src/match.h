/* Copyright © 1997—1999 Thomas Boutell <boutell@boutell.com>
                         and Boutell.Com, Inc.
             © 2003—2017 Sam Hocevar <sam@hocevar.net>
             © 2026 Marcin Gryszkalis <mg@fork.pl>

   This software is released for free use under the terms of
   the GNU Public License, version 2 or higher. NO WARRANTY
   IS EXPRESSED OR IMPLIED. USE THIS SOFTWARE AT YOUR OWN RISK. */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* Access-control address patterns: an exact IPv4/IPv6 address or a CIDR
   prefix, compiled once at configuration load and compared with the binary
   client address.

   The legacy '*'/'?' wildcards were matched as text against getnameinfo()
   output; that missed IPv4-mapped clients of dual-stack listeners and
   non-canonical IPv6 spellings, and their meaning was easy to misread
   ('10.0.0.1?' is not 10.0.0.1). They are rejected now, with a CIDR
   suggestion where one exists. */

#define ADDR_PATTERN_MAX_TEXT 64    /* including the terminating NUL */

/* Self-contained (no pointers), so arrays of rules can be memmove()d. */
typedef struct {
    uint8_t is_v6;
    uint8_t prefix_len;
    uint8_t addr[16];               /* network address, host bits are zero */
} AddrPattern;

/* A client address prepared for matching. An IPv4-mapped IPv6 address
   (::ffff:a.b.c.d, how dual-stack listeners see IPv4 clients) is stored as
   the IPv4 address, so a client is matched the same way whichever listener
   accepted it. */
typedef struct {
    uint8_t is_v6;
    uint8_t addr[16];
} AddrPatternSubject;

struct sockaddr_storage;

/* Returns 0 on success; on failure returns -1 and stores a reason in err. */
int addr_pattern_compile(char const *text, AddrPattern *out, char *err, size_t err_size);

/* Returns -1 for address families that cannot be matched (anything but IPv4/IPv6). */
int addr_pattern_subject_init(AddrPatternSubject *subj, struct sockaddr_storage const *ss);

int addr_pattern_match(AddrPattern const *p, AddrPatternSubject const *subj);

/* Set relations for load-time analysis of access rules. Patterns of different
   families never contain or overlap each other. Two prefixes either nest or
   are disjoint, so "overlaps" means one contains the other. */
int addr_pattern_contains(AddrPattern const *outer, AddrPattern const *inner);
int addr_pattern_overlaps(AddrPattern const *a, AddrPattern const *b);

/* Returns 1 if no address in p can pass: each one is inside some deny[] entry
   or, when nlimit > 0, outside every limit[] entry (a global allow list). The
   union of several denies counts, so 10.0.0.0/24 is shadowed by 10.0.0.0/25
   together with 10.0.0.128/25. The arrays are reordered, their elements are
   not modified. */
int addr_pattern_shadowed(AddrPattern const *p, AddrPattern const **deny, size_t ndeny,
    AddrPattern const **limit, size_t nlimit);
