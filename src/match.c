/* Copyright © 1997—1999 Thomas Boutell <boutell@boutell.com>
                         and Boutell.Com, Inc.
             © 2003—2017 Sam Hocevar <sam@hocevar.net>
             © 2026 Marcin Gryszkalis <mg@fork.pl>

   This software is released for free use under the terms of
   the GNU Public License, version 2 or higher. NO WARRANTY
   IS EXPRESSED OR IMPLIED. USE THIS SOFTWARE AT YOUR OWN RISK. */

#if HAVE_CONFIG_H
   #include <config.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#if _WIN32
#   include <winsock2.h>
#   include <ws2tcpip.h>
#else
#   include <sys/types.h>
#   include <sys/socket.h>
#   include <netinet/in.h>
#   include <arpa/inet.h>
#endif

#include "match.h"

/* Pattern language (see DOCUMENTATION.md, "Access Rules"):

     192.0.2.7, 2001:db8::1  exact address (any valid spelling, [brackets] allowed)
     10.0.0.0/8, fe80::/10   CIDR prefix; host bits must be zero */

static const uint8_t v4mapped_prefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

#if defined(__GNUC__)
__attribute__((format(printf, 3, 4)))
#endif
static int set_err(char *err, size_t err_size, char const *fmt, ...)
{
    if (err && err_size) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, err_size, fmt, ap);
        va_end(ap);
    }
    return -1;
}

static void mask_prefix(uint8_t *addr, size_t len, unsigned bits)
{
    for (size_t i = 0; i < len; i++) {
        if (bits >= 8) {
            bits -= 8;
            continue;
        }
        addr[i] &= (uint8_t)(0xff00u >> bits);
        bits = 0;
    }
}

/* Old prefix wildcards such as '10.*', '192.168.2.*' or 'fe80:*' have an exact
   CIDR equivalent; name it in the error so migrating a configuration is a
   copy-and-paste. Anything less regular ('10.0.0.1?', '1*.2.*', '*.1.*') has
   none and gets the generic message. Returns 1 and fills hint when found. */
static int legacy_cidr_hint(char const *s, char *hint, size_t hint_size)
{
    int is_v6 = strchr(s, ':') != NULL;
    char sep = is_v6 ? ':' : '.';
    unsigned nfields = is_v6 ? 8 : 4, max_digits = is_v6 ? 4 : 3, base = is_v6 ? 16 : 10;
    unsigned fixed = 0, stars = 0;
    uint8_t addr[16] = { 0 };

    if (!strchr(s, sep))
        return 0;
    while (*s) {
        char const *start = s;
        while (*s && *s != sep)
            s++;
        size_t len = (size_t)(s - start);
        if (len == 1 && start[0] == '*') {
            stars++;
        } else {
            unsigned value = 0;
            /* A fixed field after a '*', an empty field ('::') or a partial wildcard has no single prefix. */
            if (stars || len == 0 || len > max_digits || (!is_v6 && len > 1 && start[0] == '0'))
                return 0;
            for (size_t i = 0; i < len; i++) {
                char ch = start[i];
                unsigned d;
                if (ch >= '0' && ch <= '9')
                    d = (unsigned)(ch - '0');
                else if (is_v6 && ch >= 'a' && ch <= 'f')
                    d = (unsigned)(ch - 'a' + 10);
                else
                    return 0;
                value = value * base + d;
            }
            if (!is_v6 && value > 255)
                return 0;
            if (fixed >= nfields - 1)
                return 0;
            if (is_v6) {
                addr[2 * fixed] = (uint8_t)(value >> 8);
                addr[2 * fixed + 1] = (uint8_t)value;
            } else {
                addr[fixed] = (uint8_t)value;
            }
            fixed++;
        }
        if (*s && !*++s)
            return 0;   /* trailing separator */
    }
    if (stars == 0 || fixed + stars > nfields)
        return 0;

    char text[INET6_ADDRSTRLEN];
    if (!inet_ntop(is_v6 ? AF_INET6 : AF_INET, addr, text, sizeof(text)))
        return 0;
    snprintf(hint, hint_size, "%s/%u", text, fixed * (is_v6 ? 16u : 8u));
    return 1;
}

static int wildcard_error(char const *s, char *err, size_t err_size)
{
    char hint[INET6_ADDRSTRLEN + 8];

    if (strcmp(s, "*") == 0)
        return set_err(err, err_size, "'*' is no longer supported; use 0.0.0.0/0 (all IPv4) and ::/0 (all IPv6)");
    if (legacy_cidr_hint(s, hint, sizeof(hint)))
        return set_err(err, err_size, "wildcards are no longer supported; use CIDR notation: %s", hint);
    return set_err(err, err_size,
        "wildcards ('*', '?') are no longer supported; use an exact address or CIDR notation (e.g. %s)",
        strchr(s, ':') ? "2001:db8::/32" : "192.168.0.0/16");
}

static int compile_prefix(AddrPattern *p, char *text, char *err, size_t err_size)
{
    unsigned bits = 0;
    int have_len = 0;
    char *slash = strchr(text, '/');
    if (slash) {
        char const *l = slash + 1;
        size_t n = strlen(l);
        if (n == 0 || n > 3 || (n > 1 && l[0] == '0'))
            return set_err(err, err_size, "invalid prefix length");
        for (size_t i = 0; i < n; i++) {
            if (l[i] < '0' || l[i] > '9')
                return set_err(err, err_size, "invalid prefix length");
            bits = bits * 10 + (unsigned)(l[i] - '0');
        }
        *slash = '\0';
        have_len = 1;
    }

    /* glibc and the BSDs refuse leading zeros in IPv4 octets here, unlike
       inet_aton(), which would read '010' as octal 8. */
    struct in_addr a4;
    struct in6_addr a6;
    if (strchr(text, ':') == NULL && inet_pton(AF_INET, text, &a4) == 1) {
        p->is_v6 = 0;
        memcpy(p->addr, &a4, 4);
        if (!have_len)
            bits = 32;
    } else if (inet_pton(AF_INET6, text, &a6) == 1) {
        p->is_v6 = 1;
        memcpy(p->addr, &a6, 16);
        if (!have_len)
            bits = 128;
    } else {
        return set_err(err, err_size, "not a valid IPv4/IPv6 address (host names are not allowed)");
    }
    if (bits > (p->is_v6 ? 128u : 32u))
        return set_err(err, err_size, "prefix length out of range");

    /* '10.1.2.3/8' is most likely a typo for a host or a different prefix;
       silently widening it to 10.0.0.0/8 would grant far more than written. */
    size_t alen = p->is_v6 ? 16 : 4;
    uint8_t masked[16];
    memcpy(masked, p->addr, alen);
    mask_prefix(masked, alen, bits);
    if (memcmp(masked, p->addr, alen) != 0) {
        char net[INET6_ADDRSTRLEN];
        if (!inet_ntop(p->is_v6 ? AF_INET6 : AF_INET, masked, net, sizeof(net)))
            return set_err(err, err_size, "address has host bits set beyond the prefix length");
        return set_err(err, err_size, "address has host bits set beyond the prefix length (network is %s/%u)", net, bits);
    }

    /* ::ffff:a.b.c.d[/n>=96] is an IPv4 address; clients are matched by family,
       so store it as IPv4 to keep it equivalent to the dotted form. */
    if (p->is_v6 && bits >= 96 && memcmp(p->addr, v4mapped_prefix, sizeof(v4mapped_prefix)) == 0) {
        memmove(p->addr, p->addr + 12, 4);
        memset(p->addr + 4, 0, 12);
        p->is_v6 = 0;
        bits -= 96;
    }

    p->prefix_len = (uint8_t)bits;
    return 0;
}

int addr_pattern_compile(char const *text, AddrPattern *out, char *err, size_t err_size)
{
    char buf[ADDR_PATTERN_MAX_TEXT];

    memset(out, 0, sizeof(*out));
    if (!text || !*text)
        return set_err(err, err_size, "empty pattern");
    size_t len = strlen(text);
    if (len >= sizeof(buf))
        return set_err(err, err_size, "pattern too long");

    for (size_t i = 0; i <= len; i++) {
        char ch = text[i];
        buf[i] = (ch >= 'A' && ch <= 'Z') ? (char)(ch - 'A' + 'a') : ch;
    }

    /* [2001:db8::1] and [2001:db8::]/32, as IPv6 addresses are written elsewhere in the configuration */
    if (buf[0] == '[') {
        char *close = strchr(buf, ']');
        if (!close || (close[1] != '\0' && close[1] != '/'))
            return set_err(err, err_size, "unbalanced '[' ']'");
        *close = '\0';
        if (!strchr(buf + 1, ':'))
            return set_err(err, err_size, "brackets are allowed only around IPv6 addresses");
        size_t inner = strlen(buf + 1);
        memmove(buf, buf + 1, inner);
        memmove(buf + inner, close + 1, strlen(close + 1) + 1);
    }

    int wild = 0;
    for (char const *c = buf; *c; c++) {
        char ch = *c;
        if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || ch == '.' || ch == ':' || ch == '/')
            continue;
        if (ch == '*' || ch == '?') {
            wild = 1;
            continue;
        }
        if (ch == '%')
            return set_err(err, err_size, "zone/scope identifiers ('%%') are not supported");
        if (ch == '[' || ch == ']')
            return set_err(err, err_size, "brackets are allowed only around a whole IPv6 address");
        return set_err(err, err_size, "invalid character (host names are not allowed)");
    }
    if (wild)
        return wildcard_error(buf, err, err_size);

    return compile_prefix(out, buf, err, err_size);
}

int addr_pattern_subject_init(AddrPatternSubject *subj, struct sockaddr_storage const *ss)
{
    memset(subj, 0, sizeof(*subj));
    if (ss->ss_family == AF_INET) {
        struct sockaddr_in const *in = (struct sockaddr_in const *)ss;
        memcpy(subj->addr, &in->sin_addr, 4);
        return 0;
    }
    if (ss->ss_family == AF_INET6) {
        struct sockaddr_in6 const *in6 = (struct sockaddr_in6 const *)ss;
        uint8_t const *a = (uint8_t const *)&in6->sin6_addr;
        if (memcmp(a, v4mapped_prefix, sizeof(v4mapped_prefix)) == 0) {
            memcpy(subj->addr, a + 12, 4);
        } else {
            memcpy(subj->addr, a, 16);
            subj->is_v6 = 1;
        }
        return 0;
    }
    return -1;
}

int addr_pattern_match(AddrPattern const *p, AddrPatternSubject const *subj)
{
    if (p->is_v6 != subj->is_v6)
        return 0;

    unsigned full = p->prefix_len / 8u, rem = p->prefix_len % 8u;
    if (memcmp(subj->addr, p->addr, full) != 0)
        return 0;
    if (rem == 0)
        return 1;
    return (subj->addr[full] & (uint8_t)(0xff00u >> rem)) == p->addr[full];
}

int addr_pattern_contains(AddrPattern const *outer, AddrPattern const *inner)
{
    if (outer->is_v6 != inner->is_v6 || outer->prefix_len > inner->prefix_len)
        return 0;
    unsigned full = outer->prefix_len / 8u, rem = outer->prefix_len % 8u;
    if (memcmp(inner->addr, outer->addr, full) != 0)
        return 0;
    return rem == 0 || (inner->addr[full] & (uint8_t)(0xff00u >> rem)) == outer->addr[full];
}

int addr_pattern_overlaps(AddrPattern const *a, AddrPattern const *b)
{
    return addr_pattern_contains(a, b) || addr_pattern_contains(b, a);
}

/* Moves the entries overlapping p to the front and returns their number. */
static size_t partition_overlapping(AddrPattern const *p, AddrPattern const **v, size_t n)
{
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        if (addr_pattern_overlaps(p, v[i])) {
            AddrPattern const *t = v[k];
            v[k++] = v[i];
            v[i] = t;
        }
    }
    return k;
}

/* Splits p only while some deny (or limit) lies strictly inside it: elsewhere
   every address of p is treated alike. Each split adds one bit, so the depth is
   at most 128 and an entry is examined only by its own ancestors; the work is
   about 128 times the number of entries. Children only reorder the overlapping
   prefix of the arrays, so the parent's view of them stays valid. */
static int shadowed_rec(AddrPattern const *p, AddrPattern const **deny, size_t ndeny,
    AddrPattern const **limit, size_t nlimit, int limited)
{
    size_t k = partition_overlapping(p, deny, ndeny);
    for (size_t i = 0; i < k; i++)
        if (addr_pattern_contains(deny[i], p))
            return 1;

    if (limited) {
        nlimit = partition_overlapping(p, limit, nlimit);
        if (nlimit == 0)
            return 1;
        for (size_t i = 0; i < nlimit && limited; i++)
            if (addr_pattern_contains(limit[i], p))
                limited = 0;
    }

    /* Some address of p is inside the limit (or there is none) and nothing denies inside p. */
    if (k == 0)
        return 0;

    /* All k denies are strictly inside p, so p is shorter than the maximum length. */
    AddrPattern lo = *p, hi = *p;
    unsigned bit = p->prefix_len;
    lo.prefix_len = hi.prefix_len = (uint8_t)(bit + 1);
    hi.addr[bit / 8] |= (uint8_t)(0x80u >> (bit % 8));
    return shadowed_rec(&lo, deny, k, limit, nlimit, limited)
        && shadowed_rec(&hi, deny, k, limit, nlimit, limited);
}

int addr_pattern_shadowed(AddrPattern const *p, AddrPattern const **deny, size_t ndeny,
    AddrPattern const **limit, size_t nlimit)
{
    return shadowed_rec(p, deny, ndeny, limit, nlimit, nlimit > 0);
}
