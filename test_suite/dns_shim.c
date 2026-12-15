/* Test helper: LD_PRELOAD wrapper around getaddrinfo() for DNS refresh tests.

   RINETD_TEST_DNS_FILE  file with lines "name addr [addr...]", re-read on every
                         lookup, so a test can change answers while rinetd runs;
                         names not listed go to the real resolver.
   RINETD_TEST_DNS_DELAY seconds to sleep in lookups made outside the main
                         thread (libuv's thread pool, i.e. DNS refresh), to keep
                         a refresh in flight across a reload or shutdown.

   Build: cc -shared -fPIC -o dns_shim.so dns_shim.c -ldl */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef int (*gai_t)(const char *, const char *, const struct addrinfo *, struct addrinfo **);

static pthread_t main_thread;

__attribute__((constructor)) static void shim_init(void)
{
    main_thread = pthread_self();
}

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res)
{
    static gai_t real;
    if (!real)
        real = (gai_t)dlsym(RTLD_NEXT, "getaddrinfo");

    char const *file = getenv("RINETD_TEST_DNS_FILE");
    FILE *f = node && file ? fopen(file, "r") : NULL;
    if (!f)
        return real(node, service, hints, res);

    char line[1024];
    int found = 0;
    struct addrinfo *head = NULL, **tail = &head;
    while (!found && fgets(line, sizeof(line), f)) {
        char *save = NULL;
        char *name = strtok_r(line, " \t\r\n", &save);
        if (!name || strcmp(name, node) != 0)
            continue;
        found = 1;
        for (char *addr = strtok_r(NULL, " \t\r\n", &save); addr; addr = strtok_r(NULL, " \t\r\n", &save)) {
            struct addrinfo h = hints ? *hints : (struct addrinfo){ 0 };
            h.ai_flags |= AI_NUMERICHOST;
            struct addrinfo *one = NULL;
            if (real(addr, service, &h, &one) == 0) {
                *tail = one;
                while (*tail)
                    tail = &(*tail)->ai_next;
            }
        }
    }
    fclose(f);
    if (!found)
        return real(node, service, hints, res);

    char const *delay = getenv("RINETD_TEST_DNS_DELAY");
    if (delay && !pthread_equal(pthread_self(), main_thread))
        sleep((unsigned)atoi(delay));

    if (!head)
        return EAI_NONAME;
    *res = head;
    return 0;
}
