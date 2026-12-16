/* Test helper: LD_PRELOAD wrapper that makes sends from one UDP port fail, to hold replies in libuv's
   send queue the way a full socket send buffer does.

   RINETD_TEST_SEND_PORT  local port of the socket to affect (the UDP listener)
   RINETD_TEST_SEND_FILE  while this file exists, sends from that port fail; if it contains "eperm"
                          they fail with EPERM (libuv completes the request with an error), otherwise
                          with EAGAIN (libuv keeps the request queued and retries when writable)

   Build: cc -shared -fPIC -o udp_send_shim.so udp_send_shim.c -ldl */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* errno to fail with, 0 = send normally */
static int injected_error(int fd)
{
    char const *path = getenv("RINETD_TEST_SEND_FILE");
    char const *port = getenv("RINETD_TEST_SEND_PORT");
    if (!path || !port)
        return 0;

    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &len) != 0)
        return 0;
    int local_port;
    if (ss.ss_family == AF_INET)
        local_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
    else if (ss.ss_family == AF_INET6)
        local_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    else
        return 0;
    if (local_port != atoi(port))
        return 0;

    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    char mode[16] = "";
    if (!fgets(mode, sizeof(mode), f))
        mode[0] = '\0';
    fclose(f);
    return strncmp(mode, "eperm", 5) == 0 ? EPERM : EAGAIN;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    static ssize_t (*real)(int, const struct msghdr *, int);
    if (!real)
        real = (ssize_t (*)(int, const struct msghdr *, int))dlsym(RTLD_NEXT, "sendmsg");
    int err = injected_error(fd);
    if (err) {
        errno = err;
        return -1;
    }
    return real(fd, msg, flags);
}

int sendmmsg(int fd, struct mmsghdr *vec, unsigned int n, int flags)
{
    static int (*real)(int, struct mmsghdr *, unsigned int, int);
    if (!real)
        real = (int (*)(int, struct mmsghdr *, unsigned int, int))dlsym(RTLD_NEXT, "sendmmsg");
    int err = injected_error(fd);
    if (err) {
        errno = err;
        return -1;
    }
    return real(fd, vec, n, flags);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t addrlen)
{
    static ssize_t (*real)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
    if (!real)
        real = (ssize_t (*)(int, const void *, size_t, int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "sendto");
    int err = injected_error(fd);
    if (err) {
        errno = err;
        return -1;
    }
    return real(fd, buf, len, flags, addr, addrlen);
}
