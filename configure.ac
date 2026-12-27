# Process this file with autoconf to produce a configure script.
m4_include([VERSION]) #Force reconf on VERSION change
AC_PREREQ(2.52)
AC_INIT(rinetd-uv, m4_esyscmd_s(cat VERSION), mg@fork.pl, rinetd-uv, https://github.com/marcin-gryszkalis/rinetd-uv)
AC_CONFIG_AUX_DIR(.auto)
AC_CONFIG_SRCDIR([src/rinetd.c])
AC_CONFIG_HEADERS([src/config.h])
AM_INIT_AUTOMAKE([no-define tar-ustar silent-rules])

# Checks for programs.
AC_PROG_CC
AC_PROG_INSTALL

# Checks for libraries.
AC_CHECK_LIB(ws2_32, main, [LIBS="${LIBS} -lws2_32"])

# Check for libuv (required for event loop)
PKG_CHECK_MODULES([LIBUV], [libuv >= 1.46], [], [
    AC_MSG_ERROR([libuv >= 1.46 not found. Install with: apt-get install libuv1-dev (Debian/Ubuntu) or brew install libuv (macOS)])
])
AC_SUBST([LIBUV_CFLAGS])
AC_SUBST([LIBUV_LIBS])

# Check for libyaml (required for YAML configuration support)
PKG_CHECK_MODULES([YAML], [yaml-0.1], [], [
    AC_MSG_ERROR([libyaml not found. Install with: apt-get install libyaml-dev (Debian/Ubuntu) or brew install libyaml (macOS)])
])
AC_SUBST([YAML_CFLAGS])
AC_SUBST([YAML_LIBS])

# Checks for header files.
AC_CHECK_HEADERS([arpa/inet.h errno.h fcntl.h netdb.h netinet/in.h stdlib.h string.h sys/ioctl.h sys/socket.h sys/time.h syslog.h unistd.h])

# Checks for typedefs, structures, and compiler characteristics.
AC_C_CONST
AC_STRUCT_TM
AC_CHECK_TYPES(ssize_t, [], [],
  [#include <sys/types.h>])
AC_CHECK_TYPES(socklen_t, [], [],
  [#include <sys/types.h>
   #include <sys/socket.h>])

# Hardening (SAST-2026-12 I1). Each flag is kept only if a program builds with it under -Werror: an unsupported one
# (-fcf-protection off x86, -mbranch-protection off ARM, -z relro with the macOS linker) is dropped rather than warned
# about in every file, which would break -Werror builds. Distribution flags in CFLAGS/LDFLAGS come later and win.
AC_ARG_ENABLE([hardening],
    [AS_HELP_STRING([--disable-hardening], [do not add stack protection, PIE, RELRO and _FORTIFY_SOURCE])],
    [], [enable_hardening=yes])
HARDENING_CFLAGS=""
HARDENING_LDFLAGS=""
if test "x$enable_hardening" != xno; then
    AC_DEFINE([RINETD_FORTIFY], [1], [Define _FORTIFY_SOURCE in optimized builds unless the toolchain sets it])
    for flag in -fstack-protector-strong -fstack-clash-protection -fcf-protection -mbranch-protection=standard -fPIE; do
        AC_MSG_CHECKING([whether $CC accepts $flag])
        save_CFLAGS=$CFLAGS
        CFLAGS="$CFLAGS -Werror $flag"
        AC_LINK_IFELSE([AC_LANG_PROGRAM([], [])],
            [HARDENING_CFLAGS="$HARDENING_CFLAGS $flag"; AC_MSG_RESULT([yes])], [AC_MSG_RESULT([no])])
        CFLAGS=$save_CFLAGS
    done
    for flag in -pie -Wl,-z,relro -Wl,-z,now; do
        AC_MSG_CHECKING([whether the linker accepts $flag])
        save_CFLAGS=$CFLAGS
        save_LDFLAGS=$LDFLAGS
        CFLAGS="$CFLAGS -Werror $HARDENING_CFLAGS"
        LDFLAGS="$LDFLAGS -Werror $flag"
        AC_LINK_IFELSE([AC_LANG_PROGRAM([], [])],
            [HARDENING_LDFLAGS="$HARDENING_LDFLAGS $flag"; AC_MSG_RESULT([yes])], [AC_MSG_RESULT([no])])
        CFLAGS=$save_CFLAGS
        LDFLAGS=$save_LDFLAGS
    done
fi
AC_SUBST([HARDENING_CFLAGS])
AC_SUBST([HARDENING_LDFLAGS])

AH_BOTTOM([
/* Checked memory and string functions. They need an optimizing build, and a level the toolchain or CPPFLAGS already
   chose (most distributions set one) is kept, not redefined. config.h is included before any system header. */
#if RINETD_FORTIFY && defined(__OPTIMIZE__) && !defined(_FORTIFY_SOURCE)
#   define _FORTIFY_SOURCE 3
#endif
])

# Checks for library functions.
#XXX: disabled because of cross-compilation issues
#AC_FUNC_MALLOC
AC_FUNC_STRFTIME
AC_CHECK_FUNCS([gethostbyname memset select socket strstr daemon sigaction])

AC_CONFIG_FILES([Makefile])
AC_CONFIG_FILES([src/Makefile])
AC_OUTPUT
