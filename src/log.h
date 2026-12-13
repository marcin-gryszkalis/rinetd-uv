/* Copyright © 1997—1999 Thomas Boutell <boutell@boutell.com>
                         and Boutell.Com, Inc.
             © 2003—2021 Sam Hocevar <sam@hocevar.net>
             © 2026 Marcin Gryszkalis <mg@fork.pl>

   This software is released for free use under the terms of
   the GNU Public License, version 2 or higher. NO WARRANTY
   IS EXPRESSED OR IMPLIED. USE THIS SOFTWARE AT YOUR OWN RISK. */

#pragma once

#include "types.h"

static int const RINETD_LOG_BUFFER_SIZE = 2048;

/* Lets GCC/Clang check each call's format string against its arguments
   (-Wformat): a mismatch reads garbage from the stack at run time, and a
   non-literal format would be a format-string vulnerability. */
#if defined(__GNUC__)
#   define RINETD_PRINTF(fmt_index, first_arg) __attribute__((format(printf, fmt_index, first_arg)))
#else
#   define RINETD_PRINTF(fmt_index, first_arg)
#endif

/* Log event codes (defined in types.h to avoid circular includes) */

/* Log message strings (indexed by log event codes) */
extern char const *logMessages[];

/* Log file configuration */
extern char *logFileName;
extern int logFormatCommon;
extern uv_file logFd;

/* Basic logging (no connection context) */
void logError(char const *fmt, ...) RINETD_PRINTF(1, 2);
void logWarning(char const *fmt, ...) RINETD_PRINTF(1, 2);
void logInfo(char const *fmt, ...) RINETD_PRINTF(1, 2);
void logDebug(char const *fmt, ...) RINETD_PRINTF(1, 2);

/* Connection-aware logging (includes source/dest discriminators) */
void logErrorConn(ConnectionInfo const *cnx, char const *fmt, ...) RINETD_PRINTF(2, 3);
void logWarningConn(ConnectionInfo const *cnx, char const *fmt, ...) RINETD_PRINTF(2, 3);
void logInfoConn(ConnectionInfo const *cnx, char const *fmt, ...) RINETD_PRINTF(2, 3);
void logDebugConn(ConnectionInfo const *cnx, char const *fmt, ...) RINETD_PRINTF(2, 3);

/* Connection event logging (to log file) */
void logEvent(ConnectionInfo const *cnx, ServerInfo const *srv, LogEventCode result);

/* Initialize/shutdown logging subsystem */
void log_init(void);
void log_shutdown(void);

/* Configuration setters for internal state */
void log_set_forked(int forked);
void log_set_debug(int debug);
