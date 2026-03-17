/* SPDX-License-Identifier: MPL-2.0 */
/*
 * Client side of lac, for a game to build into itself. It has no
 * dependencies beyond libc.
 */
#ifndef LAC_CLIENT_H
#define LAC_CLIENT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LAC_DEFAULT_SOCKET "/run/lac/lacd.sock"

/*
 * Registers the calling process with lacd. From then on, access to this
 * process, and to every thread and process it starts afterwards, is reported.
 * Registration lasts until those processes exit. Registering again returns
 * the same session.
 *
 * socket_path may be NULL for LAC_DEFAULT_SOCKET. On success returns 0 and
 * stores the session id in *session; on failure returns a negative errno
 * value. Never blocks for more than about two seconds.
 */
int lac_register(const char *socket_path, uint64_t *session);

#ifdef __cplusplus
}
#endif

#endif
