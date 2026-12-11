/*
 * tcp_relay.h - Minimal TCP:53 relay (Arduino / esp_* glue).
 *
 * When an upstream UDP reply is truncated (TC=1), clients retry over TCP:53.
 * This module accepts those connections, forwards the length-prefixed query to
 * the upstream resolver over TCP, and relays the length-prefixed reply.
 *
 * Bounded, non-blocking state machines driven from the main select() loop.
 * M3 scope: at most TCP_MAX_CONN simultaneous client connections.
 */
#ifndef ESPHOLE_TCP_RELAY_H
#define ESPHOLE_TCP_RELAY_H

#ifdef __cplusplus
#include <Arduino.h> /* brings IPAddress.h (INADDR_* identifiers) */
#undef INADDR_NONE
#undef INADDR_ANY
#undef INADDR_BROADCAST
#undef INADDR_LOOPBACK
#endif
#include <lwip/sockets.h> /* fd_set */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Create + bind the TCP :53 listener. Returns 0 on success. */
int tcp_relay_init(void);

/* Add the listener and any active client/upstream fds to the fd_set.
 * Returns the highest fd + 1 (for select's first arg). */
int tcp_relay_fdset(fd_set *rfds, fd_set *wfds);

/* Service any ready fds after select() returns. */
void tcp_relay_poll(fd_set *rfds, fd_set *wfds);

/* Number of active client connections (for stats). */
int tcp_relay_active(void);

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_TCP_RELAY_H */
