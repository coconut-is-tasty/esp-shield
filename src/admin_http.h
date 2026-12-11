/*
 * admin_http.h - Minimal LAN admin server on :8080 (Arduino glue).
 *
 *   GET  /stats    -> JSON counters + heap/PSRAM + blocklist count (no auth)
 *   POST /upload   -> replace blocklist; requires header X-Blocklist-Token
 *
 * Hand-rolled HTTP/1.0, one connection at a time, non-blocking in the main
 * loop. No TLS, no web UI, no SPIFFS bundle.
 */
#ifndef ESPHOLE_ADMIN_HTTP_H
#define ESPHOLE_ADMIN_HTTP_H

#ifdef __cplusplus
#include <Arduino.h> /* brings IPAddress.h (INADDR_* identifiers) */
#undef INADDR_NONE
#undef INADDR_ANY
#undef INADDR_BROADCAST
#undef INADDR_LOOPBACK
#endif
#include <lwip/sockets.h> /* fd_set */
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int admin_http_init(void);
int admin_http_fdset(fd_set *rfds, fd_set *wfds);
void admin_http_poll(fd_set *rfds, fd_set *wfds);

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_ADMIN_HTTP_H */
