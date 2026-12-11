/*
 * dns_server.h - Device glue: lwIP UDP :53 event loop (Arduino / esp_*).
 * Single-core, one non-blocking select() loop. Raw lwIP sockets (real fds).
 */
#ifndef ESPHOLE_DNS_SERVER_H
#define ESPHOLE_DNS_SERVER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    volatile uint32_t queries;
    volatile uint32_t blocked;
    volatile uint32_t forwarded;
    volatile uint32_t cached;
    volatile uint32_t forwarded_ok;   /* upstream replies relayed back */
    volatile uint32_t errors;
} dns_stats;

/* Initialise sockets and the pending table. Returns 0 on success. */
int dns_server_init(void);

/* Run one iteration of the event loop (select + short timeout). Call from loop(). */
void dns_server_poll(void);

/* Snapshot of counters. */
void dns_server_stats(dns_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_DNS_SERVER_H */
