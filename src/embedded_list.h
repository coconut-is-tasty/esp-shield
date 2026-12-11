/* embedded_list.h - small M1 fallback blocklist (hashes computed from the same
 * source strings, so host and device agree byte-for-byte). */
#ifndef ESPHOLE_EMBEDDED_LIST_H
#define ESPHOLE_EMBEDDED_LIST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Sorted, deduplicated FNV-1a 64 hashes of the M1 seed domains. */
extern const uint64_t embedded_blocklist[];
extern const size_t embedded_blocklist_count;

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_EMBEDDED_LIST_H */
