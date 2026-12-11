/*
 * blocklist_store.h - Device glue for the "blocks" partition (Arduino / esp_*).
 *
 * Maps the blocklist partition with esp_partition_mmap(ESP_PARTITION_MMAP_DATA).
 * All lookups go through blocklist_store_lookup_suffix(), which takes the same
 * mutex used by the (M3) flash-write path. That guarantees a lookup never
 * dereferences a pointer during munmap -> erase -> write -> mmap.
 */
#ifndef ESPHOLE_BLOCKLIST_STORE_H
#define ESPHOLE_BLOCKLIST_STORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns true if the "blocks" partition was found, validated and mapped. */
int blocklist_store_init(void);

/* Number of hashes available for binary search (0 if none mapped). */
uint32_t blocklist_store_count(void);

/* True if the (already normalized, lowercase) name matches a blocked suffix. */
int blocklist_store_lookup_suffix(const char *norm_name);

/* Replace the in-RAM fallback list (used by the M1 small embedded list). */
void blocklist_store_set_emulated(const uint64_t *sorted_hashes, size_t count);

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_BLOCKLIST_STORE_H */
