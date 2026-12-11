/*
 * blocklist_lookup.h - Pure C17 blocklist lookup over a sorted uint64_t table.
 * No Arduino / esp_* includes.
 *
 * File/partition layout (all little-endian):
 *   offset 0 : char     magic[4]   = "ESPH"
 *   offset 4 : uint32_t version
 *   offset 8 : uint32_t count      (number of uint64 hashes that follow)
 *   offset 12: uint32_t reserved   (0)
 *   offset 16: uint64_t hashes[count]  (sorted ascending, FNV-1a 64 of normalized QNAME)
 *
 * The capacity ceiling is (partition_size - 16) / 8. For a 6,225,920-byte
 * "blocks" partition that is 778,238 hashes.
 */
#ifndef ESPHOLE_BLOCKLIST_LOOKUP_H
#define ESPHOLE_BLOCKLIST_LOOKUP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BL_MAGIC0 'E'
#define BL_MAGIC1 'S'
#define BL_MAGIC2 'P'
#define BL_MAGIC3 'H'
#define BL_HEADER_SIZE 16
#define BL_HASH_SIZE   8
#define BL_WALK_MAX_LABELS 8

typedef struct {
    uint32_t count;
    uint32_t version;
} bl_info;

/*
 * Validate a mapped blocklist image. On success fills *out and returns count;
 * on failure returns 0 and sets *out->count = 0. `capacity_bytes` is the full
 * partition size; counts exceeding (capacity - 16)/8 are clamped to that ceiling
 * (defensive against a truncated/corrupt header).
 */
uint32_t blocklist_validate(const uint8_t *base, size_t capacity_bytes, bl_info *out);

/* Raw sorted-array membership (binary search). Returns 1 if found. */
int blocklist_search(const uint64_t *table, size_t count, uint64_t hash);

/*
 * Suffix match: test the full name then each parent suffix down to (but never
 * including) the single-label TLD. `qname` is a NUL-terminated lowercase name
 * WITHOUT trailing dot. Returns 1 if any suffix hashes into the table.
 *
 * We never hash a bare single label ("com", "net", "org") -> those never block.
 * Walk capped at BL_WALK_MAX_LABELS parent steps.
 */
int blocklist_lookup_suffix(const uint64_t *table, size_t count, const char *qname);

/* Hash helper mirroring the generator: FNV-1a 64 over the exact bytes. */
uint64_t blocklist_hash_name(const char *name, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_BLOCKLIST_LOOKUP_H */
