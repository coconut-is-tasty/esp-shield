/*
 * hash.h - FNV-1a 64-bit, pure C17. No Arduino / esp_* includes.
 *
 * Host (clang/gcc) and device share EXACTLY this code. The offset basis is the
 * canonical FNV-1a 64 constant; an empty string MUST hash to it (asserted in tests).
 */
#ifndef ESPHOLE_HASH_H
#define ESPHOLE_HASH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FNV1A64_OFFSET_BASIS 0xcbf29ce484222325ULL
#define FNV1A64_PRIME        0x100000001b3ULL

/* Incremental state. */
typedef struct {
    uint64_t h;
} fnv1a64_ctx;

/* Start a new incremental hash. */
void fnv1a64_init(fnv1a64_ctx *ctx);

/* Feed bytes. */
void fnv1a64_update(fnv1a64_ctx *ctx, const void *data, size_t len);

/* Finish and return the 64-bit hash. */
uint64_t fnv1a64_final(const fnv1a64_ctx *ctx);

/* One-shot convenience. */
uint64_t fnv1a64(const void *data, size_t len);

/*
 * Normalize a wire QNAME in place to the canonical form used for hashing:
 *   - lowercase ASCII A-Z -> a-z
 *   - strip ONE trailing dot
 *   - preserve interior dots and hyphens
 * Returns the new length (bytes) on success, or (size_t)-1 if the name is
 * empty after normalization or exceeds cap.
 *
 * `name` must already contain only the labels joined by '.' (no length bytes,
 * no compression pointers). `cap` is the buffer capacity available for writing.
 */
size_t qname_normalize(char *name, size_t len, size_t cap);

/* Convenience: normalize + hash a NUL-terminated / length-delimited name. */
uint64_t qname_hash(const char *name, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_HASH_H */
