/*
 * flash_upload.h - Pure C17 helpers for the blocklist upload path.
 * No Arduino / esp_* includes (host-testable).
 *
 * The device glue (blocklist_store.cpp) uses these to:
 *   - validate an uploaded image *before* touching flash
 *   - compute the exact erase/write sector plan (4 KB sectors)
 */
#ifndef ESPHOLE_FLASH_UPLOAD_H
#define ESPHOLE_FLASH_UPLOAD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FU_SECTOR      4096u                       /* flash erase sector */
#define FU_HEADER_SIZE 16u
#define FU_HASH_SIZE   8u
#define FU_CAPACITY    (0x5F0000u - FU_HEADER_SIZE) / FU_HASH_SIZE  /* 778,238 */

typedef enum {
    FU_OK = 0,
    FU_ERR_TOO_SHORT = -1,     /* smaller than one header */
    FU_ERR_TOO_BIG = -2,       /* larger than the partition */
    FU_ERR_BAD_MAGIC = -3,     /* not "ESPH" */
    FU_ERR_BAD_LENGTH = -4,    /* size != 16 + count*8, or count over capacity */
    FU_ERR_NOT_SORTED = -5,    /* hashes not ascending (would break binary search) */
} fu_result;

typedef struct {
    uint32_t count;
    uint32_t version;
    uint32_t erase_bytes;      /* size of region to erase (sector-aligned, >= len) */
    uint32_t write_bytes;      /* bytes actually written (== len) */
} fu_plan;

/*
 * Validate an uploaded blocklist image of `len` bytes destined for a partition
 * of `part_size` bytes. Checks magic, exact length (16 + count*8), capacity and
 * monotonically non-decreasing hash order. On FU_OK fills *plan.
 */
fu_result flash_upload_plan(const uint8_t *img, size_t len, size_t part_size, fu_plan *plan);

/* Sector-aligned round-up of `len`. */
uint32_t flash_upload_erase_bytes(size_t len);

/* Constant-time-ish string equality used by the token check (dual, pure C). */
int fu_token_eq(const char *a, size_t alen, const char *b, size_t blen);

#ifdef __cplusplus
}
#endif

#endif /* ESPHOLE_FLASH_UPLOAD_H */
