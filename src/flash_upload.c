/* flash_upload.c - Pure C17 upload validation + erase planning. */
#include "flash_upload.h"

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

uint32_t flash_upload_erase_bytes(size_t len) {
    uint32_t l = (uint32_t)len;
    if (l == 0) return 0;
    return (l + FU_SECTOR - 1u) / FU_SECTOR * FU_SECTOR;
}

fu_result flash_upload_plan(const uint8_t *img, size_t len, size_t part_size, fu_plan *plan) {
    if (plan) { plan->count = 0; plan->version = 0; plan->erase_bytes = 0; plan->write_bytes = 0; }
    if (!img || !plan) return FU_ERR_BAD_LENGTH;
    if (len < FU_HEADER_SIZE) return FU_ERR_TOO_SHORT;
    if (len > part_size) return FU_ERR_TOO_BIG;

    if (img[0] != 'E' || img[1] != 'S' || img[2] != 'P' || img[3] != 'H')
        return FU_ERR_BAD_MAGIC;

    uint32_t version = rd32le(img + 4);
    uint32_t count = rd32le(img + 8);
    uint32_t cap_bytes = (uint32_t)part_size;
    if (count > (cap_bytes - FU_HEADER_SIZE) / FU_HASH_SIZE) return FU_ERR_BAD_LENGTH;
    if ((size_t)FU_HEADER_SIZE + (size_t)count * FU_HASH_SIZE != len) return FU_ERR_BAD_LENGTH;

    /* Verify ascending order (binary search requires it). */
    uint64_t prev = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t h = rd64le(img + FU_HEADER_SIZE + (size_t)i * FU_HASH_SIZE);
        if (i > 0 && h < prev) return FU_ERR_NOT_SORTED;
        prev = h;
    }

    plan->count = count;
    plan->version = version;
    plan->write_bytes = (uint32_t)len;
    plan->erase_bytes = flash_upload_erase_bytes(len);
    return FU_OK;
}

int fu_token_eq(const char *a, size_t alen, const char *b, size_t blen) {
    if (!a || !b) return 0;
    if (alen != blen) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < alen; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}
