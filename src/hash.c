/* hash.c - FNV-1a 64-bit implementation, pure C17. */
#include "hash.h"

void fnv1a64_init(fnv1a64_ctx *ctx) {
    ctx->h = FNV1A64_OFFSET_BASIS;
}

void fnv1a64_update(fnv1a64_ctx *ctx, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = ctx->h;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= FNV1A64_PRIME;
    }
    ctx->h = h;
}

uint64_t fnv1a64_final(const fnv1a64_ctx *ctx) {
    return ctx->h;
}

uint64_t fnv1a64(const void *data, size_t len) {
    fnv1a64_ctx c;
    fnv1a64_init(&c);
    fnv1a64_update(&c, data, len);
    return fnv1a64_final(&c);
}

size_t qname_normalize(char *name, size_t len, size_t cap) {
    if (!name) return (size_t)-1;
    if (len > cap) return (size_t)-1;

    /* lowercase in place */
    for (size_t i = 0; i < len; i++) {
        char ch = name[i];
        if (ch >= 'A' && ch <= 'Z') {
            name[i] = (char)(ch - 'A' + 'a');
        }
    }
    /* strip exactly one trailing dot */
    if (len > 0 && name[len - 1] == '.') {
        len--;
    }
    if (len == 0) return (size_t)-1;
    return len;
}

uint64_t qname_hash(const char *name, size_t len) {
    return fnv1a64(name, len);
}
