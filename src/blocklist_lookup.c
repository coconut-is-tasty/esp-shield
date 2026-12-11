/* blocklist_lookup.c - Pure C17 sorted-hash lookup + suffix walk. */
#include "blocklist_lookup.h"
#include "hash.h"

#include <string.h>

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint32_t blocklist_validate(const uint8_t *base, size_t capacity_bytes, bl_info *out) {
    if (out) { out->count = 0; out->version = 0; }
    if (!base || !out) return 0;
    if (capacity_bytes < BL_HEADER_SIZE) return 0;
    if (base[0] != BL_MAGIC0 || base[1] != BL_MAGIC1 || base[2] != BL_MAGIC2 ||
        base[3] != BL_MAGIC3) {
        return 0;
    }
    uint32_t version = rd32le(base + 4);
    uint32_t count = rd32le(base + 8);
    uint32_t ceiling = (uint32_t)((capacity_bytes - BL_HEADER_SIZE) / BL_HASH_SIZE);
    if (count > ceiling) count = ceiling; /* clamp corrupt/overstated count */
    out->version = version;
    out->count = count;
    return count;
}

int blocklist_search(const uint64_t *table, size_t count, uint64_t hash) {
    if (!table || count == 0) return 0;
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t v = table[mid];
        if (v == hash) return 1;
        if (v < hash) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

uint64_t blocklist_hash_name(const char *name, size_t len) {
    return fnv1a64(name, len);
}

int blocklist_lookup_suffix(const uint64_t *table, size_t count, const char *qname) {
    if (!table || count == 0 || !qname) return 0;

    const char *s = qname;
    int steps = 0;
    for (;;) {
        size_t len = strlen(s);
        if (len == 0) break;

        /* Only look up names that contain at least one dot: a bare label
         * (no dot) is a TLD and MUST NOT be matched. */
        const char *dot = strchr(s, '.');
        if (dot != NULL) {
            uint64_t h = fnv1a64(s, len);
            if (blocklist_search(table, count, h)) return 1;
        }

        /* Advance to parent label: skip the label, then the dot. */
        if (dot == NULL) break;            /* reached the TLD; stop */
        if (dot[1] == '\0') break;         /* trailing dot only; stop */
        s = dot + 1;

        if (++steps >= BL_WALK_MAX_LABELS) break;
    }
    return 0;
}
