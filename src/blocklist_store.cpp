/* blocklist_store.c - Device glue: mmap the "blocks" partition, serialized lookup. */
#include "blocklist_store.h"
#include "blocklist_lookup.h"

#include <Arduino.h>
#include <esp_partition.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

static const esp_partition_t *s_part = NULL;
static esp_partition_mmap_handle_t s_mmap_handle = 0;
static const uint8_t *s_mmap_base = NULL;
static const uint64_t *s_table = NULL;
static uint32_t s_count = 0;

/* Emulated (RAM) fallback list used before the partition is populated. */
static const uint64_t *s_emu_table = NULL;
static size_t s_emu_count = 0;

static SemaphoreHandle_t s_lock = NULL;

static void ensure_lock(void) {
    if (!s_lock) {
        s_lock = xSemaphoreCreateMutex();
    }
}

int blocklist_store_init(void) {
    ensure_lock();

    /* Find by LABEL, not subtype. */
    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                      ESP_PARTITION_SUBTYPE_ANY, "blocks");
    if (!s_part) {
        Serial.println("[blocklist] 'blocks' partition NOT FOUND");
        return 0;
    }

    const void *ptr = NULL;
    esp_err_t err = esp_partition_mmap(s_part, 0, s_part->size,
                                       ESP_PARTITION_MMAP_DATA, &ptr, &s_mmap_handle);
    if (err != ESP_OK || !ptr) {
        Serial.printf("[blocklist] mmap failed: %d\n", (int)err);
        return 0;
    }
    s_mmap_base = (const uint8_t *)ptr;

    bl_info info;
    uint32_t count = blocklist_validate(s_mmap_base, s_part->size, &info);
    if (count == 0) {
        Serial.println("[blocklist] partition mapped but header invalid/empty; using fallback");
        /* Leave s_table NULL, s_count 0 -> callers fall back. */
        return 0;
    }

    s_table = (const uint64_t *)(s_mmap_base + BL_HEADER_SIZE);
    s_count = count;
    Serial.printf("[blocklist] mapped %u hashes (version %u) from 'blocks' @ %p\n",
                  (unsigned)s_count, (unsigned)info.version, (void *)s_mmap_base);
    return 1;
}

uint32_t blocklist_store_count(void) {
    return s_count ? s_count : (uint32_t)s_emu_count;
}

void blocklist_store_set_emulated(const uint64_t *sorted_hashes, size_t count) {
    s_emu_table = sorted_hashes;
    s_emu_count = count;
}

int blocklist_store_lookup_suffix(const char *norm_name) {
    if (!norm_name) return 0;
    ensure_lock();
    int hit = 0;
    if (s_lock) xSemaphoreTake(s_lock, portMAX_DELAY);

    if (s_table && s_count) {
        hit = blocklist_lookup_suffix(s_table, s_count, norm_name);
    } else if (s_emu_table && s_emu_count) {
        hit = blocklist_lookup_suffix(s_emu_table, s_emu_count, norm_name);
    }

    if (s_lock) xSemaphoreGive(s_lock);
    return hit;
}
