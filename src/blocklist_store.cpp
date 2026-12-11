/* blocklist_store.c - Device glue: mmap the "blocks" partition, serialized lookup. */
#include "blocklist_store.h"
#include "blocklist_lookup.h"
#include "flash_upload.h"

#include <Arduino.h>
#include <esp_partition.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <string.h>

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

/* Remap the partition from scratch (caller MUST hold s_lock). */
static int remap_locked(void) {
    const void *ptr = NULL;
    esp_err_t err = esp_partition_mmap(s_part, 0, s_part->size,
                                       ESP_PARTITION_MMAP_DATA, &ptr, &s_mmap_handle);
    if (err != ESP_OK || !ptr) { s_mmap_base = NULL; s_table = NULL; s_count = 0; return -1; }
    s_mmap_base = (const uint8_t *)ptr;
    bl_info info;
    uint32_t count = blocklist_validate(s_mmap_base, s_part->size, &info);
    if (count == 0) { s_table = NULL; s_count = 0; return -1; }
    s_table = (const uint64_t *)(s_mmap_base + BL_HEADER_SIZE);
    s_count = count;
    return 0;
}

int blocklist_store_update(const uint8_t *img, size_t len) {
    ensure_lock();
    if (!s_part) return -3;
    if (!img || len == 0) return -1;

    fu_plan plan;
    if (flash_upload_plan(img, len, s_part->size, &plan) != FU_OK) return -2;

    if (s_lock) xSemaphoreTake(s_lock, portMAX_DELAY);

    /* 1) Unmap so no lookup can see a half-written region. */
    if (s_mmap_base) {
        esp_partition_munmap(s_mmap_handle);
        s_mmap_base = NULL;
        s_table = NULL;
        s_count = 0;
    }

    /* 2) Erase sector-aligned region. */
    esp_err_t err = esp_partition_erase_range(s_part, 0, plan.erase_bytes);
    if (err != ESP_OK) {
        Serial.printf("[blocklist] erase failed: %d\n", (int)err);
        remap_locked(); /* restore whatever was there */
        if (s_lock) xSemaphoreGive(s_lock);
        return -4;
    }

    /* 3) Write in chunks (esp_partition_write handles alignment). */
    const size_t chunk = 4096;
    for (size_t off = 0; off < len; off += chunk) {
        size_t n = (len - off < chunk) ? (len - off) : chunk;
        err = esp_partition_write(s_part, off, img + off, n);
        if (err != ESP_OK) {
            Serial.printf("[blocklist] write failed @%u: %d\n", (unsigned)off, (int)err);
            remap_locked();
            if (s_lock) xSemaphoreGive(s_lock);
            return -5;
        }
    }

    /* 4) Re-map and re-validate. */
    int r = remap_locked();
    if (s_lock) xSemaphoreGive(s_lock);

    if (r == 0) {
        Serial.printf("[blocklist] uploaded %u hashes (%u bytes, v%u)\n",
                      (unsigned)plan.count, (unsigned)plan.write_bytes, (unsigned)plan.version);
        return 0;
    }
    Serial.println("[blocklist] post-write validation FAILED");
    return -6;
}
