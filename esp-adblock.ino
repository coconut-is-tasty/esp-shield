/*
 * esp-adblock - M3 sketch for Seeed XIAO ESP32-C5.
 *
 * Wi-Fi STA (static IP) + UDP:53 sinkhole (forward/relay, ID rewrite, PSRAM LRU
 * cache) + TCP:53 relay + LAN admin server (:8080 /stats, /upload).
 * Single-core: one non-blocking select() loop in loop().
 *
 * M3 hardening:
 *   - task watchdog (TWDT) subscribed to the loop task
 *   - Wi-Fi-loss detection with reconnect + restart fallback
 *   - daily reboot fallback
 *
 * Repo: https://github.com/coconut-is-tasty/esp-adblock
 * Static IP / Wi-Fi / upload token come from secrets.h (copy the example).
 */
#include <Arduino.h>
#include <WiFi.h>
#include <esp_heap_caps.h>
#include <esp_partition.h>
#include <esp_psram.h>
#include <esp_task_wdt.h>
#include <esp_wifi.h>

#include "secrets.h"

#include "src/admin_http.h"
#include "src/blocklist_lookup.h"
#include "src/blocklist_store.h"
#include "src/dns_server.h"
#include "src/embedded_list.h"
#include "src/hash.h"
#include "src/tcp_relay.h"

/* ---- Hardening configuration ---- */
#define WDT_TIMEOUT_S 30
#define WIFI_RETRY_MS 20000UL                /* reconnect check interval */
#define WIFI_LOST_RESTART_MS (5UL * 60000UL) /* 5 min offline -> restart */
#define DAILY_REBOOT_MS (24UL * 60UL * 60UL * 1000UL)

static unsigned long g_wifi_lost_since = 0;
static unsigned long g_boot_ms = 0;

static void apply_static_ip() {
  IPAddress ip, gw, mask, dns1;
  ip.fromString(ESPHOLE_STATIC_IP);
  gw.fromString(ESPHOLE_GATEWAY);
  mask.fromString(ESPHOLE_NETMASK);
  dns1.fromString("1.1.1.1");
  WiFi.config(ip, gw, mask, dns1);
}

static void report_psram(const char *where) {
  if (!psramFound()) {
    Serial.printf("[psram] NOT FOUND at %s\n", where);
    return;
  }
  size_t caps_free = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
  size_t caps_total = heap_caps_get_total_size(MALLOC_CAP_SPIRAM);
  Serial.printf(
      "[psram] %s: heap_caps total=%u B (%.1f MB)  free=%u B (%.1f MB)\n",
      where, (unsigned)caps_total, caps_total / 1048576.0, (unsigned)caps_free,
      caps_free / 1048576.0);
}

static void report_partitions() {
  const esp_partition_t *b = esp_partition_find_first(
      ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "blocks");
  if (b) {
    Serial.printf("[part] blocks @ 0x%08x size=%u (0x%x)\n",
                  (unsigned)b->address, (unsigned)b->size, (unsigned)b->size);
  } else {
    Serial.println("[part] blocks NOT FOUND");
  }
}

static void wifi_connect_blocking() {
  WiFi.mode(WIFI_STA);
  apply_static_ip();
  WiFi.setAutoReconnect(true);
  WiFi.begin(ESPHOLE_WIFI_SSID, ESPHOLE_WIFI_PASS);
  Serial.printf("[wifi] connecting to %s ...\n", ESPHOLE_WIFI_SSID);
  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 30000) {
    delay(200);
    Serial.print('.');
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    esp_wifi_set_ps(WIFI_PS_NONE); /* disable power-save for low latency */
    g_wifi_lost_since = 0;
    Serial.printf("[wifi] connected. IP=%s RSSI=%d ch=%d\n",
                  WiFi.localIP().toString().c_str(), WiFi.RSSI(),
                  WiFi.channel());
  } else {
    Serial.println("[wifi] FAILED to connect (will keep retrying)");
    g_wifi_lost_since = millis();
  }
}

/* Non-blocking Wi-Fi supervision; restarts if offline too long. */
static void wifi_supervise() {
  static unsigned long last_check = 0;
  if (millis() - last_check < WIFI_RETRY_MS)
    return;
  last_check = millis();

  if (WiFi.status() == WL_CONNECTED) {
    g_wifi_lost_since = 0;
    return;
  }
  if (g_wifi_lost_since == 0)
    g_wifi_lost_since = millis();
  Serial.println("[wifi] link down - attempting reconnect");
  WiFi.reconnect();

  if (millis() - g_wifi_lost_since > WIFI_LOST_RESTART_MS) {
    Serial.println("[wifi] offline too long -> restarting");
    delay(50);
    ESP.restart();
  }
}

void setup() {
  Serial.begin(115200);
  delay(600);
  g_boot_ms = millis();
  Serial.println();
  Serial.println("=== esp-adblock M3 (XIAO ESP32-C5) ===");
  Serial.printf("[sys] cores=%d freq=%u MHz\n", ESP.getChipCores(),
                (unsigned)ESP.getCpuFreqMHz());

  report_psram("boot");
  report_partitions();

  /* Seed the RAM fallback list from the embedded table. */
  blocklist_store_set_emulated(embedded_blocklist, embedded_blocklist_count);
  Serial.printf("[blocklist] embedded hashes=%u\n",
                (unsigned)embedded_blocklist_count);

  /* Try the real partition (valid ESPH header -> use it; else embedded). */
  blocklist_store_init();
  Serial.printf("[blocklist] active count=%u\n",
                (unsigned)blocklist_store_count());

  wifi_connect_blocking();

  if (dns_server_init() != 0)
    Serial.println("[dns] init FAILED");
  if (tcp_relay_init() != 0)
    Serial.println("[tcp] init FAILED");
  if (admin_http_init() != 0)
    Serial.println("[http] init FAILED");

  /* Task watchdog: reset if loop() stalls > WDT_TIMEOUT_S (IDF 5.x config API).
   */
  esp_task_wdt_config_t wdt_cfg = {};
  wdt_cfg.timeout_ms = WDT_TIMEOUT_S * 1000;
  wdt_cfg.idle_core_mask = 0;
  wdt_cfg.trigger_panic = true;
  esp_task_wdt_init(&wdt_cfg);
  esp_task_wdt_add(NULL); /* subscribe the current (loop) task */
  Serial.printf("[ready] esp-adblock serving UDP:53 + TCP:53, admin :8080\n");
}

void loop() {
  dns_server_poll();
  esp_task_wdt_reset(); /* feed the watchdog each iteration */
  wifi_supervise();

  /* Daily reboot fallback. */
  if ((unsigned long)(millis() - g_boot_ms) >= DAILY_REBOOT_MS) {
    Serial.println("[sys] daily reboot");
    delay(50);
    ESP.restart();
  }

  static unsigned long last_report = 0;
  if (millis() - last_report > 10000) {
    last_report = millis();
    dns_stats s;
    dns_server_stats(&s);
    Serial.printf("[stats] q=%u blk=%u fwd=%u ok=%u cache=%u err=%u tcp=%d "
                  "heap=%u psram=%u\n",
                  (unsigned)s.queries, (unsigned)s.blocked,
                  (unsigned)s.forwarded, (unsigned)s.forwarded_ok,
                  (unsigned)s.cached, (unsigned)s.errors, tcp_relay_active(),
                  (unsigned)ESP.getFreeHeap(),
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
  }
}
