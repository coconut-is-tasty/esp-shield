# ESP-hole — DNS-sinkhole ad blocker for Seeed XIAO ESP32-C5

A from-scratch, single-core DNS sinkhole for the **Seeed XIAO ESP32-C5**. No
dnsmasq, no Pi-hole, no third-party libraries, no TLS bloat. UDP :53 sink +
forwarder with mandatory transaction-ID rewriting, an mmmap'd sorted FNV-1a
blocklist (≈778k domains), and a TTL-aware LRU cache in PSRAM.

**Status:** M1 + M2 + **M3 complete** (hardening, TCP:53 relay, LAN upload).

## Hardware requirements
- **Seeed XIAO ESP32-C5** (`ESP32-C5HR8`): single-core RISC-V @ 240 MHz, 8 MB
  flash, 8 MB PSRAM (QUAD @ 80 MHz), dual-band Wi-Fi 6. No Ethernet MAC.
- **USB-C data cable** (charge-only cables will not enumerate the serial port).
- A **2.4 GHz** Wi-Fi network. The bundled u.FL antenna is 2.4 GHz only;
  **5 GHz needs a dual-band u.FL antenna** (optional, out of scope for M1/M2).

## Architecture

```
              LAN clients
   ┌──────────────┐  UDP :53            ┌───────────────────────┐
   │ phone/PC/... │────────────────────▶│  XIAO ESP32-C5        │
   └──────────────┘                     │                       │
                                        │  select() event loop  │
                                        │   │                   │
        ┌───────────────────────────────┤   ├─ parse (pure C)   │
        │                               │   │                   │
        │  blocked? ──yes──▶ forge reply│   │  (A=0.0.0.0,      │
        │       │                │      │   │   AAAA=::,        │
        │       │                ▼      │   │   else NODATA)    │
        │       no            client ◀──┘   │                   │
        │       │                           │  cache (PSRAM LRU)│
        │       ▼                           │                   │
        │  rewrite ID ──▶ 1.1.1.1:53        │  blocklist (mmap  │
        │       ▲              │            │   binary search)  │
        │       └── restore ───┘            └───────────────────┘
        │       original ID + relay reply
```

## Partition table (`custom8`, 8 MB flash)
Installed as `partitions/custom8.csv` → core `tools/partitions/custom8.csv`, plus
`partitions/boards.local.txt` next to `boards.txt`. Adds menu entry
**"Custom 8MB (2MB app / 5.9MB blocks)"**.

```
# Name,   Type, SubType, Offset,   Size
nvs,      data, nvs,     0x9000,   0x5000,     # 20K  (does NOT contain 0xE000)
otadata,  data, ota,     0xE000,   0x2000,     # 8K   <- boot_app0.bin lands here
app0,     app,  ota_0,   0x10000,  0x200000,   # 2MB  (upload.maximum_size=2097152)
blocks,   data, 0x84,    0x210000, 0x5F0000,   # 6080K = 6,225,920 B -> 778,238 hashes
```
Ends exactly at `0x800000` (8 MB). Total size verified with `gen_esp32part.py`.

**Why `ota_0`, not `factory`:** Arduino's flash recipe *always* writes
`boot_app0.bin` at `0xe000`. That binary stores **`ota_seq = 1`**, which ESP-IDF
maps to **slot 0 = `ota_0`**. A single `ota_0` slot therefore boots correctly with
no `ota_1` (identical to the stock `no_ota` scheme). A previous `nvs=0x6000`
would have spanned `0x9000..0xF000`, *containing* `0xE000` and corrupting NVS on
every upload — fixed to `0x5000`.

## Toolchain (zero downloads required)
The Arduino IDE bundles `arduino-cli` — use it directly:
```sh
CLI="/Applications/Arduino IDE.app/Contents/Resources/app/lib/backend/resources/arduino-cli"
```
Core **esp32 3.3.12** (ESP-IDF **5.5.5** underneath). Host tests use system `cc`.

## Build & flash firmware
```sh
FQBN="esp32:esp32:XIAO_ESP32C5:FlashSize=8M,PartitionScheme=custom8,PSRAM=enabled"

cp secrets.example.h secrets.h          # edit Wi-Fi SSID/pass + static IP
"$CLI" compile --fqbn "$FQBN" --output-dir out esp_hole
"$CLI" upload  --fqbn "$FQBN" --port /dev/cu.usbmodemXXXX esp_hole
```
After editing `boards.local.txt`, **restart the Arduino IDE** so the menu refreshes.

## Blocklist (build + flash)
```sh
# 1) fetch + build (one file: StevenBlack unified, cached to data/)
python3 tools/make_blocklist.py --fetch
#    If your Python lacks CA certs (common on macOS framework builds):
#    python3 tools/make_blocklist.py --fetch --insecure

# 2) flash to the "blocks" partition @ 0x210000
esptool.py --port <X> --chip esp32c5 --before no_reset \
    write_flash 0x210000 blocklist.bin
```
`blocklist.bin` layout (little-endian):
`char magic[4]="ESPH"; u32 version; u32 count; u32 reserved;` then `count` ×
`uint64` hashes from offset **16**. On boot the firmware validates the magic and
clamps `count <= (part->size-16)/8`; on failure it falls back to the embedded
seed list. Binary search covers `hdr->count` only. **Swap = re-flash @ 0x210000,
no firmware rebuild.**

Regenerate the embedded M1 seed list:
```sh
python3 tools/gen_embedded.py     # writes src/embedded_list.c from tools/seed_domains.txt
```
Same FNV-1a 64 as the firmware; anchor `FNV1a64("") = 0xcbf29ce484222325`.

## Host tests
```sh
make test
```
Covers: FNV anchor + host/device parity, name normalization, parser rejection
(opcode, QDCOUNT, compression pointer), reply forging (A/AAAA/HTTPS/NODATA/
NXDOMAIN), suffix walk (incl. bare-TLD safety), header validation, and TTL scan.

## Load test / acceptance
```sh
python3 tools/load_test.py <esp-hole-ip> --count 1000 --workers 50
```
Reports p50/p95 latency for blocked-forward vs plain, and **fails loudly on any
transaction-ID crossing or timeout**.

Manual `dig` checks:
```sh
dig @<ip> doubleclick.net +short        # 0.0.0.0
dig @<ip> example.com +short            # real IP
dig @<ip> AAAA doubleclick.net +short   # ::
dig @<ip> TYPE65 doubleclick.net +short # empty (NODATA)
dig @<ip> use-application-dns.net       # NXDOMAIN
```

## Admin server (:8080) — M3

Hand-rolled HTTP/1.0, no TLS, no web UI.

- `GET /stats` → JSON: `queries, blocked, forwarded, forwarded_ok, cached, errors,
  blocklist, heap_free, psram_free, psram_total, uptime_ms`.
- `POST /upload` → replaces the blocklist partition. **Requires** header
  `X-Blocklist-Token: <ESPHOLE_UPLOAD_TOKEN>` (set in `secrets.h`). Body is a raw
  `blocklist.bin` (ESPH `magic` + sorted hashes). Validated **before** any flash
  write (magic, exact length, capacity, ascending order). The update path takes
  the same mutex as lookups and does `munmap → erase(4KB sectors) → write(chunks)
  → re-mmap → re-validate`, so DNS never touches an unmapped pointer.

```sh
curl http://<ip>:8080/stats
curl -X POST --data-binary @blocklist.bin \
     -H 'X-Blocklist-Token: change-me-please' \
     http://<ip>:8080/upload
```

## Hardening (M3)
- **Task watchdog** (`esp_task_wdt`, 30 s) subscribed to the loop task; fed every
  iteration.
- **Wi-Fi-loss supervision**: reconnect every 20 s; **restart after 5 min** offline.
- **Daily reboot** fallback (24 h uptime).
- **TCP:53 relay**: full TCP to upstream (2-byte length prefix, up to 4 bounded
  non-blocking connections in the main select() loop). Fixes the TC=1 gap.
- **Flash wear**: stats are RAM-only; the *only* flash writes are blocklist
  uploads.

## Router setup
- **DHCP option 6**: set DNS server to the ESP-hole's static IP.
- Give the ESP-hole a **static IP outside the DHCP pool** (set in `secrets.h`).
- **IPv6**: disable RA/DHCPv6-provided DNS, or point it at the ESP-hole; otherwise
  IPv6-capable clients bypass the sinkhole entirely.
- **Android Private DNS**: turn off (DoT/DoH bypasses :53).
- **Hardcoded resolvers** (Chromecast/IoT → 8.8.8.8): add a router **DNAT rule**
  redirecting outbound `:53` to the ESP-hole.
- **Browser DoH**: `use-application-dns.net` → NXDOMAIN disables Firefox DoH
  automatically; Chrome DoH must be disabled manually.

## Known limitations (deliberate)
- UDP :53 is primary; **TCP:53 is relayed** (M3) so truncated (TC=1) replies now
  work end-to-end.
- **Same-origin ads** (YouTube / Twitch / Spotify) come from the content domain
  and are **not blockable by DNS**.
- Admin server has no TLS; keep it on a trusted LAN. `/upload` requires the token.

## Source layout
```
esp_hole/
  esp_hole.ino            Wi-Fi STA + boot reporting (C++)
  secrets.example.h       Wi-Fi / static IP (copy to secrets.h)
  partitions/custom8.csv  partition table
  partitions/boards.local.txt
  src/
    hash.[ch]             pure C17 FNV-1a 64 + qname normalize
    dns_parser.[ch]       pure C17 parse, forge, min-TTL scan
    blocklist_lookup.[ch] pure C17 header validate + binary search + suffix walk
    embedded_list.[ch]    generated M1 seed hashes
    blocklist_store.[ch]/.cpp  device glue (mmap + mutex + safe upload swap)
    dns_server.[ch]/.cpp       device glue (lwIP select loop, pending table, PSRAM LRU)
    flash_upload.[ch]     pure C17 upload validation + erase plan
    tcp_relay.[ch]/.cpp   device glue: TCP:53 relay (bounded, non-blocking)
    admin_http.[ch]/.cpp  device glue: :8080 /stats + token-auth /upload
  tools/
    gen_embedded.py       seed → embedded_list.c        (stdlib)
    make_blocklist.py     hosts → blocklist.bin (ESPH)  (stdlib)
    load_test.py          concurrency / ID-crossing     (stdlib)
    seed_domains.txt
  tests/test_host.c
  Makefile
```

## Verified on this milestone
- Partition table binary contains `blocks`; `0xE000` inside otadata, not nvs.
- Real StevenBlack list: **87,679 domains → 701,448 B**, sorted/uniqued, `ESPH`
  header, `doubleclick.net` present / `example.com` absent.
- Device C code (`blocklist_validate` + `blocklist_lookup_suffix`) run against the
  real 701KB file: blocks ad domains (+suffixes), never blocks bare TLDs.
- Firmware app binary: **1,014,379 B** (48% of 2,097,152). Static SRAM 58 KB (17%)
  because the 512-entry cache lives in PSRAM.
- Arduino 3.3.12 → IDF **5.5.5**; C5 bootloader **0x2000**; **QUAD PSRAM**;
  `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`.

## License
MIT — see [LICENSE](LICENSE).
