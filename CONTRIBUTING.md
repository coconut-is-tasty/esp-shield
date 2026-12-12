# Contributing to esp-adblock

Contributions are what make the open-source community such an amazing place to
learn, inspire, and create. Any contributions you make are **greatly
appreciated**.

If you have a suggestion that would make this better, please fork the repo and
create a pull request. You can also simply open an issue with the tag
"enhancement". Don't forget to give the project a star — thanks!

## 🐛 Reporting Bugs / 💡 Suggesting Features

Open an issue at
[github.com/coconut-is-tasty/esp-adblock/issues](https://github.com/coconut-is-tasty/esp-adblock/issues)
and include:

- Target (board / core version, e.g. XIAO ESP32-C5, esp32 core 3.3.12)
- What you expected vs. what happened
- Relevant serial-log lines and the `dig` / `curl` command used

## 🔧 Pull Request Process

1. **Fork** the repository.
2. **Branch** off `main`:
   ```sh
   git checkout -b feature/your-feature
   ```
3. **Commit** your changes with a clear message:
   ```sh
   git commit -m "feat: describe the change"
   ```
4. **Push** to your fork:
   ```sh
   git push origin feature/your-feature
   ```
5. **Open a Pull Request** against `main`, describing what changed and why.

Before opening a PR, make sure:

- `make test` passes on the host (system `clang`/`cc`).
- The firmware still compiles:
  ```sh
  CLI="/Applications/Arduino IDE.app/Contents/Resources/app/lib/backend/resources/arduino-cli"
  FQBN="esp32:esp32:XIAO_ESP32C5:FlashSize=8M,PartitionScheme=custom8,PSRAM=enabled"
  "$CLI" compile --fqbn "$FQBN" --output-dir out esp-adblock
  ```
- You did not commit `secrets.h`, `blocklist.bin`, `data/`, or build artifacts
  (all are covered by `.gitignore`).

## 🎨 Coding Style

- **Pure C modules in `src/` must remain free of Arduino/ESP includes** (no
  `Arduino.h`, no `esp_*.h`, no `WiFi.h`). This keeps them host-testable with
  `clang` and lets the same binary-search / parser code run on the host in
  `tests/`. Each pure-C header wraps declarations in
  `#ifdef __cplusplus extern "C" { ... } #endif`.
- **Framework glue goes in the main sketch** (`.cpp` files / `esp-adblock.ino`):
  Wi-Fi, lwIP sockets, flash/partition I/O, and HTTP all live here.
- Prefer **no dynamic allocation in the hot path**. When you do allocate (e.g.
  the LRU cache), prefer PSRAM via `heap_caps_malloc(..., MALLOC_CAP_SPIRAM)`.
- Keep the hot path non-blocking; drive everything from the single `select()`
  loop.

## 🧱 Blocklist Generator

- `tools/make_blocklist.py`, `tools/gen_embedded.py`, and `tools/load_test.py`
  use the **Python standard library only** — **no `pip installs`, no `venv`, no
  `requests`**. If a change needs a third-party package, it will not be merged.
- Hashing must stay **FNV-1a 64** with the canonical offset basis/prime and
  identical normalization (lowercase, strip one trailing dot), so the **host and
  device produce byte-identical hashes**. `make test` asserts the anchor
  `FNV1a64("") == 0xcbf29ce484222325`.
- The `blocklist.bin` format (`ESPH` magic + `version` + `count` + `reserved` +
  sorted little-endian `uint64` hashes) is a **contract** — changing it requires
  updating `flash_upload.c`, `blocklist_lookup.c`, and the generator together.

Thanks again for contributing! 💚
