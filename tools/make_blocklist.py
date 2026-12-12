#!/usr/bin/env python3
"""make_blocklist.py - Build blocklist.bin from a hosts file. STDLIB ONLY.

Input formats accepted per line:
    0.0.0.0 domain.com
    127.0.0.1 domain.com
    domain.com            (plain domain)
    # comment / blank lines ignored

Output (little-endian):
    offset 0 : char magic[4]   = "ESPH"
    offset 4 : uint32 version
    offset 8 : uint32 count
    offset 12: uint32 reserved (0)
    offset 16: uint64 hashes[count]   sorted ascending, FNV-1a 64 of normalized name

Hashing/normalization are IDENTICAL to src/hash.c and tools/gen_embedded.py:
  - lowercase
  - strip one trailing dot
  - hash the ASCII bytes of the dot-joined name

Download policy: exactly ONE list by default (StevenBlack unified). The text is
cached to disk and reused; use --refresh to force a re-download.

Usage:
    python3 tools/make_blocklist.py [--input FILE | --fetch] [--out blocklist.bin]
                                    [--refresh]
"""
import argparse
import os
import struct
import sys
import urllib.request

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = (1 << 64) - 1

HEADER_MAGIC = b"ESPH"
HEADER_VERSION = 1
HEADER_SIZE = 16
# "blocks" partition is 6,225,920 bytes -> (size - 16)/8 = 778,238 hashes.
PARTITION_BYTES = 0x5F0000
CAPACITY = (PARTITION_BYTES - HEADER_SIZE) // 8

DEFAULT_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
# Cache lives at <repo>/data/stevenblack_hosts.txt (git-ignored; reused across runs).
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_PATH = os.path.join(_REPO_ROOT, "data", "stevenblack_hosts.txt")


def fnv1a64(data: bytes) -> int:
    h = FNV_OFFSET
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def normalize(name: str):
    name = name.strip().lower()
    if name.endswith("."):
        name = name[:-1]
    return name


def parse_domain(line: str):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # strip inline comment
    if "#" in line:
        line = line.split("#", 1)[0].strip()
    if not line:
        return None
    parts = line.split()
    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
        name = parts[1]
    elif len(parts) == 1:
        name = parts[0]
    else:
        return None
    name = normalize(name)
    if not name or "." not in name:
        return None
    # reject obvious hosts-file directives / localhost
    if name in ("localhost", "localhost.localdomain", "broadcasthost",
                "local", "ip6-localhost", "ip6-loopback", "0.0.0.0"):
        return None
    try:
        name.encode("ascii")
    except UnicodeEncodeError:
        return None
    return name


def fetch(url: str, refresh: bool, insecure: bool = False) -> str:
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    if os.path.exists(CACHE_PATH) and not refresh:
        print("[fetch] using cached", CACHE_PATH)
        return CACHE_PATH
    print("[fetch] downloading", url, "(one-time; will cache)")
    req = urllib.request.Request(url, headers={"User-Agent": "esp-adblock/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
    except urllib.error.URLError as e:
        msg = str(e)
        if "CERTIFICATE_VERIFY_FAILED" in msg and not insecure:
            print("[fetch] TLS cert verify failed (framework Python often ships no CA bundle).")
            print("[fetch] Re-run with --insecure to fetch anyway, or use a Python with certs.")
            raise
        if insecure and "CERTIFICATE_VERIFY_FAILED" in msg:
            print("[fetch] WARNING: --insecure, skipping TLS verification")
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
                data = r.read()
        else:
            raise
    with open(CACHE_PATH, "wb") as f:
        f.write(data)
    print("[fetch] cached %d bytes" % len(data))
    return CACHE_PATH


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", help="hosts/plain file to parse")
    ap.add_argument("--fetch", action="store_true", help="download default list (StevenBlack)")
    ap.add_argument("--refresh", action="store_true", help="force re-download")
    ap.add_argument("--insecure", action="store_true",
                    help="skip TLS verification for the download (framework Python without CA certs)")
    ap.add_argument("--out", default="blocklist.bin")
    args = ap.parse_args()

    if args.fetch:
        path = fetch(DEFAULT_URL, args.refresh, args.insecure)
    elif args.input:
        path = args.input
    else:
        # Default: try cache, else fetch.
        if os.path.exists(CACHE_PATH):
            path = CACHE_PATH
            print("[fetch] using cached", path)
        else:
            path = fetch(DEFAULT_URL, False)

    names = set()
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            d = parse_domain(line)
            if d:
                names.add(d)

    hashes = sorted({fnv1a64(n.encode("ascii")) for n in names})
    count = len(hashes)
    if count > CAPACITY:
        print("[warn] %d domains exceeds capacity %d; truncating" % (count, CAPACITY))
        hashes = hashes[:CAPACITY]
        count = CAPACITY

    with open(args.out, "wb") as f:
        f.write(HEADER_MAGIC)
        f.write(struct.pack("<I", HEADER_VERSION))
        f.write(struct.pack("<I", count))
        f.write(struct.pack("<I", 0))
        for h in hashes:
            f.write(struct.pack("<Q", h))

    expected = HEADER_SIZE + count * 8
    actual = os.path.getsize(args.out)
    print("input domains (deduped): %d" % len(names))
    print("hashes written: %d" % count)
    print("capacity: %d" % CAPACITY)
    print("blocklist.bin: %d bytes (expected %d) %s" %
          (actual, expected, "OK" if actual == expected else "MISMATCH"))
    print('anchor FNV1a64("") = 0x%016x' % fnv1a64(b""))
    return 0 if actual == expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
