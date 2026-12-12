#!/usr/bin/env python3
"""load_test.py - Concurrency / ID-crossing test for esp-adblock. STDLIB ONLY.

Sends N concurrent queries with distinct names and unique transaction IDs,
verifies every response maps back to the correct ID, and measures latency of
blocked vs cached vs forwarded.

Usage:
    python3 tools/load_test.py <server_ip> [--count 500] [--workers 50]
                               [--blocked doubleclick.net]
                               [--plain example.com]
"""
import argparse
import random
import socket
import struct
import threading
import time


def parse_duration(s: str) -> float:
    s = s.strip().lower()
    mult = 1
    if s.endswith("h"):
        mult, s = 3600, s[:-1]
    elif s.endswith("m"):
        mult, s = 60, s[:-1]
    elif s.endswith("s"):
        mult, s = 1, s[:-1]
    return float(s) * mult


def build_query(name: str, qtype: int, txid: int) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD=1
    q = b""
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    q += b"\x00"
    q += struct.pack("!HH", qtype, 1)
    return hdr + q


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("server")
    ap.add_argument("--count", type=int, default=500)
    ap.add_argument("--workers", type=int, default=50)
    ap.add_argument("--blocked", default="doubleclick.net")
    ap.add_argument("--plain", default="example.com")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--duration", default=None,
                    help="soak mode, e.g. 24h, 30m, 90s (overrides --count)")
    args = ap.parse_args()

    duration_s = None
    if args.duration:
        duration_s = parse_duration(args.duration)

    results = []
    lock = threading.Lock()

    def one_worker(idx: int, mode: str):
        name = args.blocked if mode == "blocked" else \
               (args.plain if mode == "plain" else "host-%d-%d.test" % (idx, random.randint(0, 1 << 30)))
        qtype = 1
        txid = (idx * 131 + random.randint(0, 65535)) & 0xFFFF
        pkt = build_query(name, qtype, txid)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5.0)
        t0 = time.perf_counter()
        ok = False
        err = ""
        try:
            s.sendto(pkt, (args.server, args.port))
            data, _ = s.recvfrom(2048)
            rid = struct.unpack("!H", data[:2])[0]
            ok = (rid == txid)
            if not ok:
                err = "ID cross: sent 0x%04x got 0x%04x" % (txid, rid)
        except socket.timeout:
            err = "timeout"
        except Exception as e:  # noqa
            err = str(e)
        dt = (time.perf_counter() - t0) * 1000.0
        s.close()
        with lock:
            results.append((mode, ok, dt, err))

    modes = (["blocked"] * (args.count // 2)) + (["plain"] * (args.count // 2))
    while len(modes) < args.count:
        modes.append("plain")

    start = time.time()
    if duration_s is not None:
        # Soak mode: keep `workers` threads busy issuing queries until the clock runs out.
        stop_at = start + duration_s
        idx_counter = [0]
        idx_lock = threading.Lock()

        def soak_worker():
            while time.time() < stop_at:
                with idx_lock:
                    i = idx_counter[0]
                    idx_counter[0] += 1
                one_worker(i, "blocked" if i % 2 == 0 else "plain")
                time.sleep(0.02)  # ~50 qps/worker cap; tune with --workers

        threads = [threading.Thread(target=soak_worker) for _ in range(args.workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    else:
        threads = []
        for i in range(args.count):
            t = threading.Thread(target=one_worker, args=(i, modes[i]))
            threads.append(t)
            t.start()
            if len(threads) >= args.workers:
                for tt in threads:
                    tt.join()
                threads = []
        for t in threads:
            t.join()
    elapsed = time.time() - start

    def summarize(mode):
        ds = sorted(dt for m, ok, dt, e in results if m == mode)
        if not ds:
            return "no samples"
        p95 = ds[int(len(ds) * 0.95) - 1] if len(ds) > 1 else ds[0]
        return "%d samples, p50=%.2fms p95=%.2fms max=%.2fms" % (
            len(ds), ds[len(ds) // 2], p95, ds[-1])

    failed = [r for r in results if not r[1]]
    n_sent = len(results)
    qps = (n_sent / elapsed) if elapsed > 0 else 0.0
    print("sent=%d in %.2fs (%.1f qps)" % (n_sent, elapsed, qps))
    print("blocked:", summarize("blocked"))
    print("plain  :", summarize("plain"))
    print("ID crossings / timeouts: %d" % len(failed))
    for m, ok, dt, e in failed[:10]:
        print("   FAIL", m, e)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
