"""One fresh process, one panel/size/mode. No network or Python-runtime allocator hooks."""
import ctypes
import gc
import hashlib
import json
import math
import os
import resource
import statistics
import sys
import time

import trishul_snmp_rust as snmp
from test_decode_formatting import check, fixture


def digest(result):
    # Include names, Python types and representable values. Sentinels have distinct stable reprs.
    rows = [(name, type(v).__name__, repr(v)) for name, v in result["varbinds"]]
    return hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()


def percentile(samples, q):
    return sorted(samples)[math.ceil(len(samples) * q) - 1]


def meter():
    lib = ctypes.CDLL(snmp.__file__)
    lib.c35_calibrate.argtypes, lib.c35_calibrate.restype = [], ctypes.c_int
    lib.c35_start.argtypes, lib.c35_start.restype = [], None
    lib.c35_stop.argtypes, lib.c35_stop.restype = [ctypes.POINTER(ctypes.c_size_t)], None
    out = (ctypes.c_size_t * 4)()
    assert lib.c35_calibrate() == 1, "empty and known 1024-byte Rust Vec calibration failed"
    lib.c35_start()
    lib.c35_stop(out)
    assert list(out) == [0, 0, 0, 0], list(out)
    return lib, out


def main():
    mode, panel, size, module = sys.argv[1:]
    size = int(size)
    assert snmp.__file__ == module
    packet, expected = fixture(panel, size)
    decode = snmp.decode_v2c
    first = decode(packet)
    check(first, expected)
    signature = digest(first)
    del first
    gc.collect()
    gc.disable()  # native reference counting still releases the returned rows every iteration
    for _ in range(32):
        decode(packet)
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    row = dict(panel=panel, n=size, mode=mode, wire_sha256=hashlib.sha256(packet).hexdigest(),
               result_sha256=signature, packet_bytes=len(packet), above_copy_threshold=len(packet) > 1024,
               affinity=sorted(os.sched_getaffinity(0)), rss_before_kib=rss_before)
    if mode == "time":
        clk = time.perf_counter_ns
        samples = []
        reps = 1024 if size <= 25 else 512
        outer_start = clk()
        for _ in range(reps):
            start = clk()
            result = decode(packet)
            ns = clk() - start
            samples.append(ns)
            del result
        outer = clk() - outer_start
        # Batch latency excludes dropping the completed dict; sustained throughput includes that
        # drop, the timer and bookkeeping. Python fixture building, hashes and checks are untimed.
        row.update(reps=reps, elapsed_ns=outer, decode_ns=samples, rows_s=size * reps * 1e9 / outer,
                   p50_ns=percentile(samples, .50), p95_ns=percentile(samples, .95),
                   p99_ns=percentile(samples, .99))
    else:
        lib, out = meter()
        samples = []
        for _ in range(32):
            lib.c35_start()
            result = decode(packet)
            lib.c35_stop(out)
            samples.append(list(out))
            del result
        keys = ["alloc_calls", "alloc_bytes", "realloc_calls", "realloc_bytes"]
        row["raw_counts"] = samples
        row["counts_per_batch"] = {k: statistics.median(values) for k, values in zip(keys, zip(*samples))}
        row["counts_per_row"] = {k: v / size for k, v in row["counts_per_batch"].items()}
    row["peak_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    last = decode(packet)
    check(last, expected)
    assert digest(last) == signature
    print(json.dumps(row, separators=(",", ":")))


if __name__ == "__main__":
    main()
