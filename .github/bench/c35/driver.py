#!/usr/bin/env python3
"""C35 matched, serial, loopback-only SharedPoller benchmark (Linux CI)."""
import argparse
import ctypes
from importlib.machinery import EXTENSION_SUFFIXES
import json
import math
import os
from pathlib import Path
import resource
import selectors
import socket
import struct
import sys
import time

import trishul_snmp_rust as snmp

LOOP = "127.0.0.1"
COMM = "c35-fixture"
OIDS = ("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0")
CASES = ("warm-single", "warm-batch", "cold-batch", "dup-warm", "dup-cold")


def check(flag, why):
    if not flag:
        raise ValueError(why)


def val(port, oid):
    return struct.pack("!HB", port, OIDS.index(oid))


def tlv(tag, data):
    n = len(data)
    if n < 128:
        length = bytes((n,))
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes((128 + len(size),)) + size
    return bytes((tag,)) + length + data


def integer(i):
    # All request IDs conform to the binding's signed i32 field.
    raw = i.to_bytes(4, "big", signed=True)
    while len(raw) > 1 and ((raw[0] == 0 and raw[1] < 128) or
                            (raw[0] == 255 and raw[1] >= 128)):
        raw = raw[1:]
    return tlv(2, raw)


def binding(port, oid):
    # Both synthetic OIDs have first arcs 1,3 and single-octet later arcs.
    leaf = (1, 5)[OIDS.index(oid)]
    enc = tlv(6, bytes((43, 6, 1, 2, 1, 1, leaf, 0)))
    return tlv(0x30, tlv(0x30, enc + tlv(4, val(port, oid))))


def atomic_json(path, obj):
    tmp = Path(str(path) + ".tmp." + str(os.getpid()))
    tmp.write_text(json.dumps(obj), encoding="ascii")
    tmp.replace(path)


def serve(path):
    with selectors.DefaultSelector() as sel:
        sockets = []
        control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            control.bind((LOOP, 0))
            control.listen(16)
            sel.register(control, selectors.EVENT_READ, None)
            ports = []
            bodies = {}
            for _ in range(256):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sockets.append(s)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
                s.bind((LOOP, 0))
                port = s.getsockname()[1]
                ports.append(port)
                sel.register(s, selectors.EVENT_READ, port)
                bodies[port] = {oid: binding(port, oid) for oid in OIDS}
            atomic_json(Path(str(path) + ".ctl"), control.getsockname()[1])
            atomic_json(path, ports)
            totals = [0, 0, 0]  # received, successful sendto, invalid/failed
            env = integer(1) + tlv(4, COMM.encode("ascii"))
            zeros = integer(0) * 2
            while True:
                for key, _mask in sel.select():
                    s, port = key.fileobj, key.data
                    if port is None:
                        conn, _ = s.accept()
                        with conn:
                            conn.settimeout(2)
                            conn.sendall(json.dumps(totals).encode("ascii"))
                        continue
                    raw, peer = s.recvfrom(65535)
                    totals[0] += 1
                    try:
                        check(peer[0] == LOOP, "non-loopback peer")
                        msg = snmp.decode_v2c(raw)
                        check(msg["version"] == "v2c" and msg["pdu_type"] == "get"
                              and msg["community"] == COMM.encode("ascii")
                              and msg["error_status"] == msg["error_index"] == 0,
                              "unexpected request envelope")
                        [(oid, request_val)] = msg["varbinds"]
                        check(request_val is None and oid in OIDS, "unexpected GET")
                        pdu = tlv(0xa2, integer(msg["request_id"]) + zeros + bodies[port][oid])
                        answer = tlv(0x30, env + pdu)
                        check(s.sendto(answer, peer) == len(answer), "short UDP response")
                        totals[1] += 1
                    except Exception as exc:
                        totals[2] += 1
                        print("fixture rejected:", repr(exc), file=sys.stderr, flush=True)
        finally:
            for s in sockets:
                s.close()
            control.close()


def snapshot(path):
    port = json.loads(Path(str(path) + ".ctl").read_text(encoding="ascii"))
    check(type(port) is int and 0 < port <= 65535, "bad fixture control port")
    with socket.create_connection((LOOP, port), timeout=3) as s:
        with s.makefile("rb") as f:
            counts = json.loads(f.read(1024))
    check(isinstance(counts, list) and len(counts) == 3
          and all(type(x) is int and x >= 0 for x in counts), "bad fixture counters")
    return counts


def load_meter():
    names = set()
    for name, mod in tuple(sys.modules.items()):
        if name == snmp.__name__ or name.startswith(snmp.__name__ + "."):
            p = getattr(mod, "__file__", None)
            if p and any(p.endswith(suffix) for suffix in EXTENSION_SUFFIXES):
                names.add(os.path.realpath(p))
    check(len(names) == 1, "expected one already-loaded native extension: " + repr(names))
    lib = ctypes.CDLL(next(iter(names)))
    lib.c35_calibrate.argtypes = []
    lib.c35_calibrate.restype = ctypes.c_int
    lib.c35_start.argtypes = []
    lib.c35_start.restype = None
    lib.c35_stop.argtypes = [ctypes.POINTER(ctypes.c_size_t)]
    lib.c35_stop.restype = None
    check(lib.c35_calibrate() == 1, "empty + known 1024-byte allocator calibration failed")
    return lib


def new_poller():
    return snmp.SharedPoller(timeout=2.0, retries=0, bind_addr=LOOP + ":0", max_concurrency=32)


def percentile(ordered, pct):
    return ordered[math.ceil(len(ordered) * pct / 100) - 1]


def make_inputs(ports, case, n):
    dup = case.startswith("dup-")
    specs = [(LOOP, ports[0 if dup else i], COMM, OIDS[i % 2]) for i in range(n)]
    # Reversed input order varies by port and OID; duplicates share exactly one key.
    specs.reverse()
    expected = [(oid, val(port, oid)) for _, port, _, oid in specs]
    return specs, expected


def reps_for(case, n, alloc):
    if alloc:
        if case == "warm-single":
            return max(64, n)
        if case == "warm-batch":
            return max(4, min(24, 768 // n))
        if case == "cold-batch":
            return max(3, min(12, 384 // n))
        return 12 if case == "dup-warm" else 8
    if case == "warm-single":
        return 512
    if case == "warm-batch":
        return max(16, min(160, 2048 // n))
    if case == "cold-batch":
        return max(8, min(64, 768 // n))
    return 96 if case == "dup-warm" else 32


def verify(result, expected):
    check(result == expected, "returned (OID, value) sequence or length differed from expected")


def timed_case(args, row):
    check(sys.platform.startswith("linux"), "this driver's RSS unit assumes Linux KiB")
    case, n = args.case, args.size
    allowed = (16, 32) if case.startswith("dup-") else (1, 16, 64, 256)
    check(n in allowed, "unsupported size for case")
    check(args.ports.is_file(), "fixture not ready")
    ports = json.loads(args.ports.read_text(encoding="ascii"))
    check(len(ports) == len(set(ports)) == 256 and
          all(type(p) is int and 0 < p <= 65535 for p in ports), "bad fixture port roster")
    meter = load_meter() if args.mode == "alloc" else None
    counts = (ctypes.c_size_t * 4)() if meter is not None else None
    sums = [0] * 4
    specs, expected = make_inputs(ports, case, n)
    singles = [([s], [e]) for s, e in zip(specs, expected)]
    cold = case in ("cold-batch", "dup-cold")
    reps = reps_for(case, n, meter is not None)
    times = []
    start_snap = None
    p = None
    drops = 0
    last_drop = 0
    try:
        p = new_poller()
        verify(p.poll_v2c(specs), expected)
        if cold:
            p.close()
            p = None
        elif meter is not None:
            last_drop = p._c35_state()[2]
        start_snap = snapshot(args.ports)
        for k in range(reps):
            if case == "warm-single":
                targets, answer = singles[(17 * k) % n]
            else:
                targets, answer = specs, expected
            if cold:
                p = new_poller()
            row["attempted"] += len(targets)
            row["calls_attempted"] += 1
            if meter is None:
                t0 = time.perf_counter_ns()
                actual = p.poll_v2c(targets)
                times.append(time.perf_counter_ns() - t0)
            else:
                meter.c35_start()
                try:
                    actual = p.poll_v2c(targets)
                finally:
                    meter.c35_stop(counts)
                for i in range(4):
                    sums[i] += counts[i]
            verify(actual, answer)
            row["validated"] += len(actual)
            row["calls"] += 1
            del actual
            if meter is not None and (cold or k + 1 == reps):
                nkeys, nregs, last = p._c35_state()
                expected_keys = 1 if case.startswith("dup-") else n
                check(nkeys == nregs == expected_keys, "cache size/registration diverged")
                drops += last - (0 if cold else last_drop)
            if cold:
                p.close()
                p = None
    finally:
        if p is not None:
            p.close()
        if start_snap is not None:
            end = snapshot(args.ports)
            row["wire_rx"], row["wire_tx"], row["wire_invalid"] = (
                b - a for a, b in zip(start_snap, end))
    row["transport_reported_drops"] = drops if meter is not None else None
    check(meter is None or drops == 0, "receive queue reported dropped datagrams")
    row["ops"] = row["validated"]
    check(row["wire_rx"] == row["wire_tx"] == row["ops"] == row["attempted"]
          and row["wire_invalid"] == 0 and row["calls"] == reps,
          "fixture datagrams or validated responses diverged from attempted GETs")
    if meter is None:
        ordered = sorted(times)
        elapsed = sum(times)
        row.update(elapsed_ns=elapsed, p50_ns=percentile(ordered, 50),
                   p95_ns=percentile(ordered, 95), p99_ns=percentile(ordered, 99),
                   samples_ns=times, gets_per_second=row["ops"] * 1e9 / elapsed)
    else:
        for name, v in zip(("alloc_calls", "alloc_bytes", "realloc_calls", "realloc_bytes"), sums):
            row[name] = v
    row.update(ok=True, warm_setup_gets=n, calibrated=meter is not None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    server = sub.add_parser("server")
    server.add_argument("--ports", type=Path, required=True)
    client = sub.add_parser("client")
    client.add_argument("--ports", type=Path, required=True)
    client.add_argument("--case", choices=CASES, required=True)
    client.add_argument("--size", type=int, required=True)
    client.add_argument("--mode", choices=("time", "alloc"), required=True)
    args = parser.parse_args()
    if args.command == "server":
        serve(args.ports)
        return 0
    row = dict(case=args.case, size=args.size, mode=args.mode, ok=False, calls=0, ops=0,
               calls_attempted=0, attempted=0, validated=0, errors=0, timeouts=0,
               wire_rx=None, wire_tx=None, wire_invalid=None, elapsed_ns=None,
               p50_ns=None, p95_ns=None, p99_ns=None, gets_per_second=None,
               samples_ns=[], alloc_calls=None, alloc_bytes=None,
               realloc_calls=None, realloc_bytes=None, max_concurrency=32,
               latency_unit=("single public call" if args.case == "warm-single"
                             else "one complete batch call"))
    try:
        timed_case(args, row)
    except Exception as exc:
        row["errors"] += 1
        text = type(exc).__name__ + ": " + str(exc)
        row["failure"] = text
        row["timeouts"] += int("timeout" in text.lower() or "timed out" in text.lower())
    row["rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps(row, separators=(",", ":")), flush=True)
    return 0 if row["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
