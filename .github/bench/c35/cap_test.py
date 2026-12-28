"""Instrumented-only boundary test. Run: python cap_test.py <checked-out repository root>."""
import json
import sys
from pathlib import Path

import pytest
import trishul_snmp_rust as snmp

sys.path.insert(0, str(Path(sys.argv[1]).resolve() / "crates/trishul-snmp-py/tests"))
from test_bindings import _LoopbackV2cResponder

OID = "1.3.6.1.2.1.1.5.0"
OID2 = "1.3.6.1.2.1.1.6.0"
host = "127.0.0.1"
a, b, c = [
    _LoopbackV2cResponder({OID: label, OID2: label + b"2"}) for label in (b"A", b"B", b"C")
]


def target(server, oid=OID, community="public"):
    return (host, server.port, community, oid)


def poller():
    return snmp.SharedPoller(timeout=1.0, retries=0, bind_addr="127.0.0.1:0", max_concurrency=16)


def check():
    # A concurrent same-key batch through the production path. One real winning registration
    # must survive; this is contention exposure, not proof every scheduler interleaving ran.
    race = poller()
    try:
        oids = [OID, OID2, OID2, OID] * 2
        assert race.poll_v2c([target(a, oid) for oid in oids]) == [
            (oid, b"A" if oid == OID else b"A2") for oid in oids
        ]
        assert race._c35_state() == (1, 1, 0)
    finally:
        race.close()
    assert race._c35_state() == (0, 0, 0)

    # The two community strings are distinct real keys even on the identical peer.
    # Wrong community must not reuse a previously successful session.
    comm = poller()
    try:
        assert comm.poll_v2c([target(a)]) == [(OID, b"A")]
        with pytest.raises(TimeoutError):
            comm.poll_v2c([target(a, community="not-public")])
        assert comm._c35_state() == (2, 2, 0)
        assert comm.poll_v2c([target(a)]) == [(OID, b"A")]
        assert comm._c35_state() == (2, 2, 0)
    finally:
        comm.close()
    assert comm._c35_state() == (0, 0, 0)

    p = poller()
    try:
        assert p.poll_v2c([target(a)]) == [(OID, b"A")]
        assert p._c35_state() == (1, 1, 0)
        seeded = p._c35_fill_to_cap(spare=1)
        assert seeded == 4094 and p._c35_state() == (4095, 1, 0)
        # Last real vacancy is retained. A and B differ only by port.
        assert p.poll_v2c([target(b)]) == [(OID, b"B")]
        assert p._c35_state() == (4096, 2, 0)
        # A and B are hits; new C is over capacity and must close after success.
        assert p.poll_v2c([target(c), target(b), target(a), target(c)]) == [
            (OID, b"C"), (OID, b"B"), (OID, b"A"), (OID, b"C")
        ]
        assert p._c35_state() == (4096, 2, 0)
        # Keep port constant but change the community, exercise real timeout/ephemeral close.
        with pytest.raises(TimeoutError):
            p.poll_v2c([target(c, community="not-public")])
        assert p._c35_state() == (4096, 2, 0)
        with pytest.raises(ValueError):
            p.poll_v2c([target(c, "not-an-oid")])
        assert p._c35_state() == (4096, 2, 0)
        assert p.poll_v2c([target(a), target(b)]) == [(OID, b"A"), (OID, b"B")]
    finally:
        # Never close thousands of aliases to the one real manager.
        removed = p._c35_remove_fill()
        p.close()
    assert removed == 4094 and p._c35_state() == (0, 0, 0)
    print(json.dumps({"ok": True, "cache_cap": 4096, "synthetic_aliases": 4094,
                      "real_cached_at_cap": 2, "ephemeral_success_and_error_drained": True,
                      "post_close": [0, 0, 0]}))


if __name__ == "__main__":
    for s in (a, b, c):
        s.start()
    try:
        check()
    finally:
        for s in (a, b, c):
            s.close()
