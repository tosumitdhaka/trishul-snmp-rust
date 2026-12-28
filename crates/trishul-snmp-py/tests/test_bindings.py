"""End-to-end tests for the trishul_snmp_rust PyO3 bindings."""

from __future__ import annotations

from importlib.metadata import version
import socket
import threading
from typing import Any

import pytest

import trishul_snmp_rust as snmp


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    chunks = []
    while n > 0:
        chunks.append(n & 0xFF)
        n >>= 8
    chunks.reverse()
    return bytes([0x80 | len(chunks), *chunks])


def _ber_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(body)) + body


def _ber_int(value: int, tag: int = 0x02) -> bytes:
    if value == 0:
        raw = b"\x00"
    else:
        length = (value.bit_length() + 8) // 8
        raw = value.to_bytes(length, "big", signed=True)
        while len(raw) > 1 and (
            (raw[0] == 0x00 and not (raw[1] & 0x80))
            or (raw[0] == 0xFF and (raw[1] & 0x80))
        ):
            raw = raw[1:]
    return _ber_tlv(tag, raw)


def _ber_oid(oid: str) -> bytes:
    arcs = snmp.parse_oid(oid)
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out.append(0)
            continue
        enc = []
        while arc > 0:
            enc.append(arc & 0x7F)
            arc >>= 7
        enc.reverse()
        for b in enc[:-1]:
            out.append(0x80 | b)
        out.append(enc[-1])
    return _ber_tlv(0x06, bytes(out))


def _ber_value(val: Any) -> bytes:
    if val is None:
        return _ber_tlv(0x05, b"")
    if val == "__NO_SUCH_OBJECT__":
        return _ber_tlv(0x80, b"")
    if val == "__NO_SUCH_INSTANCE__":
        return _ber_tlv(0x81, b"")
    if val == "__END_OF_MIB__":
        return _ber_tlv(0x82, b"")
    if isinstance(val, bytes):
        return _ber_tlv(0x04, val)
    if isinstance(val, int):
        return _ber_int(val, 0x02)
    raise TypeError(f"unsupported test value: {val!r}")


def _encode_v2c_response(
    community: bytes,
    request_id: int,
    varbinds: list[tuple[str, Any]],
    error_status: int = 0,
    error_index: int = 0,
) -> bytes:
    vb_bytes = b"".join(
        _ber_tlv(0x30, _ber_oid(oid) + _ber_value(val)) for oid, val in varbinds
    )
    pdu_body = (
        _ber_int(request_id)
        + _ber_int(error_status)
        + _ber_int(error_index)
        + _ber_tlv(0x30, vb_bytes)
    )
    msg_body = (
        _ber_int(1)  # SNMPv2c
        + _ber_tlv(0x04, community)
        + _ber_tlv(0xA2, pdu_body)
    )
    return _ber_tlv(0x30, msg_body)


class _LoopbackV2cResponder:
    """Minimal in-process SNMPv2c responder supporting GET, GETNEXT, and GETBULK."""

    def __init__(
        self, mib: dict[str, Any], community: bytes = b"public", *, batch_reply: str = "ok"
    ) -> None:
        self._community = community
        self._batch_reply = batch_reply
        self.get_requests: list[tuple[str, ...]] = []
        self._sorted_oids = sorted(
            ((tuple(snmp.parse_oid(k)), k, v) for k, v in mib.items()),
            key=lambda item: item[0],
        )
        self._exact = {k: v for _, k, v in self._sorted_oids}
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.05)
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()

    def _next_after(self, oid_str: str) -> tuple[str, Any]:
        key = tuple(snmp.parse_oid(oid_str))
        for arcs, name, val in self._sorted_oids:
            if arcs > key:
                return (name, val)
        return (oid_str, "__END_OF_MIB__")

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            req = snmp.decode_v2c(data)
            if req["community"] != self._community:
                continue
            pdu_type = req["pdu_type"]
            req_id = req["request_id"]
            req_vbs = req["varbinds"]
            resp_vbs: list[tuple[str, Any]] = []

            error_status = error_index = 0
            if pdu_type == "get":
                self.get_requests.append(tuple(oid for oid, _ in req_vbs))
                if len(req_vbs) > 1:
                    if self._batch_reply == "genErr":
                        error_status, error_index = 5, 1
                    elif self._batch_reply == "short":
                        req_vbs = req_vbs[:-1]
                for oid_str, _ in req_vbs:
                    resp_vbs.append((oid_str, self._exact.get(oid_str, None)))
            elif pdu_type == "get_next":
                for oid_str, _ in req_vbs:
                    resp_vbs.append(self._next_after(oid_str))
            elif pdu_type == "get_bulk":
                max_rep = max(1, int(req["error_index"]))
                cur = req_vbs[0][0]
                for _ in range(max_rep):
                    nxt_oid, nxt_val = self._next_after(cur)
                    resp_vbs.append((nxt_oid, nxt_val))
                    if nxt_val == "__END_OF_MIB__":
                        break
                    cur = nxt_oid
            else:
                continue

            packet = _encode_v2c_response(
                self._community, req_id, resp_vbs, error_status, error_index
            )
            self._sock.sendto(packet, addr)


@pytest.fixture()
def v2c_responder():
    mib: dict[str, Any] = {
        "1.3.6.1.2.1.1.1.0": b"trishul-pyo3-test-agent",
        "1.3.6.1.2.1.1.3.0": 123456,
        "1.3.6.1.2.1.1.5.0": b"router-01",
    }
    for i in range(1, 11):
        mib[f"1.3.6.1.4.1.99999.1.{i}"] = f"row-{i}".encode()
    mib["1.3.6.1.4.1.99999.2.1"] = 999
    responder = _LoopbackV2cResponder(mib)
    responder.start()
    try:
        yield responder
    finally:
        responder.close()


def test_version_and_oid_helpers() -> None:
    assert snmp.__version__ == version("trishul-snmp-rust")
    arcs = snmp.parse_oid("1.3.6.1.2.1.1.1.0")
    assert arcs == [1, 3, 6, 1, 2, 1, 1, 1, 0]
    assert snmp.format_oid(arcs) == "1.3.6.1.2.1.1.1.0"
    assert snmp.parse_oid(".1.3.6.1.2.1.1.1.0") == arcs

    with pytest.raises(ValueError):
        snmp.parse_oid("not-an-oid")
    with pytest.raises(ValueError):
        snmp.format_oid([1])


def test_encode_and_decode_v2c() -> None:
    wire = snmp.encode_v2c_get(
        b"public", 42, ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"]
    )
    assert isinstance(wire, bytes)
    decoded = snmp.decode_v2c(wire)
    assert decoded["version"] == "v2c"
    assert decoded["community"] == b"public"
    assert decoded["pdu_type"] == "get"
    assert decoded["request_id"] == 42
    assert decoded["error_status"] == 0
    assert decoded["error_index"] == 0
    assert decoded["varbinds"] == [
        ("1.3.6.1.2.1.1.1.0", None),
        ("1.3.6.1.2.1.1.3.0", None),
    ]

    with pytest.raises(ValueError):
        snmp.encode_v2c_get(b"public", 1, [])
    with pytest.raises(RuntimeError):
        snmp.decode_v2c(b"\x30\x02\xff")


def test_v3_client_validation() -> None:
    with pytest.raises(ValueError):
        snmp.V3Client("127.0.0.1", port=161, username="")
    with pytest.raises(ValueError):
        snmp.V3Client("127.0.0.1", port=161, username="u", auth_protocol="bogus")
    with pytest.raises(ValueError):
        snmp.V3Client("127.0.0.1", port=161, username="u", priv_protocol="aes128", priv_key="secret123")


def test_v2c_client_get_get_many_walk_bulkwalk(v2c_responder: _LoopbackV2cResponder) -> None:
    client = snmp.V2cClient(
        "127.0.0.1",
        port=v2c_responder.port,
        community="public",
        timeout=1.0,
        retries=1,
    )

    oid, val = client.get("1.3.6.1.2.1.1.1.0")
    assert oid == "1.3.6.1.2.1.1.1.0"
    assert val == b"trishul-pyo3-test-agent"

    many = client.get_many(
        ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"]
    )
    assert many == [
        ("1.3.6.1.2.1.1.1.0", b"trishul-pyo3-test-agent"),
        ("1.3.6.1.2.1.1.3.0", 123456),
        ("1.3.6.1.2.1.1.5.0", b"router-01"),
    ]

    walked = client.walk("1.3.6.1.4.1.99999.1")
    assert len(walked) == 10
    assert walked[0] == ("1.3.6.1.4.1.99999.1.1", b"row-1")
    assert walked[-1] == ("1.3.6.1.4.1.99999.1.10", b"row-10")

    bulked = client.bulkwalk("1.3.6.1.4.1.99999.1", max_repetitions=4)
    assert bulked == walked

    with pytest.raises(ValueError):
        client.bulkwalk("1.3.6.1.4.1.99999.1", max_repetitions=0)


def test_get_many_singleton_and_exception_values() -> None:
    a, b = "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"
    responder = _LoopbackV2cResponder({a: "__NO_SUCH_OBJECT__", b: None})
    responder.start()
    try:
        with snmp.V2cClient("127.0.0.1", port=responder.port, retries=0) as client:
            assert client.get_many([a]) == [(a, snmp.NoSuchObject())]
            assert client.get_many([b, a]) == [(b, None), (a, snmp.NoSuchObject())]
    finally:
        responder.close()
    assert responder.get_requests == [(a,), (b, a)]


def test_v2c_client_timeout() -> None:
    # Bind an idle UDP socket that never replies so we deterministically hit TimeoutError.
    blackhole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blackhole.bind(("127.0.0.1", 0))
    port = blackhole.getsockname()[1]
    try:
        client = snmp.V2cClient(
            "127.0.0.1", port=port, community="public", timeout=0.05, retries=0
        )
        with pytest.raises(TimeoutError):
            client.get("1.3.6.1.2.1.1.1.0")
    finally:
        blackhole.close()


def _queued_gets(sock: socket.socket) -> list[tuple[str, ...]]:
    """Drain the silent loopback socket after the client has completed; no sleeps."""
    sock.setblocking(False)
    requests = []
    while True:
        try:
            data, _ = sock.recvfrom(65535)
        except BlockingIOError:
            return requests
        req = snmp.decode_v2c(data)
        assert req["pdu_type"] == "get"
        requests.append(tuple(oid for oid, _ in req["varbinds"]))


def test_get_many_timeout_sends_only_the_original_batch() -> None:
    oids = ("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        with snmp.V2cClient(
            "127.0.0.1", port=silent.getsockname()[1], timeout=0.1, retries=0
        ) as client:
            with pytest.raises(TimeoutError):
                client.get_many(list(oids))
        assert _queued_gets(silent) == [oids]


def test_get_many_invalid_input_sends_no_packets() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        with snmp.V2cClient(
            "127.0.0.1", port=silent.getsockname()[1], timeout=1.0, retries=0
        ) as client:
            with pytest.raises(ValueError):
                client.get_many(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0", "not-an-oid"])
        assert _queued_gets(silent) == []


@pytest.mark.parametrize("batch_reply", ["ok", "genErr", "short"])
def test_get_many_response_fallback_preserves_order_and_duplicates(batch_reply: str) -> None:
    a, b = "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"
    oids = (b, a, b)
    responder = _LoopbackV2cResponder({a: b"alpha", b: 42}, batch_reply=batch_reply)
    responder.start()
    try:
        with snmp.V2cClient(
            "127.0.0.1", port=responder.port, timeout=1.0, retries=0
        ) as client:
            assert client.get_many([]) == []
            assert client.get_many(list(oids)) == [(b, 42), (a, b"alpha"), (b, 42)]
    finally:
        responder.close()
    assert responder.get_requests[0] == oids
    # Concurrent singles can arrive in any order, but never lose/reorder results.
    singles = [(oid,) for oid in oids] if batch_reply != "ok" else []
    assert sorted(responder.get_requests[1:]) == sorted(singles)


def test_shared_poller_multi_target() -> None:
    r1 = _LoopbackV2cResponder({"1.3.6.1.2.1.1.5.0": b"agent-alpha"}, community=b"pub1")
    r2 = _LoopbackV2cResponder({"1.3.6.1.2.1.1.5.0": b"agent-beta"}, community=b"pub2")
    r1.start()
    r2.start()
    try:
        poller = snmp.SharedPoller(timeout=1.0, retries=1)
        results = poller.poll_v2c(
            [
                ("127.0.0.1", r1.port, "pub1", "1.3.6.1.2.1.1.5.0"),
                ("127.0.0.1", r2.port, "pub2", "1.3.6.1.2.1.1.5.0"),
            ]
        )
        assert results == [
            ("1.3.6.1.2.1.1.5.0", b"agent-alpha"),
            ("1.3.6.1.2.1.1.5.0", b"agent-beta"),
        ]
    finally:
        r1.close()
        r2.close()


def test_v023_hardening_sentinels_timeout_context_and_same_target() -> None:
    # H-3: extreme/NaN/negative timeouts raise ValueError instead of panicking.
    for bad_timeout in (1e20, float("inf"), float("nan"), -1.0, 0.0):
        with pytest.raises(ValueError):
            snmp.V2cClient("127.0.0.1", port=161, timeout=bad_timeout)
        with pytest.raises(ValueError):
            snmp.SharedPoller(timeout=bad_timeout)

    # M-4: NoSuchObject, NoSuchInstance, EndOfMibView are distinct sentinels (not None).
    mib = {
        "1.3.6.1.2.1.1.1.0": "__NO_SUCH_OBJECT__",
        "1.3.6.1.2.1.1.2.0": "__NO_SUCH_INSTANCE__",
        "1.3.6.1.2.1.1.3.0": "__END_OF_MIB__",
        "1.3.6.1.2.1.1.4.0": None,
        "1.3.6.1.2.1.1.5.0": b"alpha",
        "1.3.6.1.2.1.1.6.0": b"beta",
    }
    responder = _LoopbackV2cResponder(mib)
    responder.start()
    try:
        # L-4: context manager and close() on V2cClient.
        with snmp.V2cClient(
            "127.0.0.1", port=responder.port, community="public", timeout=1.0, retries=1
        ) as client:
            _, v_nso = client.get("1.3.6.1.2.1.1.1.0")
            _, v_nsi = client.get("1.3.6.1.2.1.1.2.0")
            _, v_eom = client.get("1.3.6.1.2.1.1.3.0")
            _, v_null = client.get("1.3.6.1.2.1.1.4.0")

            assert isinstance(v_nso, snmp.NoSuchObject)
            assert isinstance(v_nsi, snmp.NoSuchInstance)
            assert isinstance(v_eom, snmp.EndOfMibView)
            assert v_null is None
            assert v_nso is not None
            assert not bool(v_nso)
            assert not bool(v_nsi)
            assert not bool(v_eom)
            assert v_nso == snmp.NoSuchObject()
            assert v_nso != snmp.NoSuchInstance()

        # H-2 & L-4: concurrent SharedPoller.poll_v2c targeting the same (host, port)
        # + context manager support.
        with snmp.SharedPoller(timeout=1.0, retries=1, max_concurrency=4) as poller:
            results = poller.poll_v2c(
                [
                    ("127.0.0.1", responder.port, "public", "1.3.6.1.2.1.1.5.0"),
                    ("127.0.0.1", responder.port, "public", "1.3.6.1.2.1.1.6.0"),
                ]
            )
            assert results == [
                ("1.3.6.1.2.1.1.5.0", b"alpha"),
                ("1.3.6.1.2.1.1.6.0", b"beta"),
            ]
    finally:
        responder.close()

def test_shared_poller_cache_identity_order_and_recovery() -> None:
    """Exercise the public binding on cold inserts, warm hits, and an isolated miss."""
    oid_a = "1.3.6.1.2.1.1.5.0"
    oid_b = "1.3.6.1.2.1.1.6.0"
    one = _LoopbackV2cResponder({oid_a: b"one-a", oid_b: b"one-b"}, b"fixture")
    two = _LoopbackV2cResponder({oid_a: b"two-a", oid_b: b"two-b"}, b"fixture")
    one.start()
    two.start()
    try:
        a = ("127.0.0.1", one.port, "fixture", oid_a)
        b = ("127.0.0.1", one.port, "fixture", oid_b)
        c = ("127.0.0.1", two.port, "fixture", oid_a)
        cold = [a, b] * 8 + [c]
        expected = [(oid_a, b"one-a"), (oid_b, b"one-b")] * 8 + [(oid_a, b"two-a")]
        with snmp.SharedPoller(
            bind_addr="127.0.0.1:0", timeout=1.0, retries=0, max_concurrency=8
        ) as poller:
            assert poller.poll_v2c(cold) == expected
            assert poller.poll_v2c(cold[::-1]) == expected[::-1]
            assert len(one.get_requests) == 32
            assert len(two.get_requests) == 2
            # A wrong community on that *same port* must never reuse the good session.
            with pytest.raises(TimeoutError):
                poller.poll_v2c([("127.0.0.1", one.port, "wrong-fixture", oid_a)])
            with pytest.raises(ValueError):
                poller.poll_v2c([("127.0.0.1", one.port, "fixture", "not-an-oid")])
            assert poller.poll_v2c([c, b, a]) == [
                (oid_a, b"two-a"), (oid_b, b"one-b"), (oid_a, b"one-a")
            ]
        poller.close()  # Context exit has already drained the cache.
    finally:
        one.close()
        two.close()
