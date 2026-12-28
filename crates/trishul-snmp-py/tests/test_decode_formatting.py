"""Public SNMPv2c response conversion: names and values must outlive reusable scratch."""
import pytest
import trishul_snmp_rust as snmp

from test_bindings import _ber_int, _ber_tlv


# Independently encoded fixture. The long name/value cross the 64-byte initial scratch.
_LONG_NAME = "1.3.6.1.4.1.59000." + ".".join(["123456", "234567"] * 5)
_LONG_VALUE = "1.3.6.1.2.1." + ".".join(["128", "16384", "4294967295"] * 4)
_SHORT_NAME = "1.3.6.1.2.1.1.1.0"


def _base128(n):
    out = [n & 127]
    n >>= 7
    while n:
        out.append(128 | (n & 127))
        n >>= 7
    return bytes(reversed(out))


def _oid_tlv(dotted):
    a, b, *tail = map(int, dotted.split("."))
    return _ber_tlv(0x06, b"".join(_base128(n) for n in [40 * a + b, *tail]))


def _values(panel):
    text = [
        (_oid_tlv(_LONG_VALUE), _LONG_VALUE),
        (_ber_tlv(0x40, bytes(4)), "0.0.0.0"),
        (_oid_tlv("1.3"), "1.3"),
        (_ber_tlv(0x40, bytes([255] * 4)), "255.255.255.255"),
        (_oid_tlv("1.3.128.16384"), "1.3.128.16384"),
        (_ber_tlv(0x40, bytes([192, 0, 2, 1])), "192.0.2.1"),
    ]
    nontext = [
        (_ber_tlv(0x04, b"\x00\xff\x80"), b"\x00\xff\x80"),
        (_ber_tlv(0x44, b"\xfe\x00\x81"), b"\xfe\x00\x81"),
        (_ber_int(-(2**31)), -(2**31)),
        (_ber_int(2**31 - 1), 2**31 - 1),
        (_ber_int(2**32 - 1, 0x41), 2**32 - 1),
        (_ber_int(128, 0x42), 128),
        (_ber_int(0, 0x43), 0),
        (_ber_int(2**63 - 1, 0x46), 2**63 - 1),
        (_ber_int(2**64 - 1, 0x46), 2**64 - 1),
        (_ber_tlv(0x05, b""), None),
        (_ber_tlv(0x80, b""), snmp.NoSuchObject()),
        (_ber_tlv(0x81, b""), snmp.NoSuchInstance()),
        (_ber_tlv(0x82, b""), snmp.EndOfMibView()),
    ]
    return {"text": text, "no-text": nontext, "mixed": text[:2] + nontext[:4] + text[2:] + nontext[4:]}[panel]


def _response(encoded_rows):
    body = _ber_int(37) + _ber_int(0) + _ber_int(0) + _ber_tlv(0x30, encoded_rows)
    return _ber_tlv(0x30, _ber_int(1) + _ber_tlv(0x04, b"fixture") + _ber_tlv(0xA2, body))


def fixture(panel, n, start=0):
    values = _values(panel)
    rows, expected = [], []
    for i in range(start, start + n):
        # Include repeated names with different values and long -> short transitions.
        name = _LONG_NAME if i % 11 == 0 else _SHORT_NAME
        wire_value, value = values[i % len(values)]
        rows.append(_ber_tlv(0x30, _oid_tlv(name) + wire_value))
        expected.append((name, value))
    return _response(b"".join(rows)), expected


def check(packet_result, expected):
    assert type(packet_result) is dict
    assert {k: v for k, v in packet_result.items() if k != "varbinds"} == {
        "version": "v2c", "community": b"fixture", "pdu_type": "response",
        "request_id": 37, "error_status": 0, "error_index": 0,
    }
    rows = packet_result["varbinds"]
    assert type(rows) is list and len(rows) == len(expected)
    for row, (name, value) in zip(rows, expected):
        assert type(row) is tuple and len(row) == 2
        assert type(row[0]) is str and row[0] == name
        converted = row[1]
        assert type(converted) is type(value) and converted == value
        if isinstance(value, (snmp.NoSuchObject, snmp.NoSuchInstance, snmp.EndOfMibView)):
            assert not converted and repr(converted) == type(value).__name__ + "()"


@pytest.mark.parametrize("n", [0, 1, 25, 100, 1000])
def test_mixed_response_strings_and_types_survive_subsequent_calls(n):
    assert min(len(_LONG_NAME), len(_LONG_VALUE)) > 64
    packet, expected = fixture("mixed", n)
    earlier = snmp.decode_v2c(packet)
    other, other_expected = fixture("text", 25, start=1)
    later = snmp.decode_v2c(other)
    check(later, other_expected)
    check(earlier, expected)


def test_each_wire_type_in_a_single_varbind():
    for start in range(len(_values("mixed"))):
        packet, expected = fixture("mixed", 1, start)
        check(snmp.decode_v2c(packet), expected)


@pytest.mark.parametrize(("tag", "over", "field"), [(0x41, 2**32, "Counter32"), (0x46, 2**64, "Counter64")])
def test_decode_rejects_out_of_range_counters(tag, over, field):
    packet = _response(_ber_tlv(0x30, _oid_tlv(_SHORT_NAME) + _ber_int(over, tag)))
    with pytest.raises((RuntimeError, ValueError), match=field):
        snmp.decode_v2c(packet)
