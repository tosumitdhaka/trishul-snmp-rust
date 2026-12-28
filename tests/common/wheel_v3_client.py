"""Child of the ignored Rust integration test; only its loopback fixture is used."""
import sys
from importlib.metadata import version

import trishul_snmp_rust as snmp

port = int(sys.argv[1])
assert snmp.__version__ == version("trishul-snmp-rust") == sys.argv[2]
a = "1.3.6.1.2.1.1.1.0"
b = "1.3.6.1.2.1.1.3.0"
c = "1.3.6.1.2.1.1.5.0"

with snmp.V3Client(
    "127.0.0.1", port=port, username="simulator",
    auth_protocol="sha256", auth_key="authpassword12345", timeout=1.0, retries=0,
) as client:
    assert client.get(a) == (a, b"v3 agent")
    try:
        client.get_many([a, b, "not-an-oid"])
    except ValueError:
        pass
    else:
        raise AssertionError("invalid batch did not raise ValueError")
    try:
        client.get_many([a, b, c])
    except TimeoutError:
        pass
    else:
        raise AssertionError("silent batch did not raise TimeoutError")
    # Successful authenticated GET is a barrier, not a sleep or timeout estimate.
    assert client.get(b) == (b, 12345)
