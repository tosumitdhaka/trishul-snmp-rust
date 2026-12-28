"""Verify the on-disk distribution and the imported module from the clean venv."""
import importlib.machinery
import json
import sys
import sysconfig
import zipfile
from email.parser import Parser
from importlib import metadata
from pathlib import Path

import trishul_snmp_rust as snmp

wheel, expected = Path(sys.argv[1]), sys.argv[2]
with zipfile.ZipFile(wheel) as archive:
    wheel_info, = (name for name in archive.namelist() if name.endswith(".dist-info/WHEEL"))
    dist_info, = (name for name in archive.namelist() if name.endswith(".dist-info/METADATA"))
    tags = Parser().parsestr(archive.read(wheel_info).decode()).get_all("Tag")
    assert tags and all(tag.startswith("cp310-abi3-") and "linux" in tag for tag in tags), tags
    fields = Parser().parsestr(archive.read(dist_info).decode())
    assert fields["Name"] == "trishul-snmp-rust"
    assert fields["Version"] == expected
    assert fields["Requires-Python"] == ">=3.10"
assert wheel.name.startswith(f"trishul_snmp_rust-{expected}-cp310-abi3-")
dist = metadata.distribution("trishul-snmp-rust")
assert dist.version == snmp.__version__ == expected
site = Path(sysconfig.get_path("platlib")).resolve()
assert Path(snmp.__file__).resolve().is_relative_to(site)
extensions = [
    Path(mod.__file__).resolve()
    for name, mod in sys.modules.copy().items()
    if (name == "trishul_snmp_rust" or name.startswith("trishul_snmp_rust."))
    and getattr(mod, "__file__", None)
    and any(mod.__file__.endswith(suffix) for suffix in importlib.machinery.EXTENSION_SUFFIXES)
]
assert extensions and all(path.is_relative_to(site) for path in extensions)
direct = json.loads(dist.read_text("direct_url.json") or "{}")
assert not direct.get("dir_info", {}).get("editable")
oid = "1.3.6.1.2.1.1.1.0"
assert snmp.format_oid(snmp.parse_oid(oid)) == oid
decoded = snmp.decode_v2c(snmp.encode_v2c_get(b"fixture", 42, [oid]))
assert (decoded["request_id"], decoded["varbinds"]) == (42, [(oid, None)])
print(f"installed non-editable {wheel.name}; {sys.version.split()[0]}; native module in venv")
