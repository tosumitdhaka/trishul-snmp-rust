"""Install the previously calibrated standalone meter only in a detached benchmark worktree."""
import pathlib
import sys

crate, wrapper = map(pathlib.Path, sys.argv[1:])
source = crate / "src" / "lib.rs"
binding = source.with_name("binding.rs")
original = source.read_text()
assert crate.name == "trishul-snmp-py" and not source.is_symlink() and not binding.exists()
assert original.count("#![forbid(unsafe_code)]") == 1 and "crate::" not in original
assert original.count("#[pymodule]\nfn trishul_snmp_rust(") == 1
assert "mod binding;" in wrapper.read_text()
source.rename(binding)
source.write_text(wrapper.read_text())
