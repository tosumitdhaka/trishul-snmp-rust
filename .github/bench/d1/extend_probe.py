"""Apply identical fixture-only no-cache extension to the checksum-verified D0 probe in each detached arm."""
from pathlib import Path
import sys

wd = Path(sys.argv[1])
src = (wd / ".github/bench/stage-d/probe.rs").read_text()

def change(old,new,expected=1):
    global src
    assert src.count(old) == expected, old
    src = src.replace(old,new)

change("mod counter;", '#[path = "d0/counter.rs"] mod counter;')
change('let config = || V3Config::new', 'let config = || { let cfg = V3Config::new')
change('.with_engine_cache(Arc::clone(&engine_cache));', '; if panel == "connect-no-cache" { cfg } else { cfg.with_engine_cache(Arc::clone(&engine_cache)) } };')
change('"connect-cold" | "connect-hit"', '"connect-no-cache" | "connect-cold" | "connect-hit"', 2)
change('if panel == "connect-cold" { 2 }', 'if panel != "connect-hit" { 2 }')
change('let cached = engine_cache.get', 'if panel == "connect-no-cache" { assert!(engine_cache.is_empty()); continue; }\n        let cached = engine_cache.get')
(wd / 'examples/d0_probe.rs').write_text(src)
