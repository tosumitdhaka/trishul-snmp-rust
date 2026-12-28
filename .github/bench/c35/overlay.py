"""Overlay a DISPOSABLE binding crate for the paired C35 probe, never the shipping source."""
import argparse
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("copied_binding_crate", type=Path)
    parser.add_argument("wrapper_rs", type=Path)
    args = parser.parse_args()
    crate = args.copied_binding_crate.resolve(strict=True)
    wrapper = args.wrapper_rs.resolve(strict=True).read_text(encoding="utf-8")
    original = crate / "src" / "lib.rs"
    assert crate.name == "trishul-snmp-py" and not original.is_symlink()
    assert (crate / "Cargo.toml").is_file() and "mod binding;" in wrapper
    binding = original.with_name("binding.rs")
    if binding.exists():
        raise SystemExit("refusing to overlay a copied binding twice")
    source = original.read_text(encoding="utf-8")
    marker = "    /// Stops the shared UDP receive pump task and releases cached sessions and the socket.\n"
    assert source.count(marker) == 1 and source.count("#![forbid(unsafe_code)]") == 1
    assert source.count("#[pymodule]\nfn trishul_snmp_rust(") == 1
    assert "crate::" not in source and source.count("impl SharedPoller {") == 1
    assert "const MAX_CACHED_POLLER_SESSIONS: usize = 4096;" in source
    assert "fn _c35_" not in source
    methods = '''    // C35 measurement only; no credentials are returned, and no synthetic key is polled.
    fn _c35_state(&self) -> (usize, usize, u64) {
        let n = self.sessions.read().unwrap_or_else(std::sync::PoisonError::into_inner).len();
        (n, self.shared.active_target_count(), self.shared.dropped_datagrams())
    }

    #[pyo3(signature = (spare=0))]
    fn _c35_fill_to_cap(&self, spare: usize) -> PyResult<usize> {
        let mut guard = self.sessions.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if spare > 1 || guard.len() != 1 || guard.keys().any(|k| k.0 == "c35-synthetic.invalid") {
            return Err(PyValueError::new_err("requires one real cached manager and spare=0 or 1"));
        }
        let mgr = Arc::clone(guard.values().next().expect("validated exactly one entry"));
        let aliases = MAX_CACHED_POLLER_SESSIONS - 1 - spare;
        for n in 0..aliases {
            let port = u16::try_from(n).expect("4096 bound verified by probe installer");
            guard.insert(("c35-synthetic.invalid".to_owned(), port, "c35-probe-only".to_owned()), Arc::clone(&mgr));
        }
        Ok(aliases)
    }

    fn _c35_remove_fill(&self) -> usize {
        let mut guard = self.sessions.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|key, _| !(key.0 == "c35-synthetic.invalid" && key.2 == "c35-probe-only"));
        before - guard.len()
    }

'''
    # Preserve the inner module's documentation, unsafe-code prohibition and
    # PyO3 module initializer, not just the production method being measured.
    with binding.open("x", encoding="utf-8") as f:
        f.write(source.replace(marker, methods + marker))
    original.write_text(wrapper, encoding="utf-8")


if __name__ == "__main__":
    main()
