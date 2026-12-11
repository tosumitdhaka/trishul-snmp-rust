//! Thin binary entrypoint calling `trishul_snmp::cli::run()`.

fn main() {
    std::process::exit(trishul_snmp::cli::run());
}
