#[path = "support/c34_workload.rs"]
mod workload;

fn main() {
    workload::run(|| {}, || [0; 4]);
}
