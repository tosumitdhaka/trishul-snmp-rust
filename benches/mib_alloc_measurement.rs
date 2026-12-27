//! Temporary standalone Stage B allocation measurement, never used by Criterion.
//! This is a separate benchmark executable; the production allocator is unchanged.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[path = "support/mib_fixture.rs"]
mod mib_fixture;

use mib_fixture::{assert_case, build_synthetic_5k_bundle, lookup_cases};

static MEASURING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOCATION_BYTES: AtomicUsize = AtomicUsize::new(0);
static REALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static REALLOCATION_BYTES: AtomicUsize = AtomicUsize::new(0);

struct CountingAllocator;

// SAFETY: all operations forward the same pointer/layout/size directly to System.
// Only successful requests are observed; atomic counters do not allocate or unwind.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's GlobalAlloc contract is forwarded unchanged.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && MEASURING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            ALLOCATION_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's GlobalAlloc contract is forwarded unchanged.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() && MEASURING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            ALLOCATION_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's GlobalAlloc contract is forwarded unchanged.
        let result = unsafe { System.realloc(ptr, layout, new_size) };
        if !result.is_null() && MEASURING.load(Ordering::Relaxed) {
            REALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            REALLOCATION_BYTES.fetch_add(new_size, Ordering::Relaxed);
        }
        result
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's GlobalAlloc contract is forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn measure(f: impl FnOnce()) -> [usize; 4] {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    ALLOCATION_BYTES.store(0, Ordering::Relaxed);
    REALLOCATIONS.store(0, Ordering::Relaxed);
    REALLOCATION_BYTES.store(0, Ordering::Relaxed);
    MEASURING.store(true, Ordering::Relaxed);
    f();
    MEASURING.store(false, Ordering::Relaxed);
    [
        ALLOCATIONS.load(Ordering::Relaxed),
        ALLOCATION_BYTES.load(Ordering::Relaxed),
        REALLOCATIONS.load(Ordering::Relaxed),
        REALLOCATION_BYTES.load(Ordering::Relaxed),
    ]
}

fn print_row(name: &str, reps: usize, counts: [usize; 4]) {
    let [allocs, bytes, reallocs, realloc_bytes] = counts;
    println!("{name},{reps},{allocs},{bytes},{reallocs},{realloc_bytes}");
}

fn main() {
    const REPS: usize = 1_000;
    let (bundle, path) = build_synthetic_5k_bundle();
    let cases = lookup_cases();
    for case in &cases {
        assert_case(&bundle, case);
    }

    println!("case,reps,allocations,allocated_bytes,reallocations,reallocated_requested_bytes");
    let empty = measure(|| {
        for _ in 0..REPS {
            black_box(&cases[0].oid);
        }
    });
    assert_eq!(empty, [0; 4]);
    print_row("empty", REPS, empty);

    let calibration = measure(|| {
        let bytes = black_box(vec![0u8; 1024]);
        black_box(bytes.as_slice());
        drop(bytes);
    });
    assert!(calibration[0] >= 1 && calibration[1] >= 1024);
    print_row("calibration", 1, calibration);

    for case in &cases {
        let counts = measure(|| {
            for _ in 0..REPS {
                drop(black_box(bundle.lookup(black_box(&case.oid))));
            }
        });
        print_row(&case.name, REPS, counts);
    }
    std::fs::remove_file(path).unwrap();
}
