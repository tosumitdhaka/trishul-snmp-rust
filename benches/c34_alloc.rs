use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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


#[path = "support/c34_workload.rs"]
mod workload;

fn start() {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    ALLOCATION_BYTES.store(0, Ordering::Relaxed);
    REALLOCATIONS.store(0, Ordering::Relaxed);
    REALLOCATION_BYTES.store(0, Ordering::Relaxed);
    MEASURING.store(true, Ordering::SeqCst);
}

fn stop() -> [usize; 4] {
    MEASURING.store(false, Ordering::SeqCst);
    [
        ALLOCATIONS.load(Ordering::Relaxed),
        ALLOCATION_BYTES.load(Ordering::Relaxed),
        REALLOCATIONS.load(Ordering::Relaxed),
        REALLOCATION_BYTES.load(Ordering::Relaxed),
    ]
}

fn main() {
    start();
    assert_eq!(stop(), [0; 4]);
    start();
    let v = std::hint::black_box(vec![0u8; 1024]);
    std::hint::black_box(&v);
    let calibration = stop();
    assert_eq!(calibration, [1, 1024, 0, 0]);
    drop(v);
    workload::run(start, stop);
}
