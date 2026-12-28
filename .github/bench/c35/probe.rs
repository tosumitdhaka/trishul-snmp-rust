// Measurement-only crate root; the module with production bindings retains forbid(unsafe_code).
mod binding;

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::{black_box, spin_loop};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Meter;
#[global_allocator]
static METER: Meter = Meter;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static LOCK: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static REALLOCS: AtomicUsize = AtomicUsize::new(0);
static REALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

fn with_lock<R>(f: impl FnOnce() -> R) -> R {
    // Only infallible, nonallocating atomic operations inside the critical section.
    while LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        spin_loop();
    }
    let out = f();
    LOCK.store(false, Ordering::Release);
    out
}

fn record(calls: &AtomicUsize, bytes: &AtomicUsize, n: usize) {
    if ACTIVE.load(Ordering::Acquire) {
        with_lock(|| {
            if ACTIVE.load(Ordering::Relaxed) {
                calls.fetch_add(1, Ordering::Relaxed);
                bytes.fetch_add(n, Ordering::Relaxed);
            }
        });
    }
}

// SAFETY: allocation operations are delegated verbatim to System. Accounting
// uses no allocation, application locks, panic paths, I/O, or pointer inspection.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() { record(&CALLS, &BYTES, layout.size()); }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() { record(&CALLS, &BYTES, layout.size()); }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout); }
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let out = unsafe { System.realloc(p, layout, new_size) };
        if !out.is_null() { record(&REALLOCS, &REALLOC_BYTES, new_size); }
        out
    }
}

// Single controlling thread; disjoint measurement windows only.
#[unsafe(no_mangle)]
pub extern "C" fn c35_start() {
    with_lock(|| {
        CALLS.store(0, Ordering::Relaxed);
        BYTES.store(0, Ordering::Relaxed);
        REALLOCS.store(0, Ordering::Relaxed);
        REALLOC_BYTES.store(0, Ordering::Relaxed);
        ACTIVE.store(true, Ordering::Release);
    });
}

fn stop() -> [usize; 4] {
    with_lock(|| {
        ACTIVE.store(false, Ordering::Release);
        [
            CALLS.load(Ordering::Relaxed), BYTES.load(Ordering::Relaxed),
            REALLOCS.load(Ordering::Relaxed), REALLOC_BYTES.load(Ordering::Relaxed),
        ]
    })
}

/// # Safety
/// out must point to four aligned writable usize slots or be null.
/// The call disables counting even when out is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn c35_stop(out: *mut usize) {
    let counts = stop();
    if !out.is_null() {
        unsafe { ptr::copy_nonoverlapping(counts.as_ptr(), out, counts.len()); }
    }
}

// Invoke once after import, before constructing any runtime, threads or responder.
#[unsafe(no_mangle)]
pub extern "C" fn c35_calibrate() -> i32 {
    c35_start();
    if stop() != [0, 0, 0, 0] { return 0; }
    c35_start();
    let buf = Vec::<u8>::with_capacity(black_box(1024usize));
    black_box(&buf);
    black_box(buf.as_ptr());
    let observed = stop();
    drop(buf);
    i32::from(observed == [1, 1024, 0, 0])
}
