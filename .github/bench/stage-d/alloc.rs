// Counts Rust allocation/reallocation requests and requested sizes, not live heap bytes.
// Separate executable solely for the allocation pass; never linked into production or timing.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
static CALLS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
struct Count;
#[global_allocator]
static ALLOC: Count = Count;
pub const ENABLED: bool = true;
fn tick(n: usize) { CALLS.fetch_add(1, Relaxed); BYTES.fetch_add(n as u64, Relaxed); }
// SAFETY: all operations delegate with the exact pointer/layout/size to System.
// Counters perform only nonallocating atomic operations.
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self,l: Layout)->*mut u8 { let p=unsafe { System.alloc(l) }; if !p.is_null() { tick(l.size()); } p }
    unsafe fn alloc_zeroed(&self,l: Layout)->*mut u8 { let p=unsafe { System.alloc_zeroed(l) }; if !p.is_null() { tick(l.size()); } p }
    unsafe fn dealloc(&self,p:*mut u8,l:Layout) { unsafe { System.dealloc(p,l) } }
    unsafe fn realloc(&self,p:*mut u8,l:Layout,n:usize)->*mut u8 { let q=unsafe { System.realloc(p,l,n) }; if !q.is_null() { tick(n); } q }
}
pub fn read() -> (u64,u64) { (CALLS.load(Relaxed), BYTES.load(Relaxed)) }
pub fn calibrate() {
    let before=read();
    let v=std::hint::black_box(Vec::<u8>::with_capacity(std::hint::black_box(257)));
    let after=read();
    assert_eq!((after.0-before.0,after.1-before.1),(1,257));
    drop(v);
}
