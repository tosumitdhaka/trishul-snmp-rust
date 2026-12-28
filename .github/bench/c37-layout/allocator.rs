use std::alloc::{GlobalAlloc,Layout,System};
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering::Relaxed};
pub struct Counter;
pub static ON:AtomicBool=AtomicBool::new(false);
static CALLS:AtomicU64=AtomicU64::new(0);static BYTES:AtomicU64=AtomicU64::new(0);
static REALLOC:AtomicU64=AtomicU64::new(0);static RBYTES:AtomicU64=AtomicU64::new(0);
unsafe impl GlobalAlloc for Counter {
 unsafe fn alloc(&self,l:Layout)->*mut u8 {if ON.load(Relaxed){CALLS.fetch_add(1,Relaxed);BYTES.fetch_add(l.size() as u64,Relaxed);}unsafe{System.alloc(l)}}
 unsafe fn alloc_zeroed(&self,l:Layout)->*mut u8 {if ON.load(Relaxed){CALLS.fetch_add(1,Relaxed);BYTES.fetch_add(l.size() as u64,Relaxed);}unsafe{System.alloc_zeroed(l)}}
 unsafe fn realloc(&self,p:*mut u8,l:Layout,n:usize)->*mut u8 {if ON.load(Relaxed){REALLOC.fetch_add(1,Relaxed);RBYTES.fetch_add(n as u64,Relaxed);}unsafe{System.realloc(p,l,n)}}
 unsafe fn dealloc(&self,p:*mut u8,l:Layout){unsafe{System.dealloc(p,l)}}
}
#[global_allocator] pub static GLOBAL:Counter=Counter;
pub fn measure(mut f:impl FnMut())->[u64;4]{
 for a in [&CALLS,&BYTES,&REALLOC,&RBYTES]{a.store(0,Relaxed);}
 ON.store(true,Relaxed);f();ON.store(false,Relaxed);
 [CALLS.load(Relaxed),BYTES.load(Relaxed),REALLOC.load(Relaxed),RBYTES.load(Relaxed)]
}
pub fn calibrate(){assert_eq!(measure(||{}),[0;4]);assert_eq!(measure(||{drop(std::hint::black_box(Vec::<u8>::with_capacity(std::hint::black_box(91))));}),[1,91,0,0]);}
