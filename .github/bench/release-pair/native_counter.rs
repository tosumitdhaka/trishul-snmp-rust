const COUNTING: bool = true;
// Measurement-only standalone driver; not part of the library or release binary.
mod rb_count {
 use std::alloc::{GlobalAlloc,Layout,System};
 use std::sync::atomic::{AtomicU64,AtomicBool,Ordering};
 static ON:AtomicBool=AtomicBool::new(false);
 static CALLS:AtomicU64=AtomicU64::new(0); static BYTES:AtomicU64=AtomicU64::new(0);
 static REALLOCS:AtomicU64=AtomicU64::new(0); static REBYTES:AtomicU64=AtomicU64::new(0);
 struct Counting;
 #[global_allocator] static GLOBAL:Counting=Counting;
 unsafe impl GlobalAlloc for Counting {
     unsafe fn alloc(&self,l:Layout)->*mut u8{
        let p=unsafe{System.alloc(l)}; if !p.is_null() && ON.load(Ordering::Relaxed) {
          CALLS.fetch_add(1,Ordering::Relaxed); BYTES.fetch_add(l.size() as u64,Ordering::Relaxed); } p
     }
     unsafe fn alloc_zeroed(&self,l:Layout)->*mut u8{
        let p=unsafe{System.alloc_zeroed(l)}; if !p.is_null() && ON.load(Ordering::Relaxed) {
          CALLS.fetch_add(1,Ordering::Relaxed); BYTES.fetch_add(l.size() as u64,Ordering::Relaxed); } p
     }
     unsafe fn realloc(&self,p:*mut u8,l:Layout,n:usize)->*mut u8{
        let q=unsafe{System.realloc(p,l,n)}; if !q.is_null() && ON.load(Ordering::Relaxed) {
          REALLOCS.fetch_add(1,Ordering::Relaxed); REBYTES.fetch_add(n as u64,Ordering::Relaxed); } q
     }
     unsafe fn dealloc(&self,p:*mut u8,l:Layout){unsafe{System.dealloc(p,l)}}
 }
 pub fn begin(){ assert!(!ON.load(Ordering::SeqCst)); for x in [&CALLS,&BYTES,&REALLOCS,&REBYTES]{x.store(0,Ordering::SeqCst);} ON.store(true,Ordering::SeqCst); }
 pub fn end()->Option<[u64;4]>{assert!(ON.swap(false,Ordering::SeqCst)); Some([CALLS.load(Ordering::SeqCst),BYTES.load(Ordering::SeqCst),REALLOCS.load(Ordering::SeqCst),REBYTES.load(Ordering::SeqCst)])}
 pub fn calibrate(){begin();let v=vec![0x5au8;std::hint::black_box(257)];std::hint::black_box(&v);drop(v);assert_eq!(end(),Some([1,257,0,0]));}
}
