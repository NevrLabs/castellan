//! The untrusted-guest boundary, measured rather than asserted: a peer claims a 4 GiB frame and
//! the reading side must refuse it without allocating anything near that size.
//!
//! This lives in its own test binary because it installs a counting global allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use castellan_guest::client::Client;
use castellan_guest::proto::{self, ErrorMsg, ExecReq, ProtoError, QuiesceAction};
use castellan_guest::server::{GuestHooks, Policy, Refusal};

/// Any single allocation larger than this during the armed window fails the test.
const BOUND: usize = 64 * 1024;
/// More than MAX_FRAME (1 MiB) by four orders of magnitude.
const CLAIM: u32 = 0xFFFF_FF00;

static ARMED: AtomicBool = AtomicBool::new(false);
static MAX: AtomicUsize = AtomicUsize::new(0);

struct Watch;

unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ARMED.load(Ordering::Relaxed) {
            MAX.fetch_max(l.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, l: Layout) {
        unsafe { System.dealloc(ptr, l) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, l: Layout, new: usize) -> *mut u8 {
        if ARMED.load(Ordering::Relaxed) {
            MAX.fetch_max(new, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, l, new) }
    }
}

#[global_allocator]
static ALLOC: Watch = Watch;

fn arm() {
    MAX.store(0, Ordering::Relaxed);
    ARMED.store(true, Ordering::Relaxed);
}

fn disarm() -> usize {
    ARMED.store(false, Ordering::Relaxed);
    MAX.load(Ordering::Relaxed)
}

struct Hooks;

impl GuestHooks for Hooks {
    fn reset_identity(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn quiesce(&self, _: QuiesceAction) -> Result<(), Refusal> {
        Ok(())
    }
}

#[test]
fn a_hostile_length_field_never_drives_an_allocation() {
    // Direction one: a hostile node claims a 4 GiB frame; the guest refuses it.
    {
        let (mut near, far) = UnixStream::pair().unwrap();
        let srv = thread::spawn(move || {
            let mut far = far;
            let _ = castellan_guest::serve(&mut far, &Hooks, &Policy::default());
        });
        arm();
        near.write_all(&CLAIM.to_be_bytes()).unwrap();
        let f = proto::read_frame(&mut near, proto::MAX_FRAME).unwrap();
        let err = ErrorMsg::decode(&f.payload).unwrap();
        let max = disarm();
        assert_eq!(err.code, proto::code::OVERSIZE, "{}", err.message);
        assert!(max <= BOUND, "guest allocated {max} bytes for the claim");
        srv.join().unwrap();
    }

    // Direction two: a hostile guest claims a 4 GiB response; the node refuses it.
    {
        let (near, far) = UnixStream::pair().unwrap();
        let evil = thread::spawn(move || {
            let mut far = far;
            far.write_all(&CLAIM.to_be_bytes()).unwrap();
            // Keep the connection open: the client must refuse on the header, not on EOF.
            thread::sleep(Duration::from_millis(200));
        });
        let mut c = Client::new(near);
        arm();
        let err = c
            .exec(&ExecReq {
                argv: vec!["/bin/true".into()],
                ..Default::default()
            })
            .unwrap_err();
        let max = disarm();
        assert!(
            matches!(err, ProtoError::Oversize { .. }),
            "node accepted a hostile header: {err}"
        );
        assert!(max <= BOUND, "node allocated {max} bytes for the claim");
        evil.join().unwrap();
    }
}
