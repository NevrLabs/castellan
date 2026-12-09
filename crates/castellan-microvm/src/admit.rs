//! Admission for the adapter layer: one call per isolate at a time, and a hard global cap.
//!
//! A4a's trait bounds the *duration* of a call but nothing bounds how many run at once
//! (`BUILD-MAP` P7a). This is the library-side half: a per-isolate slot, so two calls can never
//! interleave on one isolate, and a global cap, so a burst of creates cannot stampede the node.
//! Saturation is **refused**, not queued: the caller holds a request deadline, and a request that
//! waits behind a full adapter is a request that will miss it anyway.
//!
//! What this does not do: it does not stop a call that is already running, and it holds no
//! reference to the backend. The thin adapter calls [`Admission::acquire`] at the top of every
//! trait method and drops the permit when the call returns.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use crate::Refusal;

/// The per-isolate + global limiter. One per node.
#[derive(Debug)]
pub struct Admission {
    cap: usize,
    held: AtomicUsize,
    busy: Mutex<HashSet<String>>,
}

/// One held slot. Dropping it releases the isolate and the global permit, in that order, even on
/// a panic in the call it guards.
#[derive(Debug)]
pub struct Permit<'a> {
    admission: &'a Admission,
    isolate: String,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.admission
            .busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.isolate);
        self.admission.held.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Admission {
    /// `cap` is the node's concurrent adapter calls. Zero is refused: it would refuse everything.
    pub fn new(cap: usize) -> Result<Self, Refusal> {
        if cap == 0 {
            return Err(Refusal::new(
                "admission cap is zero",
                "no call could ever run",
            ));
        }
        Ok(Admission {
            cap,
            held: AtomicUsize::new(0),
            busy: Mutex::new(HashSet::new()),
        })
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    pub fn in_flight(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }

    /// Take the isolate's slot and a global permit, or refuse. Never blocks.
    pub fn acquire(&self, isolate: &str) -> Result<Permit<'_>, Refusal> {
        let mut busy: MutexGuard<'_, HashSet<String>> =
            self.busy.lock().unwrap_or_else(|e| e.into_inner());
        if !busy.insert(isolate.to_string()) {
            return Err(Refusal::new(
                "isolate busy",
                format!("{isolate} already has a call in flight"),
            ));
        }
        drop(busy);

        let mut now = self.held.load(Ordering::Acquire);
        loop {
            if now >= self.cap {
                self.busy
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(isolate);
                return Err(Refusal::new(
                    "admission saturated",
                    format!("{} of {} calls in flight", now, self.cap),
                ));
            }
            match self
                .held
                .compare_exchange_weak(now, now + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(seen) => now = seen,
            }
        }

        Ok(Permit {
            admission: self,
            isolate: isolate.to_string(),
        })
    }
}
