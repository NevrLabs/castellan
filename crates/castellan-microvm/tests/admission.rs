//! Admission: the per-isolate slot and the global cap, with a saturation check.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use castellan_microvm::admit::Admission;

#[test]
fn a_second_call_on_the_same_isolate_is_refused() {
    let a = Admission::new(8).unwrap();
    let _first = a.acquire("iso-1").unwrap();
    let err = a.acquire("iso-1").unwrap_err();
    assert_eq!(err.rule, "isolate busy");
    // Another isolate still has room.
    let _other = a.acquire("iso-2").unwrap();
    assert_eq!(a.in_flight(), 2);
}

#[test]
fn the_global_cap_is_hard() {
    let a = Admission::new(2).unwrap();
    let one = a.acquire("iso-1").unwrap();
    let two = a.acquire("iso-2").unwrap();
    assert_eq!(a.acquire("iso-3").unwrap_err().rule, "admission saturated");
    drop(two);
    let three = a.acquire("iso-3").unwrap();
    assert_eq!(a.in_flight(), 2);
    drop(one);
    assert_eq!(a.in_flight(), 1);
    drop(three);
    assert_eq!(a.in_flight(), 0);
}

#[test]
fn a_cap_of_zero_is_refused() {
    assert_eq!(Admission::new(0).unwrap_err().rule, "admission cap is zero");
}

/// The saturation check: eight callers arrive together against a cap of two, and the two that
/// got in hold their slot until every caller has tried. Exactly two are admitted and six are
/// refused. Without the cap all eight get in, so this cannot pass by accident.
#[test]
fn a_burst_of_callers_is_bounded_to_the_cap() {
    const CALLERS: usize = 8;
    const CAP: usize = 2;
    let admission = Arc::new(Admission::new(CAP).unwrap());
    let start = Arc::new(Barrier::new(CALLERS));
    let attempted = Arc::new(AtomicUsize::new(0));
    let running = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let admitted = Arc::new(AtomicUsize::new(0));
    let refused = Arc::new(AtomicUsize::new(0));

    let handles: Vec<_> = (0..CALLERS)
        .map(|i| {
            let admission = Arc::clone(&admission);
            let (start, attempted, running) = (
                Arc::clone(&start),
                Arc::clone(&attempted),
                Arc::clone(&running),
            );
            let (peak, admitted, refused) = (
                Arc::clone(&peak),
                Arc::clone(&admitted),
                Arc::clone(&refused),
            );
            thread::spawn(move || {
                start.wait();
                match admission.acquire(&format!("iso-{i}")) {
                    Ok(permit) => {
                        admitted.fetch_add(1, Ordering::SeqCst);
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        attempted.fetch_add(1, Ordering::SeqCst);
                        // Hold the slot until the whole burst has been decided, so a caller that
                        // arrives late really does find the cap full.
                        let deadline = Instant::now() + Duration::from_secs(2);
                        while attempted.load(Ordering::SeqCst) < CALLERS
                            && Instant::now() < deadline
                        {
                            thread::yield_now();
                        }
                        running.fetch_sub(1, Ordering::SeqCst);
                        drop(permit);
                    }
                    Err(e) => {
                        assert_eq!(e.rule, "admission saturated");
                        refused.fetch_add(1, Ordering::SeqCst);
                        attempted.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(admitted.load(Ordering::SeqCst), CAP);
    assert_eq!(refused.load(Ordering::SeqCst), CALLERS - CAP);
    assert_eq!(peak.load(Ordering::SeqCst), CAP);
    assert_eq!(admission.in_flight(), 0);
}
