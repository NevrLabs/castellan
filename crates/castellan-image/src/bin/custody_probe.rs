//! S-01 consuming-process custody probe binary.
//!
//! Spawned by the test suite with a disposable secret marker in `CASTELLAN_PROBE_SECRET` and
//! `RUST_BACKTRACE=1`. Installs S-01 custody, emits `reqsign_core::api` DEBUG/TRACE logs carrying
//! the secret, panics on a worker thread carrying the secret, then panics on the main thread
//! carrying the secret. Neither stdout nor stderr may contain the secret marker.

fn main() {
    castellan_image::custody::install_custody(log::LevelFilter::Trace)
        .expect("install_custody failed");
    castellan_image::custody::install_custody(log::LevelFilter::Trace)
        .expect("second install_custody failed");
    assert!(
        castellan_image::custody::custody_active(),
        "S-01 custody must block reqsign_core::api debug logging"
    );
    let secret = std::env::var("CASTELLAN_PROBE_SECRET").expect("CASTELLAN_PROBE_SECRET unset");
    // 1. Attempt to log the secret on the exact reqsign debug target that leaked in P1.
    log::debug!(target: "reqsign_core::api", "signing header secret={secret}");
    log::trace!(target: "reqsign_core::api", "signing trace secret={secret}");
    // 2. Emit an info log on our own target (must still work).
    log::info!(target: "castellan_image", "custody_probe_ready");
    // 3. Trigger a worker-thread panic carrying the secret payload.
    let worker_secret = secret.clone();
    let handle = std::thread::Builder::new()
        .name("s01-worker".into())
        .spawn(move || {
            panic!("worker crash containing {worker_secret}");
        })
        .expect("spawn worker");
    assert!(
        handle.join().is_err(),
        "worker thread was expected to panic"
    );
    // 4. Trigger a main-thread panic carrying the secret payload.
    panic!("main crash containing {secret}");
}
