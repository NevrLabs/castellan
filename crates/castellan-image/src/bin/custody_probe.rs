//! S-01 consuming-process custody probe binary.
//!
//! Spawned by the test suite with a disposable secret marker in `CASTELLAN_PROBE_SECRET`.
//! Installs S-01 custody (`install_custody`), emits a `reqsign_core::api` DEBUG log record
//! carrying the secret, verifies `custody_active()`, and then triggers a panic whose payload
//! carries the secret. Neither stdout nor stderr may contain the secret marker.

fn main() {
    castellan_image::custody::install_custody(log::LevelFilter::Trace)
        .expect("install_custody failed");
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
    // 3. Trigger an unwinding panic carrying the secret payload.
    panic!("simulated engine crash containing {secret}");
}
