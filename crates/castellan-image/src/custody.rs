//! S-01 consuming-process custody: panic hook and `reqsign*` log cap (ADR 0010 decision 1).
//!
//! `castellan-store` redacts returned errors and catches unwinding panics, but Rust runs the
//! process-wide panic hook *before* `catch_unwind` catches the unwind, and `reqsign_core` logs
//! S3 signing material at `DEBUG` level. The consuming process must install both policies before
//! loading credentials or spawning workers.

use std::io::Write;
use std::sync::{Mutex, OnceLock};

static LOGGER: CustodyLogger = CustodyLogger;
static INSTALL_LOCK: Mutex<()> = Mutex::new(());
static INSTALLED: OnceLock<()> = OnceLock::new();

struct CustodyLogger;

impl CustodyLogger {
    fn allows(target: &str, level: log::Level) -> bool {
        // Hard permanent cap: reqsign* targets may never log above Info, even if a caller
        // raises log::set_max_level(Trace) later.
        !(target.starts_with("reqsign") && level > log::Level::Info)
    }
}

impl log::Log for CustodyLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        Self::allows(metadata.target(), metadata.level())
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "castellan [{} {}]: {}",
            record.level(),
            record.target(),
            record.args()
        );
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

/// Install the process-wide S-01 panic hook and `reqsign*` info-capped logger.
///
/// Serialized so concurrent startup calls are atomic and idempotent. Returns `Err` if another
/// logger was already installed before custody could be established (the panic hook remains
/// installed, failing closed).
pub fn install_custody(max_level: log::LevelFilter) -> crate::Result<()> {
    let _guard = INSTALL_LOCK
        .lock()
        .map_err(|_| crate::Error::new("S-01 custody lock poisoned"))?;
    if INSTALLED.get().is_some() {
        return Ok(());
    }
    // Install the panic hook first so even a failure during startup never dumps payloads
    // or backtraces (ignores RUST_BACKTRACE). Emits ONLY thread name and source location.
    std::panic::set_hook(Box::new(|info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        let loc = match info.location() {
            Some(l) => format!("{}:{}", l.file(), l.line()),
            None => "<unknown>".to_string(),
        };
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "castellan: panic in thread {name} at {loc} (payload redacted by S-01 custody)"
        );
    }));
    log::set_logger(&LOGGER)
        .map_err(|e| crate::Error::new(format!("failed to install S-01 custody logger: {e}")))?;
    log::set_max_level(max_level);
    let _ = INSTALLED.set(());
    Ok(())
}

/// Verify at runtime that custody was installed and `reqsign_core::api` debug/trace logging is
/// blocked. Note: Rust provides no API to inspect whether a third-party dependency later replaced
/// the global panic hook, so binaries must not permit dependencies to call `std::panic::set_hook`.
pub fn custody_active() -> bool {
    INSTALLED.get().is_some()
        && !log::log_enabled!(target: "reqsign_core::api", log::Level::Debug)
        && !log::log_enabled!(target: "reqsign_core::api", log::Level::Trace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reqsign_debug_and_trace_are_blocked() {
        assert!(!CustodyLogger::allows(
            "reqsign_core::api",
            log::Level::Debug
        ));
        assert!(!CustodyLogger::allows(
            "reqsign_core::api",
            log::Level::Trace
        ));
        assert!(!CustodyLogger::allows("reqsign_aws_v4", log::Level::Debug));
        assert!(CustodyLogger::allows("reqsign_core::api", log::Level::Info));
        assert!(CustodyLogger::allows("reqsign_core::api", log::Level::Warn));
        assert!(CustodyLogger::allows("castellan_image", log::Level::Debug));
    }
}
