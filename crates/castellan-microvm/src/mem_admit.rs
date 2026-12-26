//! Node memory, PSI pressure, and isolate-capacity admission (`mem_guard` / `pressure_ok`,
//! concept §8 row A8, §10, ADR 0013 decision 4).
//!
//! Pure, host-free admission controller: callers pass raw `/proc/meminfo` and
//! `/proc/pressure/memory` text captured with a timestamp. Missing, unparseable, future-dated,
//! or stale telemetry is ALWAYS refused (fail closed). Accepted reservations hold an RAII
//! [`MemoryPermit`] that charges both memory KiB and an isolate slot until dropped (even on
//! panic), preventing concurrent bursts from overcommitting the node.

use std::collections::HashSet;
use std::sync::Mutex;

use crate::Refusal;

/// Parsed Linux `/proc/meminfo` subset required for admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
}

/// Parsed Linux `/proc/pressure/memory` (`some` and `full` averages in hundredths of a percent,
/// e.g. `12.34` -> `1234`, avoiding floating-point comparison issues).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPsi {
    pub some_avg10_bp: u32,
    pub some_avg60_bp: u32,
    pub some_avg300_bp: u32,
    pub full_avg10_bp: u32,
    pub full_avg60_bp: u32,
    pub full_avg300_bp: u32,
}

/// Timestamped host telemetry snapshot fed to [`NodeMemoryAdmission::admit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySample<'a> {
    pub captured_at_ms: i64,
    pub meminfo_text: &'a str,
    pub psi_memory_text: &'a str,
}

/// Node capacity and telemetry freshness policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPolicy {
    /// Minimum `MemAvailable` headroom (KiB) that MUST remain AFTER reserving the new isolate
    /// plus all in-flight isolate reservations.
    pub headroom_floor_kib: u64,
    /// Maximum concurrent isolates admitted on this node (e.g., 3+ in A8).
    pub max_isolates: usize,
    /// Maximum allowed age of telemetry (`now_ms - captured_at_ms <= max_telemetry_age_ms`).
    pub max_telemetry_age_ms: i64,
    /// Maximum tolerated `some avg10` memory PSI in basis points (hundredths of a percent; e.g.
    /// `500` = `5.00%`).
    pub max_psi_some_avg10_bp: u32,
    /// Maximum tolerated `full avg10` memory PSI in basis points (e.g. `100` = `1.00%`).
    pub max_psi_full_avg10_bp: u32,
}

impl MemoryPolicy {
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.max_isolates == 0 {
            return Err(Refusal::new(
                "invalid_memory_policy",
                "max_isolates must be > 0",
            ));
        }
        if self.headroom_floor_kib == 0 {
            return Err(Refusal::new(
                "invalid_memory_policy",
                "headroom_floor_kib must be > 0",
            ));
        }
        if self.max_telemetry_age_ms <= 0 {
            return Err(Refusal::new(
                "invalid_memory_policy",
                "max_telemetry_age_ms must be > 0",
            ));
        }
        if self.max_psi_some_avg10_bp > 10_000 || self.max_psi_full_avg10_bp > 10_000 {
            return Err(Refusal::new(
                "invalid_memory_policy",
                "max_psi_*_bp ceilings must be <= 10000 (100.00%)",
            ));
        }
        Ok(())
    }
}

/// Parse `MemTotal` and `MemAvailable` from `/proc/meminfo` text. Fails closed if either field
/// is missing, malformed, or `MemAvailable > MemTotal`.
pub fn parse_meminfo(text: &str) -> Result<MemInfo, Refusal> {
    let mut total: Option<u64> = None;
    let mut avail: Option<u64> = None;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if !matches!(key, "MemTotal" | "MemAvailable") {
            continue;
        }
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 || parts[1] != "kB" {
            return Err(Refusal::new(
                "invalid_meminfo",
                format!("malformed {key} line in /proc/meminfo"),
            ));
        }
        let val = parts[0].parse::<u64>().map_err(|_| {
            Refusal::new(
                "invalid_meminfo",
                format!("non-integer {key} value in /proc/meminfo"),
            )
        })?;
        let slot = if key == "MemTotal" {
            &mut total
        } else {
            &mut avail
        };
        if slot.replace(val).is_some() {
            return Err(Refusal::new(
                "invalid_meminfo",
                format!("duplicate {key} line in /proc/meminfo"),
            ));
        }
    }
    let mem_total_kib = total
        .ok_or_else(|| Refusal::new("missing_meminfo", "MemTotal kB missing from /proc/meminfo"))?;
    let mem_available_kib = avail.ok_or_else(|| {
        Refusal::new(
            "missing_meminfo",
            "MemAvailable kB missing from /proc/meminfo",
        )
    })?;
    if mem_total_kib == 0 || mem_available_kib > mem_total_kib {
        return Err(Refusal::new(
            "invalid_meminfo",
            format!(
                "inconsistent meminfo: MemAvailable={mem_available_kib} MemTotal={mem_total_kib}"
            ),
        ));
    }
    Ok(MemInfo {
        mem_total_kib,
        mem_available_kib,
    })
}

fn parse_pct_bp(s: &str) -> Option<u32> {
    let (whole, frac) = s.split_once('.')?;
    if frac.len() != 2
        || whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let w: u32 = whole.parse().ok()?;
    let f: u32 = frac.parse().ok()?;
    let bp = w.checked_mul(100)?.checked_add(f)?;
    if bp > 10_000 {
        return None;
    }
    Some(bp)
}

fn parse_psi_line(rest: &str) -> Option<(u32, u32, u32)> {
    let mut a10 = None;
    let mut a60 = None;
    let mut a300 = None;
    for tok in rest.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            let slot = match k {
                "avg10" => &mut a10,
                "avg60" => &mut a60,
                "avg300" => &mut a300,
                _ => continue,
            };
            if slot.replace(parse_pct_bp(v)?).is_some() {
                return None;
            }
        }
    }
    Some((a10?, a60?, a300?))
}

/// Parse Linux `/proc/pressure/memory` (`some ...` and `full ...`). Fails closed if either line
/// is missing, duplicated, or malformed.
pub fn parse_memory_psi(text: &str) -> Result<MemoryPsi, Refusal> {
    let mut some: Option<(u32, u32, u32)> = None;
    let mut full: Option<(u32, u32, u32)> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("some ") {
            let parsed = parse_psi_line(rest).ok_or_else(|| {
                Refusal::new(
                    "missing_memory_psi",
                    "invalid 'some' line in /proc/pressure/memory",
                )
            })?;
            if some.replace(parsed).is_some() {
                return Err(Refusal::new(
                    "invalid_memory_psi",
                    "duplicate 'some' line in /proc/pressure/memory",
                ));
            }
        } else if let Some(rest) = trimmed.strip_prefix("full ") {
            let parsed = parse_psi_line(rest).ok_or_else(|| {
                Refusal::new(
                    "missing_memory_psi",
                    "invalid 'full' line in /proc/pressure/memory",
                )
            })?;
            if full.replace(parsed).is_some() {
                return Err(Refusal::new(
                    "invalid_memory_psi",
                    "duplicate 'full' line in /proc/pressure/memory",
                ));
            }
        }
    }
    let (some_avg10_bp, some_avg60_bp, some_avg300_bp) = some.ok_or_else(|| {
        Refusal::new(
            "missing_memory_psi",
            "missing or invalid 'some' line in /proc/pressure/memory",
        )
    })?;
    let (full_avg10_bp, full_avg60_bp, full_avg300_bp) = full.ok_or_else(|| {
        Refusal::new(
            "missing_memory_psi",
            "missing or invalid 'full' line in /proc/pressure/memory",
        )
    })?;
    Ok(MemoryPsi {
        some_avg10_bp,
        some_avg60_bp,
        some_avg300_bp,
        full_avg10_bp,
        full_avg60_bp,
        full_avg300_bp,
    })
}

#[derive(Debug, Default)]
struct State {
    reserved_kib: u64,
    active_isolates: HashSet<String>,
}

/// Node-wide memory, PSI pressure, and isolate-count admission guard.
#[derive(Debug)]
pub struct NodeMemoryAdmission {
    policy: MemoryPolicy,
    state: Mutex<State>,
}

/// Held memory + isolate-slot reservation. Automatically releases on drop (including panic).
#[derive(Debug)]
pub struct MemoryPermit<'a> {
    owner: &'a NodeMemoryAdmission,
    isolate_id: String,
    reserved_kib: u64,
}

impl MemoryPermit<'_> {
    pub fn isolate_id(&self) -> &str {
        &self.isolate_id
    }

    pub fn reserved_kib(&self) -> u64 {
        self.reserved_kib
    }
}

impl Drop for MemoryPermit<'_> {
    fn drop(&mut self) {
        let mut st = self.owner.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.active_isolates.remove(&self.isolate_id) {
            st.reserved_kib = st.reserved_kib.saturating_sub(self.reserved_kib);
        }
    }
}

impl NodeMemoryAdmission {
    pub fn new(policy: MemoryPolicy) -> Result<Self, Refusal> {
        policy.validate()?;
        Ok(Self {
            policy,
            state: Mutex::new(State::default()),
        })
    }

    pub fn reserved_kib(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reserved_kib
    }

    pub fn active_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_isolates
            .len()
    }

    /// Admit one isolate charging `requested_kib` (guest RAM + VMM overhead) against fresh host
    /// telemetry at `now_ms`. Fails closed on missing, stale, or future-dated telemetry,
    /// excessive memory PSI, duplicate isolate ID, isolate-count cap, or insufficient headroom
    /// after accounting for all in-flight reservations.
    pub fn admit(
        &self,
        isolate_id: &str,
        requested_kib: u64,
        sample: TelemetrySample<'_>,
        now_ms: i64,
    ) -> Result<MemoryPermit<'_>, Refusal> {
        if isolate_id.is_empty() || requested_kib == 0 {
            return Err(Refusal::new(
                "invalid_admission_request",
                "isolate_id must be non-empty and requested_kib > 0",
            ));
        }
        if sample.captured_at_ms <= 0 || now_ms <= 0 {
            return Err(Refusal::new(
                "invalid_telemetry_timestamp",
                "captured_at_ms and now_ms must be positive",
            ));
        }
        if now_ms < sample.captured_at_ms {
            return Err(Refusal::new(
                "telemetry_from_future",
                format!(
                    "now_ms {now_ms} precedes telemetry captured_at_ms {}",
                    sample.captured_at_ms
                ),
            ));
        }
        let age_ms = now_ms.saturating_sub(sample.captured_at_ms);
        if age_ms > self.policy.max_telemetry_age_ms {
            return Err(Refusal::new(
                "telemetry_stale",
                format!(
                    "memory telemetry age {age_ms} ms exceeds ceiling {} ms",
                    self.policy.max_telemetry_age_ms
                ),
            ));
        }

        let mem = parse_meminfo(sample.meminfo_text)?;
        let psi = parse_memory_psi(sample.psi_memory_text)?;

        if psi.some_avg10_bp > self.policy.max_psi_some_avg10_bp
            || psi.full_avg10_bp > self.policy.max_psi_full_avg10_bp
        {
            return Err(Refusal::new(
                "memory_pressure_high",
                format!(
                    "memory PSI too high: some.avg10={}bp (max {}), full.avg10={}bp (max {})",
                    psi.some_avg10_bp,
                    self.policy.max_psi_some_avg10_bp,
                    psi.full_avg10_bp,
                    self.policy.max_psi_full_avg10_bp
                ),
            ));
        }

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.active_isolates.contains(isolate_id) {
            return Err(Refusal::new(
                "isolate_already_admitted",
                format!("isolate {isolate_id:?} already holds a memory reservation"),
            ));
        }
        if st.active_isolates.len() >= self.policy.max_isolates {
            return Err(Refusal::new(
                "node_capacity_full",
                format!(
                    "node at capacity ({}/{})",
                    st.active_isolates.len(),
                    self.policy.max_isolates
                ),
            ));
        }

        let total_charge = st.reserved_kib.saturating_add(requested_kib);
        let headroom_after = mem.mem_available_kib.saturating_sub(total_charge);
        if total_charge > mem.mem_available_kib || headroom_after < self.policy.headroom_floor_kib {
            return Err(Refusal::new(
                "insufficient_memory_headroom",
                format!(
                    "MemAvailable={} KiB minus reserved={} KiB minus requested={} KiB leaves {} KiB < floor {} KiB",
                    mem.mem_available_kib,
                    st.reserved_kib,
                    requested_kib,
                    headroom_after,
                    self.policy.headroom_floor_kib
                ),
            ));
        }

        st.reserved_kib = total_charge;
        st.active_isolates.insert(isolate_id.to_string());
        Ok(MemoryPermit {
            owner: self,
            isolate_id: isolate_id.to_string(),
            reserved_kib: requested_kib,
        })
    }
}
