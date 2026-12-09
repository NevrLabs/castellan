//! The jailer invocation for one isolate: argv and env, built, bounded and refused.
//!
//! The jailer is the tenant boundary's outer half (concept §4.2, §9): an unprivileged uid and gid
//! from the isolate range, an empty network namespace, a new PID namespace, cgroup limits that are
//! real numbers, and a chroot that already holds exactly the files this launch needs.
//!
//! **The launch order is part of the contract** (see the README and ADR 0009). With
//! `--no-api --config-file` the config file, the kernel and the root filesystem must be inside
//! `<base>/<exec>/<id>/root` *before* the jailer execs Firecracker, so the chroot necessarily
//! exists when the jailer runs. One `mkdir` of `<base>/<exec>/<id>` is the guard: `EEXIST` is the
//! refusal, and [`ChrootPlan`] is what the node observed there. The jailer itself does not refuse
//! an existing chroot, and a caller-supplied "it did not exist" bool would be a check-then-use race.
//!
//! Seccomp is not a jailer flag: Firecracker v1.18 loads its own filter per thread by default, but
//! it *can* be turned off with `--no-seccomp` and pointed elsewhere with `--seccomp-filter`, so the
//! forwarded-argument allowlist below refuses both. The spec's seccomp field can only be *checked*,
//! and per-thread `Seccomp: 2` in [`crate::attest`] is what proves a filter is loaded.

use std::path::{Component, Path, PathBuf};

use crate::Refusal;
use crate::launch::{LaunchSpec, MAX_MEM_MIB, in_chroot};

/// The node agent's own ids. An isolate may never run as the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostIds {
    pub uid: u32,
    pub gid: u32,
}

/// Isolate ids come from a range disjoint from system ids (below 1000), login ids and 65534.
pub const FIRST_ISOLATE_ID: u32 = 1_000_000;
pub const LAST_ISOLATE_ID: u32 = 2_000_000;

/// Headroom over `mem_size_mib` that a real Firecracker VMM needs for its own mappings.
pub const MEMORY_OVERHEAD_MIB: u32 = 32;

/// The file the launch writes inside the chroot, and the name the jailer forwards.
pub const CONFIG_NAME: &str = "config.json";

/// A cgroup v2 limit, e.g. `("memory.max", "1073741824")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup {
    pub key: String,
    pub value: String,
}

/// The keys the node may set, in the order the argv carries them. This is the value allowlist:
/// every key here has a bounded parser in [`check_cgroup_value`], and any other key is refused
/// there. Four of them are mandatory.
pub const REQUIRED_CGROUPS: [&str; 4] = ["cpu.max", "memory.max", "memory.swap.max", "pids.max"];

/// Firecracker applies its own seccomp filter by default. A spec that asks for anything else is
/// refused rather than silently downgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seccomp {
    Builtin,
    Disabled,
}

/// The machine the jailer's cgroup limits have to fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resources {
    pub vcpus: u8,
    pub mem_mib: u32,
}

/// The chroot as the node observed it, after populating it.
#[derive(Debug, Clone)]
pub struct ChrootPlan<'a> {
    pub entries: &'a [ChrootEntry<'a>],
}

#[derive(Debug, Clone)]
pub struct ChrootEntry<'a> {
    pub name: &'a str,
    pub kind: EntryKind,
    /// The uid that owns the entry, read by the node.
    pub uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Symlink,
}

#[derive(Debug, Clone)]
pub struct JailerSpec<'a> {
    /// The jailer binary, absolute and canonical: it is not resolved through `PATH`.
    pub jailer_path: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub host: HostIds,
    pub resources: Resources,
    pub cgroups: Vec<Cgroup>,
    /// The isolate's empty network namespace (ADR 0009). Required: `None` is refused.
    pub netns: Option<PathBuf>,
    pub seccomp: Seccomp,
    pub chroot: ChrootPlan<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub argv: Vec<String>,
    /// Empty on purpose: the jailer clears the environment it inherits, and nothing from the
    /// node's environment belongs in the microVM's process.
    pub env: Vec<String>,
}

/// The jailer's own layout: `<base>/<exec-file name>/<id>/root` is the isolate's chroot.
pub fn isolate_root(chroot_base: &Path, exec_file: &Path, id: &str) -> Result<PathBuf, Refusal> {
    let name = exec_file
        .file_name()
        .ok_or_else(|| Refusal::new("invalid exec file", exec_file.display().to_string()))?;
    if !chroot_base.is_absolute() {
        return Err(Refusal::new(
            "invalid chroot base",
            format!("{} must be absolute", chroot_base.display()),
        ));
    }
    Ok(chroot_base.join(name).join(id).join("root"))
}

/// Build the argv/env, or refuse.
///
/// The config path forwarded to Firecracker is derived here from the same [`LaunchSpec`] the launch
/// crate wrote, so the two cannot diverge: it is the path **inside** the chroot, which is the only
/// form the jailed process can open.
pub fn invocation(spec: &JailerSpec<'_>, launch: &LaunchSpec) -> Result<Invocation, Refusal> {
    check_identity(spec, launch)?;
    let netns = check_netns(spec)?;
    let cgroups = check_cgroups(spec)?;
    let root = launch.isolate_root()?;
    check_chroot(spec, launch, &root)?;

    let config = in_chroot(&root, &root.join(CONFIG_NAME))?;
    let guest_args = vec!["--no-api".to_string(), "--config-file".to_string(), config];
    check_guest_args(&guest_args, &root)?;

    let mut argv = vec![
        spec.jailer_path.display().to_string(),
        "--id".to_string(),
        launch.id.clone(),
        "--exec-file".to_string(),
        launch.exec_file.display().to_string(),
        "--uid".to_string(),
        spec.uid.to_string(),
        "--gid".to_string(),
        spec.gid.to_string(),
        "--chroot-base-dir".to_string(),
        launch.chroot_base.display().to_string(),
        "--cgroup-version".to_string(),
        "2".to_string(),
    ];
    for c in &cgroups {
        argv.push("--cgroup".to_string());
        argv.push(format!("{}={}", c.key, c.value));
    }
    argv.push("--new-pid-ns".to_string());
    argv.push("--netns".to_string());
    argv.push(netns.display().to_string());
    argv.push("--".to_string());
    argv.extend(guest_args);

    Ok(Invocation {
        argv,
        env: Vec::new(),
    })
}

fn absolute(path: &Path, rule: &'static str) -> Result<(), Refusal> {
    if !path.is_absolute() {
        return Err(Refusal::new(
            rule,
            format!("{} must be absolute", path.display()),
        ));
    }
    if path.components().any(|c| c == Component::ParentDir) {
        return Err(Refusal::new(
            rule,
            format!("{} may not contain `..`", path.display()),
        ));
    }
    Ok(())
}

fn check_identity(spec: &JailerSpec<'_>, launch: &LaunchSpec) -> Result<(), Refusal> {
    absolute(&spec.jailer_path, "relative jailer path")?;
    absolute(&launch.exec_file, "relative exec file")?;
    absolute(&launch.chroot_base, "invalid chroot base")?;

    for (name, id, host) in [
        ("uid", spec.uid, spec.host.uid),
        ("gid", spec.gid, spec.host.gid),
    ] {
        if id == 0 || id < FIRST_ISOLATE_ID {
            return Err(Refusal::new(
                "privileged id",
                format!("{name} {id} is 0 or a system id (below {FIRST_ISOLATE_ID})"),
            ));
        }
        if id == host {
            return Err(Refusal::new(
                "node's own id",
                format!("{name} {id} is the node agent's own"),
            ));
        }
        if id > LAST_ISOLATE_ID {
            return Err(Refusal::new(
                "isolate id out of range",
                format!("{name} {id} is above {LAST_ISOLATE_ID}"),
            ));
        }
    }
    if launch.id.is_empty()
        || launch.id.len() > 64
        || !launch
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(Refusal::new(
            "invalid jailer id",
            format!("{:?} is not [A-Za-z0-9-]{{1,64}}", launch.id),
        ));
    }
    if spec.seccomp == Seccomp::Disabled {
        return Err(Refusal::new(
            "seccomp",
            "Firecracker's default filter is required; --no-seccomp is refused".to_string(),
        ));
    }
    Ok(())
}

/// ADR 0009: an isolate gets its own empty network namespace, so a missing one is a refusal.
fn check_netns(spec: &JailerSpec<'_>) -> Result<PathBuf, Refusal> {
    let Some(path) = &spec.netns else {
        return Err(Refusal::new(
            "network namespace required",
            "an isolate runs in its own empty netns (ADR 0009), sharing the host's is refused"
                .to_string(),
        ));
    };
    absolute(path, "invalid network namespace")?;
    Ok(path.clone())
}

/// The chroot must already hold exactly the files this launch needs: owned by the isolate uid,
/// no symlinks, nothing else. The node populates it before the jailer runs (M8's launch order).
fn check_chroot(spec: &JailerSpec<'_>, launch: &LaunchSpec, root: &Path) -> Result<(), Refusal> {
    let expected = [
        CONFIG_NAME,
        name_of(&launch.kernel.path)?,
        name_of(&launch.rootfs.path)?,
    ];
    let entries = spec.chroot.entries;
    if let Some(entry) = entries.iter().find(|e| e.kind == EntryKind::Symlink) {
        return Err(Refusal::new(
            "symlink in the chroot",
            format!("{} is a symlink", entry.name),
        ));
    }
    for entry in entries {
        if entry.name.is_empty()
            || entry.name == "."
            || entry.name == ".."
            || entry.name.contains('/')
        {
            return Err(Refusal::new(
                "chroot content mismatch",
                format!("{:?} is not a file name", entry.name),
            ));
        }
    }
    // Two artefacts sharing a file name would collapse into one chroot entry.
    if expected[0] == expected[1] || expected[1] == expected[2] || expected[0] == expected[2] {
        return Err(Refusal::new(
            "chroot content mismatch",
            format!("{expected:?} are not three distinct files"),
        ));
    }
    for name in expected {
        let found: Vec<&ChrootEntry<'_>> = entries.iter().filter(|e| e.name == name).collect();
        if found.len() != 1 {
            return Err(Refusal::new(
                "chroot content mismatch",
                format!(
                    "{} has {} entries named {name:?}, expected exactly one",
                    root.display(),
                    found.len()
                ),
            ));
        }
        if found[0].kind != EntryKind::File {
            return Err(Refusal::new(
                "chroot content mismatch",
                format!("{name:?} is not a regular file"),
            ));
        }
        if found[0].uid != spec.uid {
            return Err(Refusal::new(
                "chroot file owner",
                format!("{name:?} is owned by {}, not {}", found[0].uid, spec.uid),
            ));
        }
    }
    if let Some(extra) = entries.iter().find(|e| !expected.contains(&e.name)) {
        return Err(Refusal::new(
            "chroot content mismatch",
            format!("{:?} has no place in this launch", extra.name),
        ));
    }
    Ok(())
}

fn name_of(path: &Path) -> Result<&str, Refusal> {
    path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        Refusal::new(
            "invalid path",
            format!("{} has no file name", path.display()),
        )
    })
}

/// Every limit must be present, unique, allowed, numeric and bounded.
fn check_cgroups(spec: &JailerSpec<'_>) -> Result<Vec<Cgroup>, Refusal> {
    for required in REQUIRED_CGROUPS {
        if !spec.cgroups.iter().any(|c| c.key == required) {
            return Err(Refusal::new(
                "missing cgroup",
                format!("{required} is required and is not set"),
            ));
        }
    }
    let mut out = spec.cgroups.clone();
    out.sort_by(|a, b| a.key.cmp(&b.key));
    for pair in out.windows(2) {
        if pair[0].key == pair[1].key {
            return Err(Refusal::new("duplicate cgroup", pair[0].key.clone()));
        }
    }
    for c in &out {
        check_cgroup_value(c, spec.resources)?;
    }
    Ok(out)
}

fn digits(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn check_cgroup_value(c: &Cgroup, r: Resources) -> Result<(), Refusal> {
    const MIB: u64 = 1024 * 1024;
    let unbounded = |detail: String| Refusal::new("unbounded cgroup", detail);
    match c.key.as_str() {
        "cpu.max" => {
            let mut it = c.value.split_ascii_whitespace();
            let (Some(quota), Some(period), None) = (it.next(), it.next(), it.next()) else {
                return Err(unbounded(format!(
                    "cpu.max={:?} is not `<quota> <period>`",
                    c.value
                )));
            };
            let (Some(quota), Some(period)) = (digits(quota), digits(period)) else {
                return Err(unbounded(format!(
                    "cpu.max={:?} is not two numbers",
                    c.value
                )));
            };
            if !(1_000..=1_000_000).contains(&period) {
                return Err(unbounded(format!(
                    "cpu.max period {period} us is not in 1000..=1000000"
                )));
            }
            let ceiling = u64::from(r.vcpus) * period;
            if quota == 0 || quota > ceiling {
                return Err(unbounded(format!(
                    "cpu.max quota {quota} is not in 1..={ceiling}"
                )));
            }
        }
        "memory.max" => {
            let Some(value) = digits(&c.value) else {
                return Err(unbounded(format!(
                    "memory.max={:?} is not a number",
                    c.value
                )));
            };
            let floor = u64::from(r.mem_mib + MEMORY_OVERHEAD_MIB) * MIB;
            if value < floor {
                return Err(unbounded(format!(
                    "memory.max {value} is below the machine plus overhead, {floor}"
                )));
            }
            let ceiling = u64::from(MAX_MEM_MIB + MEMORY_OVERHEAD_MIB) * MIB;
            if value > ceiling {
                return Err(unbounded(format!("memory.max {value} is above {ceiling}")));
            }
        }
        "memory.swap.max" => {
            if c.value != "0" {
                return Err(Refusal::new(
                    "swap enabled",
                    format!("memory.swap.max={:?} must be 0", c.value),
                ));
            }
        }
        "pids.max" => {
            let Some(value) = digits(&c.value) else {
                return Err(unbounded(format!("pids.max={:?} is not a number", c.value)));
            };
            if !(1..=8_192).contains(&value) {
                return Err(unbounded(format!("pids.max {value} is not in 1..=8192")));
            }
        }
        "io.max" => check_io(&c.value)?,
        // The key allowlist: a key with no bounded parser is refused, not written.
        other => {
            return Err(Refusal::new(
                "unknown cgroup",
                format!("{other} is not a limit the node sets"),
            ));
        }
    }
    Ok(())
}

/// `io.max` is `<MAJ>:<MIN>` followed by `rbps=<n>`/`wbps=`/`riops=`/`wiops=` tokens; every
/// number is bounded.
fn check_io(value: &str) -> Result<(), Refusal> {
    let unbounded = |detail: String| Refusal::new("unbounded cgroup", detail);
    let mut tokens = value.split_ascii_whitespace();
    let mut devices = 0;
    while let Some(device) = tokens.next() {
        let Some((major, minor)) = device.split_once(':') else {
            return Err(unbounded(format!("io.max {device:?} is not `MAJ:MIN`")));
        };
        if digits(major).is_none() || digits(minor).is_none() {
            return Err(unbounded(format!(
                "io.max device {device:?} is not numeric"
            )));
        }
        let mut limits = 0;
        // Collect this device's limits; a token with `:` starts the next device.
        while let Some(next) = tokens.clone().next() {
            if next.contains(':') {
                break;
            }
            let limit = tokens.next().unwrap_or_default();
            let Some((key, number)) = limit.split_once('=') else {
                return Err(unbounded(format!("io.max {limit:?} has no `=`")));
            };
            let Some(number) = digits(number) else {
                return Err(unbounded(format!("io.max {key} is not a number")));
            };
            let ceiling = match key {
                "rbps" | "wbps" => 1 << 40,
                "riops" | "wiops" => 1_000_000,
                _ => {
                    return Err(unbounded(format!(
                        "io.max {key:?} is not rbps, wbps, riops or wiops"
                    )));
                }
            };
            if number > ceiling {
                return Err(unbounded(format!(
                    "io.max {key}={number} is above {ceiling}"
                )));
            }
            limits += 1;
        }
        if limits == 0 {
            return Err(unbounded(format!("io.max device {device:?} has no limit")));
        }
        devices += 1;
    }
    if devices == 0 {
        return Err(unbounded("io.max is empty".to_string()));
    }
    Ok(())
}

/// The forwarded arguments must be exactly `--no-api --config-file <in-chroot config>`.
///
/// Public so a caller (and a test) can hand it hostile arguments: `--no-seccomp`,
/// `--seccomp-filter`, `--api-sock`, a duplicate `--no-api`, or a host path are all refused.
pub fn check_guest_args(args: &[String], root: &Path) -> Result<(), Refusal> {
    let mut no_api = 0;
    let mut config: Option<&String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--no-api" => no_api += 1,
            "--config-file" => {
                let value = args.get(i + 1).ok_or_else(|| {
                    Refusal::new("config outside the chroot", "--config-file has no value")
                })?;
                if config.replace(value).is_some() {
                    return Err(Refusal::new(
                        "config outside the chroot",
                        "more than one --config-file",
                    ));
                }
                i += 1;
            }
            other => {
                return Err(Refusal::new(
                    "unexpected exec argument",
                    format!("{other:?} is not part of the A1 launcher"),
                ));
            }
        }
        i += 1;
    }
    if no_api != 1 {
        return Err(Refusal::new(
            "api socket",
            format!("--no-api must appear exactly once, saw {no_api}"),
        ));
    }
    let path = config
        .ok_or_else(|| Refusal::new("config outside the chroot", "--config-file is missing"))?;
    // The jailed process sees the chroot as `/`, so the only usable argument is the in-chroot path.
    let expected = in_chroot(root, &root.join(CONFIG_NAME))?;
    if path != &expected {
        return Err(Refusal::new(
            "config outside the chroot",
            format!("{path:?} is not the path the jailed process sees ({expected})"),
        ));
    }
    Ok(())
}
