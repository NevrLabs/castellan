//! The jailer invocation for one isolate: argv and env, built, bounded and refused.
//!
//! The jailer is the tenant boundary's outer half (concept §4.2, §9): unprivileged uid and gid,
//! a chroot that must not already exist, a new PID namespace, cgroup limits that are real numbers,
//! and no network namespace. The builder is pure — "the chroot already exists" is probed by the
//! caller and passed in — so every refusal below is testable offline.
//!
//! Seccomp is not a jailer flag: current Firecracker loads its own filter per thread by default
//! and has no off switch (`docs/seccomp.md`, "filters are used by default"). So the spec's seccomp
//! field can only be *checked*: `Seccomp::Builtin` is the only accepted value, and the attestation
//! in [`crate::attest`] is what proves a filter is loaded.

use std::path::{Path, PathBuf};

use crate::Refusal;
use crate::launch::in_chroot;

/// A cgroup v2 limit, e.g. `("memory.max", "1073741824")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup {
    pub key: String,
    pub value: String,
}

/// Firecracker applies its own seccomp filter with no way to turn it off. A spec that asks for
/// anything else is refused rather than silently downgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seccomp {
    Builtin,
    Disabled,
}

#[derive(Debug, Clone)]
pub struct JailerSpec {
    /// The jail id: `[A-Za-z0-9-]{1,64}`, and the directory name under the chroot base.
    pub id: String,
    pub exec_file: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub chroot_base: PathBuf,
    pub cgroups: Vec<Cgroup>,
    pub new_pid_ns: bool,
    pub netns: Option<PathBuf>,
    pub seccomp: Seccomp,
    /// Arguments forwarded to Firecracker after `--` (at least `--no-api --config-file <path>`
    /// for A1, whose config path must sit inside the chroot).
    pub guest_args: Vec<String>,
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

/// Build the argv/env, or refuse. `chroot_exists` is the caller's probe of the chroot path.
pub fn invocation(spec: &JailerSpec, chroot_exists: bool) -> Result<Invocation, Refusal> {
    check_identity(spec)?;
    if chroot_exists {
        return Err(Refusal::new(
            "chroot already exists",
            isolate_root(&spec.chroot_base, &spec.exec_file, &spec.id)?
                .display()
                .to_string(),
        ));
    }
    if spec.netns.is_some() {
        return Err(Refusal::new(
            "network namespace",
            "an A1 isolate has no network namespace to join".to_string(),
        ));
    }
    let cgroups = check_cgroups(spec)?;
    let root = isolate_root(&spec.chroot_base, &spec.exec_file, &spec.id)?;
    check_guest_args(spec, &root)?;

    let mut argv = vec![
        "jailer".to_string(),
        "--id".to_string(),
        spec.id.clone(),
        "--exec-file".to_string(),
        spec.exec_file.display().to_string(),
        "--uid".to_string(),
        spec.uid.to_string(),
        "--gid".to_string(),
        spec.gid.to_string(),
        "--cgroup-version".to_string(),
        "2".to_string(),
    ];
    for c in &cgroups {
        argv.push("--cgroup".to_string());
        argv.push(format!("{}={}", c.key, c.value));
    }
    argv.push("--chroot-base-dir".to_string());
    argv.push(spec.chroot_base.display().to_string());
    argv.push("--new-pid-ns".to_string());
    argv.push("--".to_string());
    argv.extend(spec.guest_args.iter().cloned());

    Ok(Invocation {
        argv,
        env: Vec::new(),
    })
}

fn check_identity(spec: &JailerSpec) -> Result<(), Refusal> {
    if spec.uid == 0 || spec.gid == 0 {
        return Err(Refusal::new(
            "privileged uid",
            format!("uid {} gid {} must both be non-zero", spec.uid, spec.gid),
        ));
    }
    if spec.id.is_empty()
        || spec.id.len() > 64
        || !spec
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(Refusal::new(
            "invalid jailer id",
            format!("{:?} is not [A-Za-z0-9-]{{1,64}}", spec.id),
        ));
    }
    if !spec.new_pid_ns {
        return Err(Refusal::new("new PID namespace required", spec.id.clone()));
    }
    if spec.seccomp == Seccomp::Disabled {
        return Err(Refusal::new(
            "seccomp",
            "Firecracker's default filter cannot be turned off".to_string(),
        ));
    }
    Ok(())
}

/// Every limit must be present, numeric and bounded. cgroup v2 spells "unbounded" as `max`.
fn check_cgroups(spec: &JailerSpec) -> Result<Vec<Cgroup>, Refusal> {
    for required in ["cpu.max", "memory.max"] {
        if !spec.cgroups.iter().any(|c| c.key == required) {
            return Err(Refusal::new(
                "unbounded cgroup",
                format!("{required} is missing"),
            ));
        }
    }
    let mut out = spec.cgroups.clone();
    out.sort_by(|a, b| a.key.cmp(&b.key));
    for c in &out {
        let bounded = c.value != "max"
            && !c.value.trim().is_empty()
            && c.value
                .split_ascii_whitespace()
                .all(|p| p.bytes().all(|b| b.is_ascii_digit()));
        if !bounded {
            return Err(Refusal::new(
                "unbounded cgroup",
                format!("{}={:?} is not a number", c.key, c.value),
            ));
        }
    }
    Ok(out)
}

/// The forwarded config path must be the one this isolate's chroot owns.
fn check_guest_args(spec: &JailerSpec, root: &Path) -> Result<(), Refusal> {
    let mut config = None;
    let mut i = 0;
    while i < spec.guest_args.len() {
        match spec.guest_args[i].as_str() {
            "--config-file" => {
                let value = spec.guest_args.get(i + 1).ok_or_else(|| {
                    Refusal::new("config outside the chroot", "--config-file has no value")
                })?;
                if config.replace(value.clone()).is_some() {
                    return Err(Refusal::new(
                        "config outside the chroot",
                        "more than one --config-file",
                    ));
                }
                i += 1;
            }
            "--no-api" => {}
            other => {
                return Err(Refusal::new(
                    "unexpected exec argument",
                    format!("{other:?} is not part of the A1 launcher"),
                ));
            }
        }
        i += 1;
    }
    let path = config
        .ok_or_else(|| Refusal::new("config outside the chroot", "--config-file is missing"))?;
    in_chroot(root, Path::new(&path))?;
    Ok(())
}
