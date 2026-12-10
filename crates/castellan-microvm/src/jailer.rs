//! The jailer invocation for one isolate: argv and env, built, bounded and refused.
//!
//! The jailer is the tenant boundary's outer half (concept §4.2, §9): an unprivileged uid and gid
//! from the isolate range, an empty network namespace, a new PID namespace, cgroup limits that are
//! real numbers, and a chroot that already holds exactly the files this launch needs.
//!
//! **Every argument is checked against the v1.18 jailer's own parser**, not against its docs:
//!
//! - each `--cgroup` value is split on `=` and must yield exactly two non-empty parts
//!   (`src/jailer/src/env.rs`, `JailerError::CgroupFormat`), so a value that carries a second `=`
//!   (an `io.max` line such as `8:0 rbps=…`) is refused here instead of failing on the host;
//! - `--parent-cgroup` is a *relative* path with no `.`/`..`/`/` component, and the jailer appends
//!   the jail id, so the isolate's cgroup is [`cgroup_path`] — the same constant the attestation
//!   is told to expect;
//! - the config path the jailed process sees is derived from the same [`LaunchSpec`] the launch
//!   crate wrote.
//!
//! **The launch order is part of the contract** (see the README and ADR 0009). With
//! `--no-api --config-file` the config file, the kernel and the root filesystem must be inside
//! `<base>/<exec>/<id>/root` *before* the jailer execs Firecracker, so the chroot necessarily
//! exists when the jailer runs. One `mkdir` of `<base>/<exec>/<id>` is the guard: `EEXIST` is the
//! refusal, and [`ChrootPlan`] is what the node observed there with `fstat` on the descriptors it
//! opened `O_NOFOLLOW`/`O_EXCL`. The jailer itself does not refuse an existing chroot, and a
//! caller-supplied "it did not exist" bool would be a check-then-use race.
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

/// Headroom over `mem_size_mib` for the VMM's own mappings. **Unmeasured**: this is an assumption,
/// and A1 live item L2 is what measures it (the crate cannot: it never boots a VMM).
pub const MEMORY_OVERHEAD_MIB: u32 = 32;

/// The file the launch writes inside the chroot, and the name the jailer forwards.
pub const CONFIG_NAME: &str = "config.json";

/// The relative cgroup parent passed with `--parent-cgroup`. The v1.18 jailer joins it to the
/// cgroup v2 hierarchy root and appends the jail id, so the isolate lives in [`cgroup_path`].
pub const CGROUP_PARENT: &str = "castellan";

/// The cgroup path `/proc/<pid>/cgroup` shows for `id`: one source for the argv and the
/// attestation, so a jailer that names its cgroup differently is a test failure, not a live one.
pub fn cgroup_path(id: &str) -> String {
    format!("/{CGROUP_PARENT}/{id}")
}

/// A cgroup v2 limit, e.g. `("memory.max", "1073741824")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup {
    pub key: String,
    pub value: String,
}

/// The keys the node may set, in the order the argv carries them. This is the allowlist *and* the
/// required set: every key here has a bounded parser in [`check_cgroup_value`], and any other key
/// is refused there. `io.max` is deliberately absent — see [`check_cgroup_args`].
pub const LIMITS: [&str; 4] = ["cpu.max", "memory.max", "memory.swap.max", "pids.max"];

/// Firecracker applies its own seccomp filter by default. A spec that asks for anything else is
/// refused rather than silently downgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seccomp {
    Builtin,
    Disabled,
}

/// The machine the jailer's cgroup limits have to fit, taken from the `LaunchSpec` the config was
/// written from — never from a second, free input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Machine {
    vcpus: u8,
    mem_mib: u32,
}

/// The chroot as the node observed it: the parent it created and the entries it populated.
///
/// A plan that exists passed every check over the observations supplied to [`ChrootPlan::new`].
/// That those observations came from `fstat` on the node's own `O_NOFOLLOW`/`O_EXCL` descriptors
/// is **L2's discipline**, not something this type can prove: the values are still the caller's
/// statement of what `fstat` returned. What the type does prove is that whatever values it was
/// given were validated once, in one place, and cannot be mutated afterwards: the fields are
/// private and the constructor is the only way in.
#[derive(Debug, Clone)]
pub struct ChrootPlan {
    owner: PlanOwner,
    parent: ParentDir,
    entries: Vec<ChrootEntry>,
}

/// The ids a plan is checked against: the isolate's own, and the node's for the parent directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanOwner {
    pub uid: u32,
    pub gid: u32,
    pub host_uid: u32,
}

impl ChrootPlan {
    /// Build the plan from what the node saw with `fstat` on the descriptors it created, refusing
    /// anything that is not a regular file of the parent's own filesystem, owned by the isolate,
    /// without group or world write, setuid, setgid or a second link.
    ///
    /// The names are not checked here: which names the launch needs is the [`LaunchSpec`]'s
    /// business, and [`invocation`] compares them.
    pub fn new(
        owner: &PlanOwner,
        parent: ParentDir,
        entries: Vec<ChrootEntry>,
    ) -> Result<Self, Refusal> {
        check_parent(owner, &parent)?;
        for entry in &entries {
            check_entry(owner, &parent, entry)?;
        }
        Ok(Self {
            owner: *owner,
            parent,
            entries,
        })
    }

    /// The ids every entry and the parent were checked against.
    pub fn owner(&self) -> PlanOwner {
        self.owner
    }

    /// The parent directory the node's `mkdir` created.
    pub fn parent(&self) -> ParentDir {
        self.parent
    }

    /// The entries the node populated it with, as `fstat` reported them.
    pub fn entries(&self) -> &[ChrootEntry] {
        &self.entries
    }
}

/// The parent directory's identity. Its mode is what closes the check-to-launch window: a
/// group- or world-writable parent lets another process swap a file after the checks ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentDir {
    pub kind: EntryKind,
    /// The uid that owns it: the node (root) or the node agent, never the isolate.
    pub uid: u32,
    pub gid: u32,
    /// The full `st_mode` word, e.g. `0o040700`.
    pub mode: u32,
    /// `st_dev`: the filesystem every entry must also be on. A bind mount from another filesystem
    /// is a regular file with the right owner and a different device; one from the *same*
    /// filesystem is not distinguishable here, and is caught only by the node reading its own
    /// `O_EXCL` descriptors (L2).
    pub dev: u64,
}

/// One chroot entry, taken from `fstat` on the descriptor the node opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChrootEntry {
    pub name: String,
    pub kind: EntryKind,
    /// The uid that owns the entry, read by the node.
    pub uid: u32,
    /// The gid that owns it: the isolate's, because the node created it for that id.
    pub gid: u32,
    /// `st_nlink`. A writable rootfs with more than one link shares its inode with another name
    /// — the base image, or another isolate's root — so the guest writes into a shared file.
    pub nlink: u64,
    /// `st_dev`. A bind mount from another filesystem is a regular file with the right owner;
    /// the three entries must share one device.
    pub dev: u64,
    /// The full `st_mode` word, including the type bits and the permission bits.
    pub mode: u32,
}

/// The file types a chroot entry can be. Exhaustive on purpose: a caller cannot describe a
/// directory, FIFO or device node as a regular file, and the check refuses every non-[`File`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    Char,
    Block,
}

impl EntryKind {
    fn is_file(self) -> bool {
        self == EntryKind::File
    }

    fn is_dir(self) -> bool {
        self == EntryKind::Dir
    }
}

#[derive(Debug, Clone)]
pub struct JailerSpec {
    /// The jailer binary, absolute and canonical: it is not resolved through `PATH`.
    pub jailer_path: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub host: HostIds,
    pub cgroups: Vec<Cgroup>,
    /// The isolate's empty network namespace (ADR 0009). Required: `None` is refused.
    pub netns: Option<PathBuf>,
    pub seccomp: Seccomp,
    pub chroot: ChrootPlan,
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
/// form the jailed process can open. The cgroup bounds are checked against the machine in that
/// same spec, not against a second copy of the CPU and memory numbers.
pub fn invocation(spec: &JailerSpec, launch: &LaunchSpec) -> Result<Invocation, Refusal> {
    check_identity(spec, launch)?;
    let netns = check_netns(spec)?;
    let cgroups = check_cgroups(spec, launch)?;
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
    argv.push("--parent-cgroup".to_string());
    argv.push(CGROUP_PARENT.to_string());
    argv.push("--new-pid-ns".to_string());
    argv.push("--netns".to_string());
    argv.push(netns.display().to_string());
    argv.push("--".to_string());
    argv.extend(guest_args);

    check_cgroup_args(&argv)?;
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

/// The longest isolate id. The id is embedded **twice** in the host's vsock path
/// (`<base>/<exec>/<id>/root/vsock-<id>.sock`), so it is bounded at create/admission time and the
/// resulting path is checked against `sun_path` separately (N23). 32 characters leaves the
/// standard `/srv/jailer/firecracker` layout at `41 + 2×32 = 105` bytes, under the 108-byte
/// `sun_path`; the real path is re-checked because `chroot_base` is a caller's.
pub const MAX_ID_LEN: usize = 32;

/// An isolate id is also a chroot directory name and a cgroup component, so it is exactly
/// `[A-Za-z0-9-]{1,32}`: no `/`, no `.`, no `..`, nothing that can climb out of a path, and short
/// enough that the twice-embedded socket path can be bound.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn check_identity(spec: &JailerSpec, launch: &LaunchSpec) -> Result<(), Refusal> {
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
    if !valid_id(&launch.id) {
        return Err(Refusal::new(
            "invalid jailer id",
            format!("{:?} is not [A-Za-z0-9-]{{1,{MAX_ID_LEN}}}", launch.id),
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
fn check_netns(spec: &JailerSpec) -> Result<PathBuf, Refusal> {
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

/// The parent directory: created by the node (never owned by the isolate) and not writable by
/// group or other, so nothing can swap a checked file before the jailer execs.
fn check_parent(owner: &PlanOwner, parent: &ParentDir) -> Result<(), Refusal> {
    if !parent.kind.is_dir() {
        return Err(Refusal::new(
            "chroot parent",
            format!("the parent is {:?}, not a directory", parent.kind),
        ));
    }
    if parent.mode & 0o022 != 0 {
        return Err(Refusal::new(
            "chroot parent",
            format!(
                "the parent mode {:o} is group- or world-writable",
                parent.mode
            ),
        ));
    }
    if parent.uid != 0 && parent.uid != owner.host_uid {
        return Err(Refusal::new(
            "chroot parent",
            format!(
                "the parent is owned by {}, not the node ({}) or root",
                parent.uid, owner.host_uid
            ),
        ));
    }
    Ok(())
}

/// One entry, as `fstat` reported it: a regular file of the parent's own filesystem, one link,
/// no setuid/setgid/sticky and no group- or world-write bit, owned by the isolate's uid and gid.
fn check_entry(owner: &PlanOwner, parent: &ParentDir, entry: &ChrootEntry) -> Result<(), Refusal> {
    let name = &entry.name;
    if !entry.kind.is_file() {
        return Err(Refusal::new(
            "chroot content mismatch",
            format!("{name:?} is not a regular file"),
        ));
    }
    if entry.dev != parent.dev {
        return Err(Refusal::new(
            "chroot file filesystem",
            format!(
                "{name:?} is on device {}, not {}: it is not a file this chroot's directory holds",
                entry.dev, parent.dev
            ),
        ));
    }
    if entry.nlink != 1 {
        return Err(Refusal::new(
            "chroot file identity",
            format!(
                "{name:?} has {} hard links: a writable rootfs must not share its inode",
                entry.nlink
            ),
        ));
    }
    if entry.mode & 0o022 != 0 {
        return Err(Refusal::new(
            "chroot file mode",
            format!("{name:?} mode {:o} is group- or world-writable", entry.mode),
        ));
    }
    if entry.mode & 0o7000 != 0 {
        return Err(Refusal::new(
            "chroot file mode",
            format!(
                "{name:?} mode {:o} carries setuid, setgid or sticky",
                entry.mode
            ),
        ));
    }
    if entry.uid != owner.uid {
        return Err(Refusal::new(
            "chroot file owner",
            format!("{name:?} is owned by {}, not {}", entry.uid, owner.uid),
        ));
    }
    if entry.gid != owner.gid {
        return Err(Refusal::new(
            "chroot file group",
            format!("{name:?} is in group {}, not {}", entry.gid, owner.gid),
        ));
    }
    Ok(())
}

/// The names the plan holds must be exactly the files this launch needs, each once. The entries
/// themselves were checked by [`ChrootPlan::new`]; only the launch's own name set is left.
fn check_chroot(spec: &JailerSpec, launch: &LaunchSpec, root: &Path) -> Result<(), Refusal> {
    let mismatch = |detail: String| Refusal::new("chroot content mismatch", detail);
    // The plan is only ever built by a validated scan, but the scan may have been for another
    // isolate: the ids it checked must be this invocation's.
    let wanted = PlanOwner {
        uid: spec.uid,
        gid: spec.gid,
        host_uid: spec.host.uid,
    };
    if spec.chroot.owner() != wanted {
        return Err(Refusal::new(
            "chroot content mismatch",
            format!(
                "the plan was checked against uid {} gid {}, not {} {}",
                spec.chroot.owner().uid,
                spec.chroot.owner().gid,
                spec.uid,
                spec.gid
            ),
        ));
    }
    let expected = [
        CONFIG_NAME,
        name_of(&launch.kernel.path)?,
        name_of(&launch.rootfs.path)?,
    ];
    // Two artefacts sharing a file name would collapse into one chroot entry.
    if expected[0] == expected[1] || expected[1] == expected[2] || expected[0] == expected[2] {
        return Err(mismatch(format!(
            "{expected:?} are not three distinct files"
        )));
    }
    let entries = spec.chroot.entries();
    for name in expected {
        let found: Vec<&ChrootEntry> = entries.iter().filter(|e| e.name == name).collect();
        if found.is_empty() {
            return Err(mismatch(format!(
                "{} is missing from {}",
                name,
                root.display()
            )));
        }
        if found.len() > 1 {
            return Err(mismatch(format!(
                "{} has {} entries named {name:?}, expected exactly one",
                root.display(),
                found.len()
            )));
        }
    }
    if let Some(extra) = entries
        .iter()
        .find(|e| !expected.contains(&e.name.as_str()))
    {
        return Err(mismatch(format!(
            "{:?} has no place in this launch",
            extra.name
        )));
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

/// Every limit must be present, unique, allowed, numeric and bounded. The bounds are computed from
/// the [`LaunchSpec`] the config comes from, so `memory.max` cannot be checked against a machine
/// size the config does not boot.
fn check_cgroups(spec: &JailerSpec, launch: &LaunchSpec) -> Result<Vec<Cgroup>, Refusal> {
    let machine = Machine {
        vcpus: launch.vcpus,
        mem_mib: launch.mem_mib,
    };
    for required in LIMITS {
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
        check_cgroup_value(c, machine)?;
    }
    Ok(out)
}

fn digits(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn check_cgroup_value(c: &Cgroup, m: Machine) -> Result<(), Refusal> {
    const MIB: u64 = 1024 * 1024;
    let unbounded = |detail: String| Refusal::new("unbounded cgroup", detail);
    // The v1.18 jailer splits each `--cgroup` on `=` and refuses anything but two parts, so a
    // value that itself carries `=` can never reach the cgroup file.
    if c.key.contains('=') || c.value.contains('=') {
        return Err(Refusal::new(
            "cgroup format",
            format!(
                "{}={} would split into more than two parts; the v1.18 jailer refuses it",
                c.key, c.value
            ),
        ));
    }
    if c.key.contains('/') || c.key == "." || c.key == ".." {
        return Err(Refusal::new(
            "cgroup format",
            format!("{:?} is not a cgroup file name", c.key),
        ));
    }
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
            let ceiling = u64::from(m.vcpus) * period;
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
            let floor = u64::from(m.mem_mib + MEMORY_OVERHEAD_MIB) * MIB;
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
        // The key allowlist: a key with no bounded parser is refused, not written. `io.max` lands
        // here, and was already refused above because its value carries `=`.
        other => {
            return Err(Refusal::new(
                "unknown cgroup",
                format!("{other} is not a limit the node sets"),
            ));
        }
    }
    Ok(())
}

/// Parse the built argv the way the v1.18 jailer does: every `--cgroup` value yields exactly two
/// non-empty parts on `=`, and its file has no path component (`env.rs`, `CgroupFormat` and
/// `CgroupInvalidFile`). Public so a test can hand it the argv the jailer would reject.
pub fn check_cgroup_args(argv: &[String]) -> Result<(), Refusal> {
    let bad = |value: &str| {
        Refusal::new(
            "cgroup format",
            format!("--cgroup {value:?} does not split into exactly two parts"),
        )
    };
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "--cgroup" {
            let value = argv
                .get(i + 1)
                .ok_or_else(|| Refusal::new("cgroup format", "--cgroup has no value"))?;
            let parts: Vec<&str> = value.split('=').collect();
            if parts.len() != 2 || parts[1].is_empty() {
                return Err(bad(value));
            }
            let file = Path::new(parts[0]);
            if file.components().any(|c| {
                matches!(
                    c,
                    Component::CurDir | Component::ParentDir | Component::RootDir
                )
            }) || parts[0].is_empty()
            {
                return Err(Refusal::new(
                    "cgroup format",
                    format!("{:?} is not a cgroup file name", parts[0]),
                ));
            }
            i += 1;
        }
        i += 1;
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
