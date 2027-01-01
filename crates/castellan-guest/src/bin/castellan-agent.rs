//! The guest agent shipped inside every isolate.
//!
//! ```text
//! castellan-agent [--port N] [--fd N]
//!                 [--machine-id-path PATH --agent-identity-path PATH]
//!                 [--cgroup-root PATH] [--require-cgroup]
//! ```
//!
//! Environment equivalents: `CASTELLAN_GUEST_PORT` (default `1024`), `CASTELLAN_MACHINE_ID_PATH`,
//! `CASTELLAN_AGENT_IDENTITY_PATH` and `CASTELLAN_CGROUP_ROOT`.
//!
//! Listens on AF_VSOCK and serves one node connection at a time. `--fd N` is the test seam: serve
//! one connection on an inherited Unix stream instead of listening, so the hosted gate can run the
//! real binary over a socketpair (it has no vsock device). When both identity paths are
//! configured, `RESET_IDENTITY` uses [`castellan_guest::server::FileIdentityHooks`] (ADR 0011,
//! O5); when omitted, hooks stay [`castellan_guest::server::Unwired`]. `QUIESCE` stays
//! `UNIMPLEMENTED` until `fs-quiesced` exists.
//!
//! `SIGTERM` and `SIGINT` stop the agent in order (ADR 0016, decision 1): every live exec ends the
//! way its deadline ends it so its frame still goes out, new requests are refused, and the process
//! exits 0 as soon as no work is live, at the latest 4 s after the signal. See
//! [`castellan_guest::stop`].
//!
//! With `--cgroup-root` every exec runs in a cgroup v2 of its own under that directory and is
//! killed with `cgroup.kill` at the end (ADR 0015). The image must mount cgroup v2 above that
//! directory, and the agent must be allowed to create cgroups under it. The root is a directory
//! below the mount, never the mount itself, which has no `cgroup.kill`. With `--require-cgroup`
//! a root that fails the startup checks stops the agent instead of falling back to the `/proc`
//! sweep.

#[cfg(target_os = "linux")]
fn main() {
    use castellan_guest::proto::QuiesceAction;
    use castellan_guest::server::{FileIdentityHooks, GuestHooks, Policy, Refusal, Unwired, serve};
    use castellan_guest::stop;
    use castellan_guest::vsock;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::path::PathBuf;

    enum AgentHooks {
        Unwired(Unwired),
        File(FileIdentityHooks),
    }

    impl GuestHooks for AgentHooks {
        fn reset_identity(&self) -> Result<(), Refusal> {
            match self {
                AgentHooks::Unwired(h) => h.reset_identity(),
                AgentHooks::File(h) => h.reset_identity(),
            }
        }

        fn quiesce(&self, action: QuiesceAction) -> Result<(), Refusal> {
            match self {
                AgentHooks::Unwired(h) => h.quiesce(action),
                AgentHooks::File(h) => h.quiesce(action),
            }
        }
    }

    let mut port = std::env::var("CASTELLAN_GUEST_PORT")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(1024);
    let mut machine_id_path = std::env::var_os("CASTELLAN_MACHINE_ID_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut agent_identity_path = std::env::var_os("CASTELLAN_AGENT_IDENTITY_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut cgroup_root = std::env::var_os("CASTELLAN_CGROUP_ROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut require_cgroup = false;
    let mut conn_fd: Option<i32> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--port" {
            match args.next().and_then(|p| p.parse::<u32>().ok()) {
                Some(p) => port = p,
                None => {
                    eprintln!("castellan-agent: --port needs a number");
                    std::process::exit(2);
                }
            }
        } else if arg == "--machine-id-path" {
            match args.next() {
                Some(p) if !p.is_empty() => machine_id_path = Some(PathBuf::from(p)),
                _ => {
                    eprintln!("castellan-agent: --machine-id-path needs a path");
                    std::process::exit(2);
                }
            }
        } else if arg == "--agent-identity-path" {
            match args.next() {
                Some(p) if !p.is_empty() => agent_identity_path = Some(PathBuf::from(p)),
                _ => {
                    eprintln!("castellan-agent: --agent-identity-path needs a path");
                    std::process::exit(2);
                }
            }
        } else if arg == "--cgroup-root" {
            match args.next() {
                Some(p) if !p.is_empty() => cgroup_root = Some(PathBuf::from(p)),
                _ => {
                    eprintln!("castellan-agent: --cgroup-root needs a path");
                    std::process::exit(2);
                }
            }
        } else if arg == "--fd" {
            match args.next().and_then(|p| p.parse::<i32>().ok()) {
                Some(fd) if fd >= 0 => conn_fd = Some(fd),
                _ => {
                    eprintln!("castellan-agent: --fd needs a descriptor number");
                    std::process::exit(2);
                }
            }
        } else if arg == "--require-cgroup" {
            require_cgroup = true;
        } else {
            eprintln!("castellan-agent: unknown argument {arg:?}");
            std::process::exit(2);
        }
    }

    if let Err(e) = stop::install() {
        eprintln!("castellan-agent: cannot install the stop signal handlers: {e}");
        std::process::exit(1);
    }
    if let Err(e) = stop::start_watchdog() {
        eprintln!("castellan-agent: no stop watchdog ({e}); a stop will not end the process");
    }

    let hooks = match (machine_id_path, agent_identity_path) {
        (Some(m), Some(a)) => {
            let valid = |p: &std::path::Path| {
                p.is_absolute()
                    && !p
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
            };
            if !valid(&m) || !valid(&a) || m == a {
                eprintln!(
                    "castellan-agent: identity paths must be distinct absolute paths without '..'"
                );
                std::process::exit(2);
            }
            AgentHooks::File(FileIdentityHooks {
                machine_id_path: m,
                agent_identity_path: a,
            })
        }
        (None, None) => AgentHooks::Unwired(Unwired),
        _ => {
            eprintln!(
                "castellan-agent: both --machine-id-path and --agent-identity-path must be set together"
            );
            std::process::exit(2);
        }
    };

    let mut policy = Policy {
        require_cgroup,
        ..Policy::default()
    };
    if let Some(root) = cgroup_root {
        match castellan_guest::exec::CgroupBase::open(root) {
            Ok(base) => {
                // A previous agent may have died with an exec still running: kill and remove what
                // it left, and say so when something would not go. A base that cannot be listed
                // is not "nothing stale": under --require-cgroup that stops the agent.
                match base.sweep_stale() {
                    Ok(stale) => {
                        for left in stale {
                            eprintln!(
                                "castellan-agent: stale exec cgroup not removed: {}",
                                left.display()
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "castellan-agent: stale exec cgroup scan failed under {}: {e}",
                            base.root().display()
                        );
                        if require_cgroup {
                            std::process::exit(1);
                        }
                    }
                }
                eprintln!(
                    "castellan-agent: one cgroup v2 per exec under {}",
                    base.root().display()
                );
                policy.cgroup = Some(base);
            }
            Err(e) if require_cgroup => {
                eprintln!("castellan-agent: --require-cgroup: unusable cgroup root: {e}");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!(
                    "castellan-agent: no cgroup per exec ({e}); the /proc sweep is the fallback"
                );
            }
        }
    } else if require_cgroup {
        eprintln!("castellan-agent: --require-cgroup needs --cgroup-root");
        std::process::exit(2);
    } else {
        eprintln!("castellan-agent: no cgroup per exec; the /proc sweep is the fallback");
    }
    if let Some(fd) = conn_fd {
        // Test seam: one connection on an inherited Unix stream, no vsock. It serves that one
        // connection and never accepts another: after a stop the watchdog ends the process, and
        // when the connection ends without one the agent exits here.
        //
        // Close-on-exec first: the connection is the agent's own, and no command it runs may
        // inherit it (a command would keep the node's connection open after the agent is gone).
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            eprintln!(
                "castellan-agent: cannot set close-on-exec on --fd {fd}: {}",
                std::io::Error::last_os_error()
            );
            std::process::exit(1);
        }
        let mut conn = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
        if let Err(e) = serve(&mut conn, &hooks, &policy) {
            eprintln!("castellan-agent: connection ended: {e}");
        }
        if stop::stopped() {
            wait_for_watchdog();
        }
        std::process::exit(0);
    }
    let listener = match vsock::Listener::bind(port) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("castellan-agent: cannot listen on vsock port {port}: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("castellan-agent: listening on vsock port {port}");
    loop {
        // The accept loop polls the stop pipe before each accept, so a stop while it waits is
        // seen. `accept` itself can still block (a connection taken between the poll and the
        // accept, or a foreign CID it closes and loops on): the watchdog is what ends the
        // process then (ADR 0016).
        match stop::wait_readable(listener.as_raw_fd()) {
            Ok(false) => {}
            Ok(true) => wait_for_watchdog(),
            Err(e) => {
                eprintln!("castellan-agent: poll failed: {e}");
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }
        }
        let mut conn = match listener.accept() {
            Ok(c) => c,
            Err(e) => {
                // A failed accept must not end the agent: the node can retry.
                eprintln!("castellan-agent: accept failed: {e}");
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }
        };
        // A node that stops reading must not keep a child alive past its deadline: `serve` bounds
        // every reply write (exec replies by the exec deadline plus the 5 s write bound, during
        // which the child may still be alive; the rest by that fixed bound) and drops the
        // connection when a write times out.
        if let Err(e) = serve(&mut conn, &hooks, &policy) {
            eprintln!("castellan-agent: connection ended: {e}");
        }
    }
}

/// After a stop the watchdog ends the process (`process::exit(0)`); the main thread only waits
/// for it, so the exit path stays in one place.
#[cfg(target_os = "linux")]
fn wait_for_watchdog() -> ! {
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("castellan-agent speaks AF_VSOCK: it only builds for Linux (x86_64/aarch64 musl)");
    std::process::exit(1);
}
