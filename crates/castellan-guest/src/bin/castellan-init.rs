//! `castellan-init`: the minimal PID 1 for the guest image (ADR 0015, decision 3).
//!
//! Runs `ARGV...` as its only planned child, reaps orphans, forwards `SIGTERM`/`SIGINT`, and exits
//! with the child's status (or ends the machine when PID 1). Linux only: it needs
//! `PR_SET_CHILD_SUBREAPER` and `/proc`.

#[cfg(target_os = "linux")]
fn main() {
    let argv: Vec<_> = std::env::args_os().skip(1).collect();
    castellan_guest::init::run(&argv);
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("castellan-init needs Linux (PR_SET_CHILD_SUBREAPER and /proc)");
    std::process::exit(1);
}
