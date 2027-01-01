//! Run the castellan-image rootfs assembly plan in one `fakeroot` session (ADR 0017 decision 2).
//!
//! ```text
//! castellan-assemble --squashfs PATH --init PATH --agent PATH
//!                    --work-dir PATH --output PATH --size-mib N
//! ```

use std::path::PathBuf;
use std::process::Command;

use castellan_image::pins::{AssemblySpec, plan_rootfs_assembly};

fn need(args: &mut impl Iterator<Item = String>, flag: &str) -> String {
    match args.next() {
        Some(v) if !v.is_empty() => v,
        _ => {
            eprintln!("castellan-assemble: {flag} needs a value");
            std::process::exit(2);
        }
    }
}

fn main() {
    let mut squashfs = None;
    let mut init = None;
    let mut agent = None;
    let mut work_dir = None;
    let mut output = None;
    let mut size_mib = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--squashfs" => squashfs = Some(PathBuf::from(need(&mut args, &arg))),
            "--init" => init = Some(PathBuf::from(need(&mut args, &arg))),
            "--agent" => agent = Some(PathBuf::from(need(&mut args, &arg))),
            "--work-dir" => work_dir = Some(PathBuf::from(need(&mut args, &arg))),
            "--output" => output = Some(PathBuf::from(need(&mut args, &arg))),
            "--size-mib" => {
                let value = need(&mut args, &arg);
                match value.parse::<u32>() {
                    Ok(n) => size_mib = Some(n),
                    Err(_) => {
                        eprintln!("castellan-assemble: --size-mib needs a number");
                        std::process::exit(2);
                    }
                }
            }
            other => {
                eprintln!("castellan-assemble: unknown argument {other:?}");
                std::process::exit(2);
            }
        }
    }
    let missing = |flag: &str| -> ! {
        eprintln!("castellan-assemble: {flag} is required");
        std::process::exit(2);
    };
    let spec = AssemblySpec {
        squashfs_path: squashfs.unwrap_or_else(|| missing("--squashfs")),
        guest_init_binary: init.unwrap_or_else(|| missing("--init")),
        guest_agent_binary: agent.unwrap_or_else(|| missing("--agent")),
        work_dir: work_dir.unwrap_or_else(|| missing("--work-dir")),
        output_ext4: output.unwrap_or_else(|| missing("--output")),
        rootfs_size_mib: size_mib.unwrap_or_else(|| missing("--size-mib")),
    };
    let plan = match plan_rootfs_assembly(&spec) {
        Ok(plan) => plan,
        Err(e) => {
            eprintln!("castellan-assemble: {e}");
            std::process::exit(1);
        }
    };
    let argv = plan.fakeroot_command();
    match Command::new(&argv[0]).args(&argv[1..]).status() {
        Ok(status) if status.success() => {}
        Ok(status) => {
            eprintln!("castellan-assemble: fakeroot session failed: {status}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("castellan-assemble: cannot run fakeroot: {e}");
            std::process::exit(1);
        }
    }
}
