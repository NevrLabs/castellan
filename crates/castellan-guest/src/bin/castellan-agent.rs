//! The guest agent shipped inside every isolate.
//!
//! ```text
//! castellan-agent [--port N]      # or CASTELLAN_GUEST_PORT, default 1024
//! ```
//!
//! Listens on AF_VSOCK and serves one node connection at a time. The hooks have no real
//! implementation in A0: identity reset's consumer is A3's branch path, and quiesce's is
//! `fs-quiesced` capture. They refuse rather than pretend.

#[cfg(target_os = "linux")]
fn main() {
    use castellan_guest::server::{Policy, Unwired, serve};
    use castellan_guest::vsock;
    use std::time::Duration;

    let mut port = std::env::var("CASTELLAN_GUEST_PORT")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(1024);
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
        } else {
            eprintln!("castellan-agent: unknown argument {arg:?}");
            std::process::exit(2);
        }
    }

    let listener = match vsock::Listener::bind(port) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("castellan-agent: cannot listen on vsock port {port}: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("castellan-agent: listening on vsock port {port}");

    let hooks = Unwired;
    let policy = Policy::default();
    loop {
        let mut conn = match listener.accept() {
            Ok(c) => c,
            Err(e) => {
                // A failed accept must not end the agent: the node can retry.
                eprintln!("castellan-agent: accept failed: {e}");
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }
        };
        // A node that stops reading must not keep a child alive past its deadline: every frame
        // write gives up after this bound, which ends the connection. Without the bound the
        // connection would be served unbounded, so a failure to set it drops the connection.
        if let Err(e) = conn.set_write_timeout(Some(Duration::from_secs(5))) {
            eprintln!("castellan-agent: cannot set write timeout, dropping the connection: {e}");
            continue;
        }
        if let Err(e) = serve(&mut conn, &hooks, &policy) {
            eprintln!("castellan-agent: connection ended: {e}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("castellan-agent speaks AF_VSOCK: it only builds for Linux (x86_64/aarch64 musl)");
    std::process::exit(1);
}
