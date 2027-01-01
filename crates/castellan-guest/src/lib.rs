//! Castellan guest agent (slice A0, offline half).
//!
//! A small shared protocol library plus a guest binary. The node is the trusted side, the guest
//! is not: the node client bounds everything it accepts, and the guest bounds everything it
//! allocates and reports. Nothing here is a safety decision — see `docs/concept.md` §9
//! ("Hostile guest").

pub mod client;
pub mod exec;
#[cfg(target_os = "linux")]
pub mod file_child;
pub mod init;
pub mod proto;
pub mod server;
pub mod stop;

#[cfg(target_os = "linux")]
pub mod vsock;

pub use client::{Client, ExecOutcome, Limits, Transport};
pub use proto::{ExecReq, QuiesceAction};
pub use server::{GuestHooks, Policy, Refusal, Unwired, serve};
