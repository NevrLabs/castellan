//! AF_VSOCK listener for the Firecracker guest. Linux only.
//!
//! Compiled by the musl cross build; A0's live half is what actually accepts a connection.
//! Everything above this file is transport-agnostic (`Read + Write`), so the tests run the same
//! protocol over a socketpair on macOS.
//!
//! The listener accepts only `VMADDR_CID_HOST`: a process inside the guest (or a second tenant)
//! must not be able to take the agent's single connection slot.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

const BACKLOG: i32 = 8;

/// A bound vsock listener.
pub struct Listener(OwnedFd);

impl Listener {
    pub fn bind(port: u32) -> io::Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let addr = libc::sockaddr_vm {
            svm_family: libc::AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: libc::VMADDR_CID_ANY,
            svm_zero: [0; 4],
        };
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let rc = unsafe { libc::listen(fd.as_raw_fd(), BACKLOG) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Listener(fd))
    }

    /// Accept the next connection from the host CID, closing anything else.
    pub fn accept(&self) -> io::Result<Stream> {
        loop {
            let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
            let rc = unsafe {
                libc::accept4(
                    self.0.as_raw_fd(),
                    (&mut addr as *mut libc::sockaddr_vm).cast::<libc::sockaddr>(),
                    &mut len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let fd = unsafe { OwnedFd::from_raw_fd(rc) };
            if addr.svm_cid != libc::VMADDR_CID_HOST {
                // Not the node: drop it, never serve it.
                continue;
            }
            return Ok(Stream(File::from(fd)));
        }
    }
}

impl AsRawFd for Listener {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

/// One accepted vsock connection.
pub struct Stream(File);

impl AsRawFd for Stream {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

impl Stream {
    /// Bound a read in wall-clock time. `None` clears the timeout.
    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        timeout(self.0.as_raw_fd(), libc::SO_RCVTIMEO, d)
    }

    /// Bound a write in wall-clock time. `None` clears the timeout.
    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        timeout(self.0.as_raw_fd(), libc::SO_SNDTIMEO, d)
    }
}

fn timeout(fd: libc::c_int, option: libc::c_int, d: Option<Duration>) -> io::Result<()> {
    let tv = match d {
        Some(d) => libc::timeval {
            tv_sec: d.as_secs() as _,
            tv_usec: d.subsec_micros() as _,
        },
        // Zero is "no timeout" for SO_RCVTIMEO/SO_SNDTIMEO.
        None => libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl crate::client::Transport for Stream {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}
