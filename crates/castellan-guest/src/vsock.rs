//! AF_VSOCK listener for the Firecracker guest. Linux only.
//!
//! Compiled by the musl cross build; A0's live half is what actually accepts a connection.
//! Everything above this file is transport-agnostic (`Read + Write`), so the tests run the same
//! protocol over a socketpair on macOS.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// `AF_VSOCK`, stable since Linux 4.8. Not in every libc version, so it is named here.
const AF_VSOCK: i32 = 40;
const SOCK_CLOEXEC: i32 = 0o2000000;
/// `VMADDR_CID_ANY`: bind on every CID, which is what a guest wants.
const VMADDR_CID_ANY: u32 = u32::MAX;
const BACKLOG: i32 = 8;

#[repr(C)]
struct SockaddrVm {
    family: u16,
    reserved: u16,
    port: u32,
    cid: u32,
    zero: [u8; 4],
}

fn last_err<T>(rc: T) -> io::Result<T>
where
    T: PartialOrd + Default + Copy,
{
    if rc < T::default() {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// A bound vsock listener.
pub struct Listener(OwnedFd);

impl Listener {
    pub fn bind(port: u32) -> io::Result<Self> {
        let fd = last_err(unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | SOCK_CLOEXEC, 0) })?;
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let addr = SockaddrVm {
            family: AF_VSOCK as u16,
            reserved: 0,
            port,
            cid: VMADDR_CID_ANY,
            zero: [0; 4],
        };
        last_err(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const SockaddrVm).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
            )
        })?;
        last_err(unsafe { libc::listen(fd.as_raw_fd(), BACKLOG) })?;
        Ok(Listener(fd))
    }

    pub fn accept(&self) -> io::Result<Stream> {
        let rc = last_err(unsafe {
            libc::accept4(
                self.0.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                SOCK_CLOEXEC,
            )
        })?;
        Ok(Stream(unsafe { OwnedFd::from_raw_fd(rc) }))
    }
}

/// One accepted vsock connection.
pub struct Stream(OwnedFd);

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let rc = unsafe {
                libc::read(
                    self.0.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len() as libc::size_t,
                )
            };
            if rc >= 0 {
                return Ok(rc as usize);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let rc = unsafe {
                libc::write(
                    self.0.as_raw_fd(),
                    buf.as_ptr().cast(),
                    buf.len() as libc::size_t,
                )
            };
            if rc >= 0 {
                return Ok(rc as usize);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
