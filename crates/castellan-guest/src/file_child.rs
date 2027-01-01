//! Transfer child for put/get under the exec uid (O6b, ADR 0016).
//!
//! The agent spawns its own binary with `--transfer put|get ...`; the drop happens in `pre_exec`
//! with the same [`crate::exec::drop_exec_uid`] hook as an exec, and the transfer child runs
//! single-threaded Rust from the start. The agent itself never opens the workspace as root.

use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// A stopped transfer child is killed after this bound (the node's 30 s transfer budget); the
/// node sees an IO error for the put/get instead of a hang. A killed put child leaves its temp
/// file. Transfers join no cgroup, so this is their only bound.
const TRANSFER_WAIT: Duration = Duration::from_secs(30);
/// An abort (a stop or a dropped sink) waits this long for the child to remove its temp file,
/// then kills it; this stays inside the stop grace.
const ABORT_WAIT: Duration = Duration::from_secs(2);
const POLL_STEP: Duration = Duration::from_millis(20);

fn poll_fd(fd: RawFd, events: i16, timeout: Duration) -> io::Result<bool> {
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    let mut p = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut p, 1, ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        return Ok(rc > 0);
    }
}

fn wait_bounded(mut child: Child, grace: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + grace;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let kill_deadline = Instant::now() + Duration::from_secs(1);
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                if Instant::now() >= kill_deadline {
                    crate::exec::reap_in_background(child);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "transfer child did not exit",
                    ));
                }
                std::thread::sleep(POLL_STEP);
            }
        }
        std::thread::sleep(POLL_STEP);
    }
}

fn read_exact_bounded<R: Read + AsRawFd>(r: &mut R, buf: &mut [u8]) -> io::Result<()> {
    if !poll_fd(r.as_raw_fd(), libc::POLLIN, TRANSFER_WAIT)? {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "transfer child stopped",
        ));
    }
    r.read_exact(buf)
}

fn transfer_command(bin: &Path, args: &[&str], uid: u32, gid: u32, home: Option<&str>) -> Command {
    let mut cmd = Command::new(bin);
    cmd.arg("--transfer").args(args);
    cmd.env_clear();
    if let Some(home) = home {
        cmd.env("HOME", home);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || crate::exec::drop_exec_uid(uid, gid));
    }
    cmd
}

/// A put transfer child: reads bytes from stdin into its temp file, then commits only after the
/// commit byte and an exact byte count. Closing stdin without the commit byte aborts and unlinks.
pub(crate) struct PutChild {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    finished: bool,
}

impl PutChild {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn(
        bin: &Path,
        target: &Path,
        temp: &Path,
        mode: u32,
        len: u64,
        uid: u32,
        gid: u32,
        home: Option<&str>,
    ) -> io::Result<Self> {
        let temp_s = temp.to_string_lossy().into_owned();
        let target_s = target.to_string_lossy().into_owned();
        let mode_s = mode.to_string();
        let len_s = len.to_string();
        let args = [
            "put",
            temp_s.as_str(),
            target_s.as_str(),
            mode_s.as_str(),
            len_s.as_str(),
        ];
        let mut cmd = transfer_command(bin, &args, uid, gid, home);
        cmd.stderr(Stdio::null());
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let nonblocking = match &stdin {
            Some(stdin) => crate::exec::set_nonblocking(stdin.as_raw_fd()),
            None => Ok(()),
        };
        if let Err(e) = nonblocking {
            let _ = child.kill();
            let _ = wait_bounded(child, ABORT_WAIT);
            return Err(e);
        }
        Ok(PutChild {
            child: Some(child),
            stdin,
            stdout,
            finished: false,
        })
    }

    fn kill_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = wait_bounded(child, ABORT_WAIT);
        }
    }

    pub(crate) fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let fd = self
            .stdin
            .as_ref()
            .ok_or_else(|| io::Error::other("put transfer stdin closed"))?
            .as_raw_fd();
        let mut off = 0usize;
        while off < data.len() {
            let n = unsafe {
                libc::write(
                    fd,
                    data[off..].as_ptr().cast::<libc::c_void>(),
                    data.len() - off,
                )
            };
            if n > 0 {
                off += n as usize;
                continue;
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "put transfer pipe closed",
                ));
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == io::ErrorKind::WouldBlock {
                if !poll_fd(fd, libc::POLLOUT, TRANSFER_WAIT)? {
                    self.kill_wait();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "put transfer child stopped",
                    ));
                }
                continue;
            }
            return Err(e);
        }
        Ok(())
    }

    /// Read the child's real status after a failed write (for example EACCES opening its temp
    /// file) instead of reporting the resulting broken pipe.
    pub(crate) fn failed(&mut self) -> io::Result<()> {
        self.finished = true;
        self.stdin.take();
        let mut status = [0u8; 4];
        let read = match self.stdout.as_mut() {
            Some(stdout) => read_exact_bounded(stdout, &mut status),
            None => Err(io::Error::other("put transfer stdout closed")),
        };
        if let Err(e) = read {
            self.kill_wait();
            return Err(e);
        }
        let wait = match self.child.take() {
            Some(child) => wait_bounded(child, TRANSFER_WAIT),
            None => Err(io::Error::other("put transfer child missing")),
        };
        let _ = wait?;
        let status = i32::from_ne_bytes(status);
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<()> {
        self.finished = true;
        match self.write(&[1]) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
            Err(e) => {
                self.kill_wait();
                return Err(e);
            }
        }
        self.stdin.take();
        let mut status = [0u8; 4];
        let read = match self.stdout.as_mut() {
            Some(stdout) => read_exact_bounded(stdout, &mut status),
            None => Err(io::Error::other("put transfer stdout closed")),
        };
        if let Err(e) = read {
            self.kill_wait();
            return Err(e);
        }
        let wait = match self.child.take() {
            Some(child) => wait_bounded(child, TRANSFER_WAIT),
            None => Err(io::Error::other("put transfer child missing")),
        };
        let wait = wait?;
        let status = i32::from_ne_bytes(status);
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if !wait.success() {
            return Err(io::Error::other("put transfer child failed"));
        }
        Ok(())
    }
}

impl Drop for PutChild {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.stdin.take();
        if let Some(child) = self.child.take() {
            let _ = wait_bounded(child, ABORT_WAIT);
        }
        self.stdout.take();
    }
}

/// A get transfer child: its header and final errno travel on stderr, its file bytes on stdout.
pub(crate) struct GetChild {
    child: Option<Child>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    finished: bool,
}

pub(crate) struct GetHeader {
    pub kind: i32,
    pub errno: i32,
    pub len: u64,
}

impl GetChild {
    pub(crate) fn spawn(
        bin: &Path,
        path: &Path,
        uid: u32,
        gid: u32,
        home: Option<&str>,
    ) -> io::Result<Self> {
        let path_s = path.to_string_lossy().into_owned();
        let args = ["get", path_s.as_str()];
        let mut cmd = transfer_command(bin, &args, uid, gid, home);
        cmd.stdin(Stdio::null());
        let mut child = cmd.spawn()?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        Ok(GetChild {
            child: Some(child),
            stdout,
            stderr,
            finished: false,
        })
    }

    fn kill_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = wait_bounded(child, ABORT_WAIT);
        }
    }

    pub(crate) fn header(&mut self) -> io::Result<GetHeader> {
        let fd = self
            .stderr
            .as_ref()
            .ok_or_else(|| io::Error::other("get transfer stderr closed"))?
            .as_raw_fd();
        if !poll_fd(fd, libc::POLLIN, TRANSFER_WAIT)? {
            self.kill_wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "get transfer child stopped",
            ));
        }
        let mut bytes = [0u8; 16];
        let stderr = self
            .stderr
            .as_mut()
            .ok_or_else(|| io::Error::other("get transfer stderr closed"))?;
        read_exact_bounded(stderr, &mut bytes)?;
        let kind = i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let errno = i32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&bytes[8..16]);
        Ok(GetHeader {
            kind,
            errno,
            len: u64::from_ne_bytes(len_bytes),
        })
    }

    pub(crate) fn read_data(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let fd = self
            .stdout
            .as_ref()
            .ok_or_else(|| io::Error::other("get transfer stdout closed"))?
            .as_raw_fd();
        if !poll_fd(fd, libc::POLLIN, TRANSFER_WAIT)? {
            self.kill_wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "get transfer child stopped",
            ));
        }
        let stdout = self
            .stdout
            .as_mut()
            .ok_or_else(|| io::Error::other("get transfer stdout closed"))?;
        loop {
            match stdout.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    pub(crate) fn finish(mut self) -> io::Result<i32> {
        self.finished = true;
        let fd = self
            .stderr
            .as_ref()
            .ok_or_else(|| io::Error::other("get transfer stderr closed"))?
            .as_raw_fd();
        if !poll_fd(fd, libc::POLLIN, TRANSFER_WAIT)? {
            self.kill_wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "get transfer child stopped",
            ));
        }
        let mut status = [0u8; 4];
        let read = match self.stderr.as_mut() {
            Some(stderr) => read_exact_bounded(stderr, &mut status),
            None => Err(io::Error::other("get transfer stderr closed")),
        };
        if let Err(e) = read {
            self.kill_wait();
            return Err(e);
        }
        let wait = match self.child.take() {
            Some(child) => wait_bounded(child, TRANSFER_WAIT),
            None => Err(io::Error::other("get transfer child missing")),
        };
        let wait = wait?;
        let status = i32::from_ne_bytes(status);
        if !wait.success() && status == 0 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(status)
    }
}

impl Drop for GetChild {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.kill_wait();
        self.stdout.take();
        self.stderr.take();
    }
}

fn header_bytes(kind: i32, errno: i32, len: u64) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&kind.to_ne_bytes());
    bytes[4..8].copy_from_slice(&errno.to_ne_bytes());
    bytes[8..16].copy_from_slice(&len.to_ne_bytes());
    bytes
}

fn write_put_status(status: i32) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(&status.to_ne_bytes());
    let _ = out.flush();
}

fn put_transfer(temp: &str, target: &str, mode: u32, len: u64) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temp)?;
    let result = (|| -> io::Result<()> {
        file.set_permissions(Permissions::from_mode(mode & 0o777))?;
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        let mut buf = [0u8; 8192];
        let mut total = 0u64;
        while total < len {
            let want = (len - total).min(buf.len() as u64) as usize;
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short put stream",
                ));
            }
            file.write_all(&buf[..n])?;
            total += n as u64;
        }
        let mut commit = [0u8; 1];
        reader.read_exact(&mut commit)?;
        if commit[0] != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "put aborted"));
        }
        file.sync_all()?;
        std::fs::rename(temp, target)?;
        if let Some(dir) = Path::new(target)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    drop(file);
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}

fn get_transfer(path: &str) -> i32 {
    let mut errout = io::stderr().lock();
    let mut out = io::stdout().lock();
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) => {
            let _ = errout.write_all(&header_bytes(1, e.raw_os_error().unwrap_or(libc::EIO), 0));
            let _ = errout.flush();
            return 1;
        }
    };
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(e) => {
            let _ = errout.write_all(&header_bytes(1, e.raw_os_error().unwrap_or(libc::EIO), 0));
            let _ = errout.flush();
            return 1;
        }
    };
    if !meta.file_type().is_file() {
        let _ = errout.write_all(&header_bytes(2, 0, 0));
        let _ = errout.flush();
        return 1;
    }
    let len = meta.len();
    if errout
        .write_all(&header_bytes(0, 0, len))
        .and_then(|_| errout.flush())
        .is_err()
    {
        return 1;
    }
    let mut reader = file.take(len);
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    let mut final_err = 0;
    while total < len {
        let want = (len - total).min(buf.len() as u64) as usize;
        match reader.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if out.write_all(&buf[..n]).is_err() {
                    return 1;
                }
                total += n as u64;
            }
            Err(e) => {
                final_err = e.raw_os_error().unwrap_or(libc::EIO);
                break;
            }
        }
    }
    let _ = out.flush();
    let _ = errout.write_all(&final_err.to_ne_bytes());
    let _ = errout.flush();
    if final_err == 0 { 0 } else { 1 }
}

/// Entry point for `castellan-agent --transfer ...`, run as the dropped exec uid.
pub fn transfer_main(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("put") => {
            if args.len() != 5 {
                write_put_status(libc::EINVAL);
                return 2;
            }
            let mode: u32 = match args[3].parse() {
                Ok(mode) => mode,
                Err(_) => {
                    write_put_status(libc::EINVAL);
                    return 2;
                }
            };
            let len: u64 = match args[4].parse() {
                Ok(len) => len,
                Err(_) => {
                    write_put_status(libc::EINVAL);
                    return 2;
                }
            };
            match put_transfer(&args[1], &args[2], mode, len) {
                Ok(()) => {
                    write_put_status(0);
                    0
                }
                Err(e) => {
                    write_put_status(e.raw_os_error().unwrap_or(libc::EIO));
                    1
                }
            }
        }
        Some("get") => {
            if args.len() != 2 {
                let mut errout = io::stderr().lock();
                let _ = errout.write_all(&header_bytes(3, libc::EINVAL, 0));
                let _ = errout.flush();
                return 2;
            }
            get_transfer(&args[1])
        }
        _ => 2,
    }
}
