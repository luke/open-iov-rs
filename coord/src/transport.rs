//! Admin Unix domain socket (`0600`) and Linux `AF_VSOCK` guest RPC server.

use crate::sysfs::MdevBackend;
use crate::{CoordError, Coordinator};
#[cfg(any(target_os = "linux", test))]
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(any(target_os = "linux", test))]
use std::sync::Mutex;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Maximum RPC request line length in bytes (64 KiB).
pub const MAX_RPC_LINE_BYTES: usize = 65_536;

/// Maximum concurrent RPC client connections.
pub const MAX_CONCURRENT_CONNS: usize = 32;

/// Maximum concurrent `AF_VSOCK` connections allowed per guest CID (`F-1`).
pub const MAX_CONNS_PER_CID: usize = 4;

/// Maximum wall-clock duration allowed to receive one complete request line (`F-1`).
pub const MAX_LINE_DEADLINE: Duration = Duration::from_secs(5);

/// Maximum consecutive empty or timed-out/malformed reads before disconnecting (`F-1`).
pub const MAX_CONSEC_EMPTY_OR_ERR: usize = 8;

unsafe extern "C" {
    fn umask(mask: u32) -> u32;
}

struct ConnGuard(Arc<AtomicUsize>);

impl ConnGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        loop {
            let cur = counter.load(Ordering::Acquire);
            if cur >= MAX_CONCURRENT_CONNS {
                return None;
            }
            let next = cur.saturating_add(1);
            if counter
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(Self(Arc::clone(counter)));
            }
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(any(target_os = "linux", test))]
struct CidConnGuard {
    cid: u32,
    counts: Arc<Mutex<BTreeMap<u32, usize>>>,
}

#[cfg(any(target_os = "linux", test))]
impl CidConnGuard {
    fn try_acquire(counts: &Arc<Mutex<BTreeMap<u32, usize>>>, cid: u32) -> Option<Self> {
        let mut map = counts.lock().ok()?;
        let cur = map.get(&cid).copied().unwrap_or(0);
        if cur >= MAX_CONNS_PER_CID {
            return None;
        }
        map.insert(cid, cur.saturating_add(1));
        Some(Self {
            cid,
            counts: Arc::clone(counts),
        })
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for CidConnGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.counts.lock() {
            if let Some(cur) = map.get_mut(&self.cid) {
                if *cur <= 1 {
                    map.remove(&self.cid);
                } else {
                    *cur = cur.saturating_sub(1);
                }
            }
        }
    }
}

enum LineReadStatus {
    Line,
    Eof,
    TooLong,
    TimedOut,
    Err,
}

fn read_line_capped_deadline<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    deadline: Instant,
) -> LineReadStatus {
    out.clear();
    loop {
        if Instant::now() >= deadline {
            return LineReadStatus::TimedOut;
        }
        let chunk = match reader.fill_buf() {
            Ok([]) => {
                return if out.is_empty() {
                    LineReadStatus::Eof
                } else {
                    LineReadStatus::Line
                };
            }
            Ok(bytes) => bytes,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return LineReadStatus::TimedOut;
                }
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return LineReadStatus::Err,
        };
        let nl_pos = chunk.iter().position(|&b| b == b'\n');
        let take = nl_pos.map_or(chunk.len(), |i| i.saturating_add(1));
        let new_len = out.len().saturating_add(take);
        if new_len > MAX_RPC_LINE_BYTES {
            reader.consume(take);
            return LineReadStatus::TooLong;
        }
        if let Some(slice) = chunk.get(..take) {
            out.extend_from_slice(slice);
        }
        reader.consume(take);
        if nl_pos.is_some() {
            return LineReadStatus::Line;
        }
    }
}

fn serve_stream<B, R, W>(
    coord: &Coordinator<B>,
    mut reader: BufReader<R>,
    mut writer: W,
    is_admin: bool,
    peer_cid: Option<u32>,
) where
    B: MdevBackend,
    R: Read,
    W: Write,
{
    let mut buf = Vec::with_capacity(512);
    let mut consec_bad: usize = 0;
    while let Some(deadline) = Instant::now().checked_add(MAX_LINE_DEADLINE) {
        match read_line_capped_deadline(&mut reader, &mut buf, deadline) {
            LineReadStatus::Eof | LineReadStatus::TimedOut | LineReadStatus::Err => break,
            LineReadStatus::TooLong => {
                let _ = writer.write_all(
                    b"{\"ok\":false,\"code\":\"EMSGSIZE\",\"error\":\"RPC line exceeds 64 KiB\"}\n",
                );
                let _ = writer.flush();
                break;
            }
            LineReadStatus::Line => {}
        }
        let Ok(line) = core::str::from_utf8(&buf) else {
            consec_bad = consec_bad.saturating_add(1);
            let _ = writer.write_all(
                b"{\"ok\":false,\"code\":\"EINVAL\",\"error\":\"invalid UTF-8 in RPC line\"}\n",
            );
            let _ = writer.flush();
            if consec_bad >= MAX_CONSEC_EMPTY_OR_ERR {
                break;
            }
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            consec_bad = consec_bad.saturating_add(1);
            if consec_bad >= MAX_CONSEC_EMPTY_OR_ERR {
                break;
            }
            continue;
        }
        consec_bad = 0;
        let resp = if is_admin {
            coord.handle_rpc(trimmed, true, None)
        } else if let Some(cid) = peer_cid {
            coord.handle_rpc_for_cid(trimmed, cid)
        } else {
            break;
        };
        if writer.write_all(resp.as_bytes()).is_err()
            || writer.write_all(b"\n").is_err()
            || writer.flush().is_err()
        {
            break;
        }
    }
}

fn spawn_sweeper<B: MdevBackend + 'static>(
    coord: Arc<Coordinator<B>>,
    sweep_interval_s: u64,
    stop: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    if sweep_interval_s == 0 {
        return None;
    }
    Some(thread::spawn(move || {
        let mut elapsed_ms: u64 = 0;
        let target_ms = sweep_interval_s.saturating_mul(1000);
        while !stop.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(200));
            elapsed_ms = elapsed_ms.saturating_add(200);
            if elapsed_ms >= target_ms {
                elapsed_ms = 0;
                if let Err(err) = coord.sweep_idle() {
                    eprintln!("vgpu-rs-coord: sweep_idle failed: {}: {}", err.code, err.message);
                }
            }
        }
    }))
}

/// Serve admin JSON-line RPC requests on a root-only (`0600`) Unix domain socket.
///
/// # Errors
/// Returns `CoordError` if `socket_path` is an active listener, is not a socket, or cannot be bound.
pub fn serve_unix<B: MdevBackend + 'static>(
    coord: &Arc<Coordinator<B>>,
    socket_path: &Path,
    sweep_interval_s: u64,
    stop: &Arc<AtomicBool>,
) -> Result<(), CoordError> {
    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        if !meta.file_type().is_socket() {
            return Err(CoordError::new(
                "EEXIST",
                format!("refusing to unlink non-socket path: {}", socket_path.display()),
            ));
        }
        if UnixStream::connect(socket_path).is_ok() {
            return Err(CoordError::new(
                "EADDRINUSE",
                format!("unix socket {} already has a live listener", socket_path.display()),
            ));
        }
        fs::remove_file(socket_path).map_err(|e| CoordError::new("EIO", e.to_string()))?;
    }
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| CoordError::new("EIO", e.to_string()))?;
        }
    }

    // Create the socket atomically with 0600 permissions before spawning any worker threads.
    // SAFETY: POSIX `umask` is always safe to call and we restore `old_mask` immediately.
    let old_mask = unsafe { umask(0o177) };
    let bind_res = UnixListener::bind(socket_path);
    // SAFETY: Restoring the previous process umask value returned above.
    let _ = unsafe { umask(old_mask) };
    let listener = bind_res.map_err(|e| CoordError::new("EIO", e.to_string()))?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| CoordError::new("EIO", e.to_string()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| CoordError::new("EIO", e.to_string()))?;

    let sweeper = spawn_sweeper(Arc::clone(coord), sweep_interval_s, Arc::clone(stop));
    let active = Arc::new(AtomicUsize::new(0));

    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let Some(guard) = ConnGuard::try_acquire(&active) else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let coord_ref = Arc::clone(coord);
                thread::spawn(move || {
                    let _guard = guard;
                    if let Ok(writer) = stream.try_clone() {
                        serve_stream(&coord_ref, BufReader::new(stream), writer, true, None);
                    }
                });
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    if let Some(handle) = sweeper {
        let _ = handle.join();
    }
    Ok(())
}

/// Serve CID-authenticated guest JSON-line RPC requests over Linux `AF_VSOCK`.
///
/// # Errors
/// Returns `CoordError("ENOSYS", ...)` on non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn serve_vsock<B: MdevBackend + 'static>(
    _coord: &Arc<Coordinator<B>>,
    _vsock_port: u32,
    _sweep_interval_s: u64,
    _stop: &Arc<AtomicBool>,
) -> Result<(), CoordError> {
    Err(CoordError::new(
        "ENOSYS",
        "AF_VSOCK guest server is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
mod linux_vsock {
    use super::{
        Arc, AtomicBool, AtomicUsize, BTreeMap, BufReader, CidConnGuard, ConnGuard, CoordError,
        Coordinator, Duration, MdevBackend, Mutex, Ordering, fs, serve_stream, spawn_sweeper,
        thread,
    };
    use std::mem::size_of;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::mpsc;

    const AF_VSOCK: i32 = 40;
    const SOCK_STREAM: i32 = 1;
    const SOCK_NONBLOCK: i32 = 0x800;
    const SOCK_CLOEXEC: i32 = 0x80000;
    const SOL_SOCKET: i32 = 1;
    const SO_RCVTIMEO: i32 = 20;
    const SO_SNDTIMEO: i32 = 21;
    const VMADDR_CID_ANY: u32 = u32::MAX;
    const ADMISSION_WORKERS: usize = 4;
    const ADMISSION_QUEUE_CAP: usize = 32;

    #[repr(C)]
    struct SockAddrVm {
        family: u16,
        reserved1: u16,
        port: u32,
        cid: u32,
        flags: u8,
        zero: [u8; 3],
    }

    #[repr(C)]
    struct TimeVal {
        secs: i64,
        usecs: i64,
    }

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const SockAddrVm, len: u32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
        fn accept4(fd: i32, addr: *mut SockAddrVm, len: *mut u32, flags: i32) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const TimeVal,
            optlen: u32,
        ) -> i32;
    }

    fn bind_vsock_listener(vsock_port: u32) -> Result<OwnedFd, CoordError> {
        // SAFETY: Standard Linux socket(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0).
        let raw_srv = unsafe { socket(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if raw_srv < 0 {
            return Err(CoordError::new("EIO", std::io::Error::last_os_error().to_string()));
        }
        // SAFETY: `raw_srv` is a newly created valid fd owned exclusively here.
        let srv = unsafe { OwnedFd::from_raw_fd(raw_srv) };

        let bind_addr = SockAddrVm {
            family: 40,
            reserved1: 0,
            port: vsock_port,
            cid: VMADDR_CID_ANY,
            flags: 0,
            zero: [0; 3],
        };
        let bind_len = u32::try_from(size_of::<SockAddrVm>()).unwrap_or(16);
        let addr_ptr = &raw const bind_addr;
        // SAFETY: `srv` is a valid AF_VSOCK socket and `addr_ptr` points to live `SockAddrVm`.
        if unsafe { bind(srv.as_raw_fd(), addr_ptr, bind_len) } != 0 {
            return Err(CoordError::new("EIO", std::io::Error::last_os_error().to_string()));
        }
        // SAFETY: `srv` is a bound listening socket.
        if unsafe { listen(srv.as_raw_fd(), 64) } != 0 {
            return Err(CoordError::new("EIO", std::io::Error::last_os_error().to_string()));
        }
        Ok(srv)
    }

    fn set_io_timeouts(fd: &OwnedFd) {
        let rcv_tv = TimeVal { secs: 1, usecs: 0 };
        let snd_tv = TimeVal { secs: 5, usecs: 0 };
        let tv_len = u32::try_from(size_of::<TimeVal>()).unwrap_or(16);
        let rcv_ptr = &raw const rcv_tv;
        let snd_ptr = &raw const snd_tv;
        // SAFETY: `fd` is a valid connected socket and `rcv_ptr` points to a live `TimeVal`.
        let _ = unsafe { setsockopt(fd.as_raw_fd(), SOL_SOCKET, SO_RCVTIMEO, rcv_ptr, tv_len) };
        // SAFETY: `fd` is a valid connected socket and `snd_ptr` points to a live `TimeVal`.
        let _ = unsafe { setsockopt(fd.as_raw_fd(), SOL_SOCKET, SO_SNDTIMEO, snd_ptr, tv_len) };
    }

    pub(super) fn serve_vsock_impl<B: MdevBackend + 'static>(
        coord: &Arc<Coordinator<B>>,
        vsock_port: u32,
        sweep_interval_s: u64,
        stop: &Arc<AtomicBool>,
    ) -> Result<(), CoordError> {
        let srv = bind_vsock_listener(vsock_port)?;
        let addr_len = u32::try_from(size_of::<SockAddrVm>()).unwrap_or(16);
        let sweeper = spawn_sweeper(Arc::clone(coord), sweep_interval_s, Arc::clone(stop));
        let active = Arc::new(AtomicUsize::new(0));
        let cid_counts = Arc::new(Mutex::new(BTreeMap::<u32, usize>::new()));

        // F-3: Move CID resolution off the accept4 loop onto a bounded admission pool
        // so unregistered CIDs are rejected before spawning a per-connection thread.
        let (tx, rx) = mpsc::sync_channel::<(OwnedFd, u32)>(ADMISSION_QUEUE_CAP);
        let rx_shared = Arc::new(Mutex::new(rx));
        let mut workers = Vec::with_capacity(ADMISSION_WORKERS);
        for _ in 0..ADMISSION_WORKERS {
            let rx_w = Arc::clone(&rx_shared);
            let coord_w = Arc::clone(coord);
            let active_w = Arc::clone(&active);
            let cid_counts_w = Arc::clone(&cid_counts);
            workers.push(thread::spawn(move || {
                loop {
                    let item = {
                        let Ok(guard) = rx_w.lock() else {
                            break;
                        };
                        guard.recv()
                    };
                    let Ok((cli_fd, peer_cid)) = item else {
                        break;
                    };
                    // F-1: Reject both errors AND unregistered CIDs (Ok(None)) before spawning.
                    if !matches!(coord_w.resolve_cid_uuid(peer_cid), Ok(Some(_))) {
                        drop(cli_fd);
                        continue;
                    }
                    let Some(global_guard) = ConnGuard::try_acquire(&active_w) else {
                        drop(cli_fd);
                        continue;
                    };
                    let Some(cid_guard) = CidConnGuard::try_acquire(&cid_counts_w, peer_cid) else {
                        drop(global_guard);
                        drop(cli_fd);
                        continue;
                    };
                    set_io_timeouts(&cli_fd);
                    let reader_file = fs::File::from(cli_fd);
                    let coord_c = Arc::clone(&coord_w);
                    thread::spawn(move || {
                        let _g = global_guard;
                        let _c = cid_guard;
                        if let Ok(writer_file) = reader_file.try_clone() {
                            serve_stream(
                                &coord_c,
                                BufReader::new(reader_file),
                                writer_file,
                                false,
                                Some(peer_cid),
                            );
                        }
                    });
                }
            }));
        }

        while !stop.load(Ordering::Acquire) {
            let mut peer = SockAddrVm {
                family: 0,
                reserved1: 0,
                port: 0,
                cid: 0,
                flags: 0,
                zero: [0; 3],
            };
            let mut peer_len = addr_len;
            let peer_ptr = &raw mut peer;
            let len_ptr = &raw mut peer_len;
            // SAFETY: `srv` is a valid non-blocking listening fd; `peer_ptr` and `len_ptr` are writable.
            let raw_cli = unsafe { accept4(srv.as_raw_fd(), peer_ptr, len_ptr, SOCK_CLOEXEC) };
            if raw_cli < 0 {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            // SAFETY: `raw_cli` is a freshly accepted valid fd owned here.
            let cli_fd = unsafe { OwnedFd::from_raw_fd(raw_cli) };
            let _ = tx.try_send((cli_fd, peer.cid));
        }

        drop(tx);
        for w in workers {
            let _ = w.join();
        }
        if let Some(handle) = sweeper {
            let _ = handle.join();
        }
        Ok(())
    }
}

/// Serve CID-authenticated guest JSON-line RPC requests over Linux `AF_VSOCK`.
///
/// # Errors
/// Returns `CoordError("EIO", ...)` if the vsock listener cannot be created or bound.
#[cfg(target_os = "linux")]
pub fn serve_vsock<B: MdevBackend + 'static>(
    coord: &Arc<Coordinator<B>>,
    vsock_port: u32,
    sweep_interval_s: u64,
    stop: &Arc<AtomicBool>,
) -> Result<(), CoordError> {
    linux_vsock::serve_vsock_impl(coord, vsock_port, sweep_interval_s, stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_cid_conn_cap_and_line_deadline() {
        let counts = Arc::new(Mutex::new(BTreeMap::new()));
        let g1 = CidConnGuard::try_acquire(&counts, 10);
        let g2 = CidConnGuard::try_acquire(&counts, 10);
        let g3 = CidConnGuard::try_acquire(&counts, 10);
        let g4 = CidConnGuard::try_acquire(&counts, 10);
        assert!(g1.is_some() && g2.is_some() && g3.is_some() && g4.is_some());
        assert!(CidConnGuard::try_acquire(&counts, 10).is_none());
        assert!(CidConnGuard::try_acquire(&counts, 11).is_some());
        drop(g1);
        assert!(CidConnGuard::try_acquire(&counts, 10).is_some());
        drop((g2, g3, g4));

        let mut rdr = BufReader::new(io::empty());
        let mut buf = Vec::new();
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        assert!(matches!(
            read_line_capped_deadline(&mut rdr, &mut buf, expired),
            LineReadStatus::TimedOut
        ));
    }
}
