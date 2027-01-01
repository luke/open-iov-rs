//! Minimal zero-dependency single-host elastic VRAM coordinator for `open-iov-rs` (#101).
//!
//! Keeps scheduling policy (per-mdev priority, max-VRAM quota, guest-requested
//! grow/shrink/release, priority preemption on `-ENOSPC`, auto-resume of preempted
//! VMs, and idle auto-evict) strictly in userspace while Ring-0 `vgpu_rs.ko`
//! retains its minimal Verus/Kani-verified TCB.
//!
//! Inspiration & Credits:
//! - `@binsquares` (`smolvm`): virtio-nvidia pause -> VRAM free -> resume
//! - EJ Campbell (`@ejc3` / `fcvm`): Firecracker VFIO GPU snapshot-clone-resume

#![allow(clippy::std_instead_of_core, clippy::alloc_instead_of_core)]

pub mod json;
pub mod sysfs;
pub mod transport;

use crate::json::{JsonVal, json_str, json_str_array, parse_flat_object};
use crate::sysfs::{MdevBackend, SliceInfo};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Sanity ceiling for single-mdev VRAM requests (1 TiB in MiB).
pub const MAX_VRAM_MB_LIMIT: u64 = 1024 * 1024;

const STATE_HEADER: &str = "vgpu-rs-coord-v1";
const LOCK_EX: i32 = 2;
const LOCK_UN: i32 = 8;

unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

/// Structured coordinator error carrying an errno-style code and human message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordError {
    /// Short errno-like code (`EINVAL`, `EACCES`, `ENOENT`, `ENOSPC`, `EBUSY`, `EEXIST`, `EIO`, `ENOSYS`).
    pub code: &'static str,
    /// Diagnostic error message.
    pub message: String,
}

impl CoordError {
    /// Construct a new coordinator error.
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Render this error as a JSON failure response.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"ok\":false,\"code\":{},\"error\":{}}}",
            json_str(self.code),
            json_str(&self.message),
        );
        out
    }
}

/// Validate and lowercase a canonical 36-byte mdev UUID (`8-4-4-4-12` hex).
///
/// # Errors
/// Returns `CoordError("EINVAL", ...)` if `raw` is not a valid canonical UUID.
pub fn normalize_uuid(raw: &str) -> Result<String, CoordError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return Err(CoordError::new("EINVAL", format!("invalid mdev UUID: {raw:?}")));
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return Err(CoordError::new("EINVAL", format!("invalid mdev UUID: {raw:?}")));
            }
        } else if !b.is_ascii_hexdigit() {
            return Err(CoordError::new("EINVAL", format!("invalid mdev UUID: {raw:?}")));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Match kernel `mdev_fb_mb_exact` / `NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE` representability.
#[must_use]
pub const fn fb_mb_exact(mb: u64) -> bool {
    if mb < 64 || (mb & 1) != 0 || mb > MAX_VRAM_MB_LIMIT {
        return false;
    }
    let mut mag = mb;
    let mut scale: u32 = 0;
    while mag > 0x3F && scale < 15 {
        mag >>= 1;
        scale = scale.saturating_add(1);
    }
    mag <= 0x3F && ((mag << scale) == mb)
}

/// Parse a size specification (`"512m"`, `"8g"`, `"4096"`) into exact MiB.
///
/// # Errors
/// Returns `CoordError("EINVAL", ...)` if the syntax is invalid or the size is not
/// representable in `NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE`.
pub fn parse_size_mb(raw: &str) -> Result<u64, CoordError> {
    let s = raw.trim().to_ascii_lowercase();
    let mb = if let Some(num) = s.strip_suffix('g') {
        num.parse::<u64>()
            .ok()
            .and_then(|v| v.checked_mul(1024))
            .ok_or_else(|| CoordError::new("EINVAL", format!("invalid size: {raw:?}")))?
    } else if let Some(num) = s.strip_suffix('m') {
        num.parse::<u64>()
            .map_err(|_| CoordError::new("EINVAL", format!("invalid size: {raw:?}")))?
    } else {
        s.parse::<u64>()
            .map_err(|_| CoordError::new("EINVAL", format!("invalid size: {raw:?}")))?
    };
    validate_size_mb(mb)
}

/// Validate a numeric MiB size against `fb_mb_exact`.
///
/// # Errors
/// Returns `CoordError("EINVAL", ...)` if not representable.
pub fn validate_size_mb(mb: u64) -> Result<u64, CoordError> {
    if !fb_mb_exact(mb) {
        return Err(CoordError::new(
            "EINVAL",
            format!(
                "size_mb={mb} must be >= 64, <= {MAX_VRAM_MB_LIMIT}, 2 MiB-aligned, \
                 and exactly representable in NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE"
            ),
        ));
    }
    Ok(mb)
}

/// Split a host-configured hook command string into argv tokens without shell expansion.
///
/// Supports single quotes, double quotes, and backslash escapes.
///
/// # Errors
/// Returns `CoordError("EINVAL", ...)` on empty command or unterminated quote/escape.
pub fn split_argv(cmd: &str) -> Result<Vec<String>, CoordError> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut escape = false;

    for ch in cmd.chars() {
        if escape {
            cur.push(ch);
            in_token = true;
            escape = false;
            continue;
        }
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    escape = true;
                } else {
                    cur.push(ch);
                }
            }
            Some(_) => {}
            None => {
                if ch.is_ascii_whitespace() {
                    if in_token {
                        args.push(core::mem::take(&mut cur));
                        in_token = false;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch == '\\' {
                    escape = true;
                    in_token = true;
                } else {
                    cur.push(ch);
                    in_token = true;
                }
            }
        }
    }
    if escape || quote.is_some() {
        return Err(CoordError::new("EINVAL", "unterminated quote or escape in hook command"));
    }
    if in_token {
        args.push(cur);
    }
    if args.is_empty() {
        return Err(CoordError::new("EINVAL", "hook command must not be empty"));
    }
    Ok(args)
}

/// Guest hook action requested by the coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookAction {
    /// Pause / unbind guest GPU driver before VRAM eviction.
    Pause,
    /// Resume / rebind guest GPU driver after VRAM resume or resize.
    Resume,
}

impl HookAction {
    /// String label exported in `VGPU_ACTION`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Resume => "resume",
        }
    }
}

/// Per-mdev scheduling policy and transient preemption state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmPolicy {
    /// Canonical lowercase mdev UUID.
    pub uuid: String,
    /// Human-readable VM label.
    pub name: String,
    /// Scheduling priority (higher value preempts lower value).
    pub priority: i32,
    /// Maximum VRAM quota in MiB.
    pub max_vram_mb: u64,
    /// Idle auto-evict timeout in seconds (`0` disables idle eviction).
    pub idle_timeout_s: u64,
    /// Whether higher-priority VMs may preempt this VM on `-ENOSPC`.
    pub preemptible: bool,
    /// Whether idle/preemption eviction may proceed without a passing pause hook.
    pub force_evict_on_timeout: bool,
    /// Optional `AF_VSOCK` guest CID bound exclusively to this mdev.
    pub guest_cid: Option<u32>,
    /// Host-CLI-configured command executed (no shell) to pause/unbind the guest GPU.
    pub guest_pause_cmd: Option<String>,
    /// Host-CLI-configured command executed (no shell) to resume/rebind the guest GPU.
    pub guest_resume_cmd: Option<String>,
    /// Unix timestamp (seconds) of last activity / heartbeat.
    pub last_active_s: u64,
    /// Desired VRAM in MiB queued for auto-resume (`0` if not waiting).
    pub preempted_want_mb: u64,
    /// Unix timestamp (seconds) when preemption/rollback wait began.
    pub preempted_at_s: u64,
    /// Whether the guest driver is currently resumed/bound.
    pub guest_resumed: bool,
}

impl VmPolicy {
    /// Render policy metadata as JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let cid_json = self
            .guest_cid
            .map_or_else(|| String::from("null"), |c| c.to_string());
        let pause_json = self
            .guest_pause_cmd
            .as_deref()
            .map_or_else(|| String::from("null"), json_str);
        let resume_json = self
            .guest_resume_cmd
            .as_deref()
            .map_or_else(|| String::from("null"), json_str);
        let _ = write!(
            out,
            "{{\"uuid\":{},\"name\":{},\"priority\":{},\"max_vram_mb\":{},\
             \"idle_timeout_s\":{},\"preemptible\":{},\"force_evict_on_timeout\":{},\
             \"guest_cid\":{},\"guest_pause_cmd\":{},\"guest_resume_cmd\":{},\
             \"last_active_s\":{},\"preempted_want_mb\":{},\"preempted_at_s\":{},\
             \"guest_resumed\":{}}}",
            json_str(&self.uuid),
            json_str(&self.name),
            self.priority,
            self.max_vram_mb,
            self.idle_timeout_s,
            self.preemptible,
            self.force_evict_on_timeout,
            cid_json,
            pause_json,
            resume_json,
            self.last_active_s,
            self.preempted_want_mb,
            self.preempted_at_s,
            self.guest_resumed,
        );
        out
    }
}

/// Parameters for registering or updating a per-mdev policy.
#[derive(Debug, Clone)]
pub struct RegisterParams {
    /// Target mdev UUID.
    pub uuid: String,
    /// Optional human-readable name.
    pub name: Option<String>,
    /// Scheduling priority.
    pub priority: i32,
    /// Maximum allowed VRAM in MiB.
    pub max_vram_mb: u64,
    /// Idle timeout in seconds (`0` disables idle eviction).
    pub idle_timeout_s: u64,
    /// Allow preemption by higher-priority VMs.
    pub preemptible: bool,
    /// Allow eviction if pause hook is missing/failing.
    pub force_evict_on_timeout: bool,
    /// Optional `AF_VSOCK` CID (`>= 3`).
    pub guest_cid: Option<u32>,
    /// Host-only guest pause command.
    pub guest_pause_cmd: Option<String>,
    /// Host-only guest resume command.
    pub guest_resume_cmd: Option<String>,
    /// Whether executable hook updates are permitted (`false` over RPC sockets).
    pub allow_hooks: bool,
}

/// Execute the default host-configured guest pause/resume command with `shell = false`.
#[must_use]
pub fn run_default_guest_hook(policy: &VmPolicy, action: HookAction, size_mb: u64) -> bool {
    let cmd = match action {
        HookAction::Pause => policy.guest_pause_cmd.as_deref(),
        HookAction::Resume => policy.guest_resume_cmd.as_deref(),
    };
    let Some(cmd_str) = cmd else {
        return true;
    };
    let Ok(tokens) = split_argv(cmd_str) else {
        return false;
    };
    let Some((prog, args)) = tokens.split_first() else {
        return false;
    };
    let Ok(mut child) = Command::new(prog)
        .args(args)
        .env("VGPU_UUID", &policy.uuid)
        .env("VGPU_NAME", &policy.name)
        .env("VGPU_ACTION", action.as_str())
        .env("VGPU_SIZE_MB", size_mb.to_string())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(30))
        .unwrap_or_else(Instant::now);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn system_clock_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn encode_hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(2));
    for b in s.as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<String, CoordError> {
    let bytes = hex.as_bytes();
    if (bytes.len() & 1) != 0 {
        return Err(CoordError::new("EIO", "odd hex length in state file"));
    }
    let mut raw = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let pair_str = core::str::from_utf8(pair)
            .map_err(|_| CoordError::new("EIO", "non-UTF8 hex in state file"))?;
        let b = u8::from_str_radix(pair_str, 16)
            .map_err(|_| CoordError::new("EIO", "invalid hex byte in state file"))?;
        raw.push(b);
    }
    String::from_utf8(raw).map_err(|_| CoordError::new("EIO", "invalid UTF-8 in decoded state field"))
}

fn encode_opt_hex(opt: Option<&str>) -> String {
    opt.map_or_else(|| String::from("-"), encode_hex)
}

fn decode_opt_hex(tok: &str) -> Result<Option<String>, CoordError> {
    if tok == "-" {
        Ok(None)
    } else {
        Ok(Some(decode_hex(tok)?))
    }
}

fn parse_bool_strict(tok: &str) -> Result<bool, CoordError> {
    match tok {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(CoordError::new("EIO", format!("invalid bool in state file: {tok:?}"))),
    }
}

fn serialize_policies(policies: &BTreeMap<String, VmPolicy>) -> String {
    let mut out = String::from(STATE_HEADER);
    out.push('\n');
    for pol in policies.values() {
        let cid_s = pol
            .guest_cid
            .map_or_else(|| String::from("-"), |c| c.to_string());
        let _ = writeln!(
            out,
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            pol.uuid,
            encode_hex(&pol.name),
            pol.priority,
            pol.max_vram_mb,
            pol.idle_timeout_s,
            pol.preemptible,
            pol.force_evict_on_timeout,
            cid_s,
            pol.guest_resumed,
            pol.last_active_s,
            pol.preempted_want_mb,
            pol.preempted_at_s,
            encode_opt_hex(pol.guest_pause_cmd.as_deref()),
            encode_opt_hex(pol.guest_resume_cmd.as_deref()),
        );
    }
    out
}

fn next_col<'a>(it: &mut std::vec::IntoIter<&'a str>) -> Result<&'a str, CoordError> {
    it.next()
        .ok_or_else(|| CoordError::new("EIO", "missing policy column"))
}

fn deserialize_policies(text: &str) -> Result<BTreeMap<String, VmPolicy>, CoordError> {
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Err(CoordError::new("EIO", "empty coordinator state file"));
    };
    if header != STATE_HEADER {
        return Err(CoordError::new(
            "EIO",
            format!("corrupt coordinator state file header: {header:?}"),
        ));
    }
    let mut map = BTreeMap::new();
    let mut seen_cids = BTreeSet::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('|').collect();
        if cols.len() != 14 {
            return Err(CoordError::new("EIO", "corrupt policy row column count"));
        }
        let mut iter = cols.into_iter();
        let uuid = normalize_uuid(next_col(&mut iter)?)
            .map_err(|_| CoordError::new("EIO", "invalid UUID in state file"))?;
        let name = decode_hex(next_col(&mut iter)?)?;
        let priority = next_col(&mut iter)?
            .parse::<i32>()
            .map_err(|_| CoordError::new("EIO", "invalid priority in state file"))?;
        let max_vram_mb = next_col(&mut iter)?
            .parse::<u64>()
            .map_err(|_| CoordError::new("EIO", "invalid max_vram_mb in state file"))?;
        if !fb_mb_exact(max_vram_mb) {
            return Err(CoordError::new("EIO", "non-exact max_vram_mb in state file"));
        }
        let idle_timeout_s = next_col(&mut iter)?
            .parse::<u64>()
            .map_err(|_| CoordError::new("EIO", "invalid idle_timeout_s in state file"))?;
        let preemptible = parse_bool_strict(next_col(&mut iter)?)?;
        let force_evict_on_timeout = parse_bool_strict(next_col(&mut iter)?)?;
        let cid_raw = next_col(&mut iter)?;
        let guest_cid = if cid_raw == "-" {
            None
        } else {
            let cid = cid_raw
                .parse::<u32>()
                .map_err(|_| CoordError::new("EIO", "invalid guest_cid in state file"))?;
            if cid < 3 {
                return Err(CoordError::new("EIO", "guest_cid < 3 in state file"));
            }
            if !seen_cids.insert(cid) {
                return Err(CoordError::new("EIO", format!("duplicate guest_cid {cid} in state file")));
            }
            Some(cid)
        };
        let guest_resumed = parse_bool_strict(next_col(&mut iter)?)?;
        let last_active_s = next_col(&mut iter)?
            .parse::<u64>()
            .map_err(|_| CoordError::new("EIO", "invalid last_active_s in state file"))?;
        let preempted_want_mb = next_col(&mut iter)?
            .parse::<u64>()
            .map_err(|_| CoordError::new("EIO", "invalid preempted_want_mb in state file"))?;
        if preempted_want_mb > 0 && (!fb_mb_exact(preempted_want_mb) || preempted_want_mb > max_vram_mb) {
            return Err(CoordError::new(
                "EIO",
                "invalid preempted_want_mb in state file",
            ));
        }
        let preempted_at_s = next_col(&mut iter)?
            .parse::<u64>()
            .map_err(|_| CoordError::new("EIO", "invalid preempted_at_s in state file"))?;
        let guest_pause_cmd = decode_opt_hex(next_col(&mut iter)?)?;
        let guest_resume_cmd = decode_opt_hex(next_col(&mut iter)?)?;

        if map.contains_key(&uuid) {
            return Err(CoordError::new("EIO", format!("duplicate policy UUID {uuid} in state file")));
        }
        map.insert(
            uuid.clone(),
            VmPolicy {
                uuid,
                name,
                priority,
                max_vram_mb,
                idle_timeout_s,
                preemptible,
                force_evict_on_timeout,
                guest_cid,
                guest_pause_cmd,
                guest_resume_cmd,
                last_active_s,
                preempted_want_mb,
                preempted_at_s,
                guest_resumed,
            },
        );
    }
    Ok(map)
}

struct FlockGuard {
    file: File,
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file` holds an open file descriptor locked by `flock(LOCK_EX)`.
        let _ = unsafe { flock(self.file.as_raw_fd(), LOCK_UN) };
    }
}

fn acquire_state_lock(state_path: &Path) -> Result<FlockGuard, CoordError> {
    if let Some(parent) = state_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| CoordError::new("EIO", e.to_string()))?;
        }
    }
    let mut lock_os = state_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(&lock_path)
        .map_err(|e| CoordError::new("EIO", e.to_string()))?;
    // SAFETY: `file` is a valid open file descriptor; `LOCK_EX` is a standard POSIX/BSD flock op.
    if unsafe { flock(file.as_raw_fd(), LOCK_EX) } != 0 {
        return Err(CoordError::new("EIO", std::io::Error::last_os_error().to_string()));
    }
    Ok(FlockGuard { file })
}

fn atomic_write_state(state_path: &Path, policies: &BTreeMap<String, VmPolicy>) -> Result<(), CoordError> {
    if let Some(parent) = state_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| CoordError::new("EIO", e.to_string()))?;
        }
    }
    let pid = std::process::id();
    let tid = format!("{:?}", thread::current().id());
    let mut tmp_os = state_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{pid}.{tid}"));
    let tmp_path = PathBuf::from(tmp_os);
    let payload = serialize_policies(policies);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|e| CoordError::new("EIO", e.to_string()))?;
    file.write_all(payload.as_bytes())
        .map_err(|e| CoordError::new("EIO", e.to_string()))?;
    file.sync_all()
        .map_err(|e| CoordError::new("EIO", e.to_string()))?;
    drop(file);
    fs::rename(&tmp_path, state_path).map_err(|e| CoordError::new("EIO", e.to_string()))?;
    if let Some(parent) = state_path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(df) = File::open(dir) {
            let _ = df.sync_all();
        }
    }
    Ok(())
}

struct StateTxn<'a> {
    policies: MutexGuard<'a, BTreeMap<String, VmPolicy>>,
    state_file: Option<&'a Path>,
    write: bool,
    loaded_ok: bool,
    committed: bool,
    _flock: Option<FlockGuard>,
}

impl StateTxn<'_> {
    fn commit(mut self) -> Result<(), CoordError> {
        if self.write && self.loaded_ok {
            if let Some(path) = self.state_file {
                atomic_write_state(path, &self.policies)?;
            }
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for StateTxn<'_> {
    fn drop(&mut self) {
        if self.write && self.loaded_ok && !self.committed {
            if let Some(path) = self.state_file {
                let _ = atomic_write_state(path, &self.policies);
            }
        }
    }
}

type GuestHookFn = Box<dyn Fn(&VmPolicy, HookAction, u64) -> bool + Send + Sync>;
type ClockFn = Box<dyn Fn() -> u64 + Send + Sync>;

/// Thread-safe and process-safe single-host elastic VRAM coordinator.
pub struct Coordinator<B: MdevBackend> {
    backend: B,
    guest_hook: Option<GuestHookFn>,
    clock: ClockFn,
    state_file: Option<PathBuf>,
    policies: Mutex<BTreeMap<String, VmPolicy>>,
}

impl<B: MdevBackend> Coordinator<B> {
    /// Create a coordinator backed by `backend` using default command hooks and system clock.
    ///
    /// # Errors
    /// Returns `CoordError("EIO", ...)` if `state_file` exists and is corrupt/unreadable.
    pub fn new(backend: B, state_file: Option<PathBuf>) -> Result<Self, CoordError> {
        Self::with_hooks(backend, None, Box::new(system_clock_secs), state_file)
    }

    /// Create a coordinator with custom guest hook and clock (for deterministic testing).
    ///
    /// # Errors
    /// Returns `CoordError("EIO", ...)` if `state_file` exists and is corrupt/unreadable.
    pub fn with_hooks(
        backend: B,
        guest_hook: Option<GuestHookFn>,
        clock: ClockFn,
        state_file: Option<PathBuf>,
    ) -> Result<Self, CoordError> {
        let coord = Self {
            backend,
            guest_hook,
            clock,
            state_file,
            policies: Mutex::new(BTreeMap::new()),
        };
        if coord.state_file.as_ref().is_some_and(|p| p.exists()) {
            let _txn = coord.begin_txn(false)?;
        }
        Ok(coord)
    }

    fn begin_txn(&self, write: bool) -> Result<StateTxn<'_>, CoordError> {
        let mut guard = self
            .policies
            .lock()
            .map_err(|_| CoordError::new("EIO", "coordinator mutex poisoned"))?;
        let flock = if let Some(path) = self.state_file.as_deref() {
            let fl = acquire_state_lock(path)?;
            if path.exists() {
                let raw = fs::read_to_string(path).map_err(|e| {
                    CoordError::new("EIO", format!("failed to read {}: {e}", path.display()))
                })?;
                *guard = deserialize_policies(&raw)?;
            }
            Some(fl)
        } else {
            None
        };
        Ok(StateTxn {
            policies: guard,
            state_file: self.state_file.as_deref(),
            write,
            loaded_ok: true,
            committed: false,
            _flock: flock,
        })
    }

    fn is_default_hook(&self) -> bool {
        self.guest_hook.is_none()
    }

    fn invoke_hook(&self, pol: &VmPolicy, action: HookAction, size_mb: u64) -> bool {
        match self.guest_hook.as_ref() {
            Some(f) => f(pol, action, size_mb),
            None => run_default_guest_hook(pol, action, size_mb),
        }
    }

    fn resume_guest(&self, pol: &mut VmPolicy, size_mb: u64) -> bool {
        if self.is_default_hook()
            && pol.guest_pause_cmd.is_some()
            && pol.guest_resume_cmd.is_none()
        {
            pol.guest_resumed = false;
            return false;
        }
        let ok = self.invoke_hook(pol, HookAction::Resume, size_mb);
        pol.guest_resumed = ok;
        ok
    }

    fn graceful_evict(
        &self,
        pol: &mut VmPolicy,
        cur_mb: u64,
        allow_force: bool,
        require_pause_hook: bool,
    ) -> Result<SliceInfo, CoordError> {
        if require_pause_hook
            && self.is_default_hook()
            && pol.guest_pause_cmd.is_none()
            && !(allow_force && pol.force_evict_on_timeout)
        {
            return Err(CoordError::new(
                "EBUSY",
                format!(
                    "refusing automatic eviction of {} ({}) without guest_pause_cmd or force_evict",
                    pol.uuid, pol.name
                ),
            ));
        }
        let paused = self.invoke_hook(pol, HookAction::Pause, cur_mb);
        if !(paused || (allow_force && pol.force_evict_on_timeout)) {
            return Err(CoordError::new(
                "EBUSY",
                format!("guest pause hook failed for {} ({})", pol.uuid, pol.name),
            ));
        }
        if paused {
            pol.guest_resumed = false;
        }
        match self.backend.evict(&pol.uuid) {
            Ok(evicted) => {
                pol.guest_resumed = false;
                Ok(evicted)
            }
            Err(err) => {
                // Compensate paused guest ONLY if kernel slice is still active
                // (never resume a guest into a quarantined or evicted slice).
                if paused {
                    if let Ok(post) = self.backend.get_slice(&pol.uuid) {
                        if post.state == "active" {
                            let _ = self.resume_guest(pol, cur_mb);
                        }
                    }
                }
                Err(err)
            }
        }
    }

    fn select_victim_uuids(
        &self,
        policies: &BTreeMap<String, VmPolicy>,
        req_uuid: &str,
        req_priority: i32,
    ) -> Vec<(String, u64)> {
        let mut candidates: Vec<(i32, u64, String, u64)> = Vec::new();
        for (u, pol) in policies {
            if u == req_uuid || !pol.preemptible || pol.priority >= req_priority {
                continue;
            }
            if let Ok(sl) = self.backend.get_slice(u) {
                if sl.state == "active" {
                    candidates.push((pol.priority, pol.last_active_s, u.clone(), sl.size_mb));
                }
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
        candidates
            .into_iter()
            .map(|(_, _, u, sz)| (u, sz))
            .collect()
    }

    fn try_resume_preempted(&self, policies: &mut BTreeMap<String, VmPolicy>) -> Vec<String> {
        let mut waiters: Vec<(i32, u64, String)> = policies
            .values()
            .filter(|p| p.preempted_want_mb > 0)
            .map(|p| (p.priority, p.preempted_at_s, p.uuid.clone()))
            .collect();
        // Highest priority first, then earliest preempted_at_s.
        waiters.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));

        let mut resumed = Vec::new();
        for (_, _, u) in waiters {
            let Some(pol) = policies.get_mut(&u) else {
                continue;
            };
            let want_mb = pol.preempted_want_mb.min(pol.max_vram_mb);
            if !fb_mb_exact(want_mb) {
                pol.preempted_want_mb = 0;
                pol.preempted_at_s = 0;
                continue;
            }
            let Ok(cur) = self.backend.get_slice(&pol.uuid) else {
                continue;
            };
            if cur.state == "active" {
                if pol.guest_resumed {
                    pol.preempted_want_mb = 0;
                    pol.preempted_at_s = 0;
                    continue;
                }
                if self.resume_guest(pol, cur.size_mb) {
                    pol.last_active_s = (self.clock)();
                    pol.preempted_want_mb = 0;
                    pol.preempted_at_s = 0;
                    resumed.push(pol.uuid.clone());
                }
                continue;
            }
            if cur.state != "evicted" {
                pol.preempted_want_mb = 0;
                pol.preempted_at_s = 0;
                continue;
            }
            if self.backend.resume(&pol.uuid, Some(want_mb)).is_ok() {
                if self.resume_guest(pol, want_mb) {
                    pol.last_active_s = (self.clock)();
                    pol.preempted_want_mb = 0;
                    pol.preempted_at_s = 0;
                    resumed.push(pol.uuid.clone());
                }
            }
        }
        resumed
    }

    fn compensate_failed_request(
        &self,
        policies: &mut BTreeMap<String, VmPolicy>,
        uuid: &str,
        prev_active_mb: Option<u64>,
    ) {
        if let Some(prev_mb) = prev_active_mb {
            if let Some(pol) = policies.get_mut(uuid) {
                let restore_mb = prev_mb.min(pol.max_vram_mb);
                if fb_mb_exact(restore_mb) {
                    if self.backend.resume(&pol.uuid, Some(restore_mb)).is_ok() {
                        if self.resume_guest(pol, restore_mb) {
                            pol.preempted_want_mb = 0;
                            pol.preempted_at_s = 0;
                        } else {
                            pol.preempted_want_mb = restore_mb;
                            pol.preempted_at_s = (self.clock)();
                        }
                    } else {
                        pol.guest_resumed = false;
                        pol.preempted_want_mb = restore_mb;
                        pol.preempted_at_s = (self.clock)();
                    }
                }
            }
        }
        let _ = self.try_resume_preempted(policies);
    }

    /// Register or update a per-mdev policy and return a JSON response.
    ///
    /// # Errors
    /// Returns `CoordError` on invalid UUID, size, CID collision, or unauthorized hook update.
    pub fn register(&self, params: RegisterParams) -> Result<String, CoordError> {
        let uuid = normalize_uuid(&params.uuid)?;
        let max_mb = validate_size_mb(params.max_vram_mb)?;
        if let Some(cid) = params.guest_cid {
            if cid < 3 {
                return Err(CoordError::new("EINVAL", "guest_cid must be >= 3"));
            }
        }
        if !params.allow_hooks
            && (params.guest_pause_cmd.is_some() || params.guest_resume_cmd.is_some())
        {
            return Err(CoordError::new(
                "EACCES",
                "guest command hooks may only be set via host CLI",
            ));
        }

        let mut txn = self.begin_txn(true)?;
        if let Some(cid) = params.guest_cid {
            for (other_u, other_p) in txn.policies.iter() {
                if other_u != &uuid && other_p.guest_cid == Some(cid) {
                    return Err(CoordError::new(
                        "EEXIST",
                        format!("guest_cid {cid} is already bound to {other_u}"),
                    ));
                }
            }
        }

        let now = (self.clock)();
        let existing = txn.policies.get(&uuid).cloned();
        let eff_name = params
            .name
            .filter(|s| !s.is_empty())
            .or_else(|| existing.as_ref().map(|p| p.name.clone()))
            .unwrap_or_else(|| uuid.chars().take(8).collect());
        let eff_cid = params
            .guest_cid
            .or_else(|| existing.as_ref().and_then(|p| p.guest_cid));
        let eff_pause = params
            .guest_pause_cmd
            .or_else(|| existing.as_ref().and_then(|p| p.guest_pause_cmd.clone()));
        let eff_resume = params
            .guest_resume_cmd
            .or_else(|| existing.as_ref().and_then(|p| p.guest_resume_cmd.clone()));
        let prev_want = existing
            .as_ref()
            .map_or(0, |p| p.preempted_want_mb.min(max_mb));
        let prev_at = if prev_want > 0 {
            existing.as_ref().map_or(0, |p| p.preempted_at_s)
        } else {
            0
        };
        let pol = VmPolicy {
            uuid: uuid.clone(),
            name: eff_name,
            priority: params.priority,
            max_vram_mb: max_mb,
            idle_timeout_s: params.idle_timeout_s,
            preemptible: params.preemptible,
            force_evict_on_timeout: params.force_evict_on_timeout,
            guest_cid: eff_cid,
            guest_pause_cmd: eff_pause,
            guest_resume_cmd: eff_resume,
            last_active_s: existing.as_ref().map_or(now, |p| p.last_active_s),
            preempted_want_mb: prev_want,
            preempted_at_s: prev_at,
            guest_resumed: existing.as_ref().is_none_or(|p| p.guest_resumed),
        };
        let json = format!("{{\"ok\":true,\"policy\":{}}}", pol.to_json());
        txn.policies.insert(uuid, pol);
        txn.commit()?;
        Ok(json)
    }

    /// Resolve a guest `AF_VSOCK` peer CID to its uniquely bound mdev UUID.
    ///
    /// # Errors
    /// Returns `CoordError("EIO", ...)` if the state file is corrupt.
    pub fn resolve_cid_uuid(&self, peer_cid: u32) -> Result<Option<String>, CoordError> {
        let txn = self.begin_txn(false)?;
        Ok(txn
            .policies
            .values()
            .find(|p| p.guest_cid == Some(peer_cid))
            .map(|p| p.uuid.clone()))
    }

    /// Record a guest activity heartbeat, resetting its idle timer.
    ///
    /// # Errors
    /// Returns `CoordError("ENOENT", ...)` if `uuid` is not registered.
    pub fn heartbeat(&self, uuid: &str) -> Result<String, CoordError> {
        let u = normalize_uuid(uuid)?;
        let mut txn = self.begin_txn(true)?;
        let pol = txn
            .policies
            .get_mut(&u)
            .ok_or_else(|| CoordError::new("ENOENT", format!("mdev {u} is not registered")))?;
        pol.last_active_s = (self.clock)();
        let out = format!(
            "{{\"ok\":true,\"uuid\":{},\"last_active_s\":{}}}",
            json_str(&pol.uuid),
            pol.last_active_s
        );
        txn.commit()?;
        Ok(out)
    }

    fn preempt_and_resume(
        &self,
        policies: &mut BTreeMap<String, VmPolicy>,
        req_uuid: &str,
        req_name: &str,
        req_prio: i32,
        want_mb: u64,
        prev_active_mb: Option<u64>,
    ) -> Result<(SliceInfo, Vec<String>), CoordError> {
        let mut preempted_uuids: Vec<String> = Vec::new();
        let victims = self.select_victim_uuids(policies, req_uuid, req_prio);
        for (vu, vmb) in victims {
            let evict_res = {
                let Some(vpol) = policies.get_mut(&vu) else {
                    continue;
                };
                self.graceful_evict(vpol, vmb, true, true)
            };
            let mut victim_evicted = false;
            if evict_res.is_ok() {
                if let Some(vpol) = policies.get_mut(&vu) {
                    vpol.preempted_want_mb = vmb.min(vpol.max_vram_mb);
                    vpol.preempted_at_s = (self.clock)();
                }
                preempted_uuids.push(vu);
                victim_evicted = true;
            } else if let Some(vpol) = policies.get_mut(&vu) {
                // If sysfs evict write succeeded before readback error, track victim as preempted
                // and immediately retry allocation rather than needlessly evicting more VMs.
                match self.backend.get_slice(&vu) {
                    Ok(post) if post.state == "evicted" => {
                        vpol.preempted_want_mb = vmb.min(vpol.max_vram_mb);
                        vpol.preempted_at_s = (self.clock)();
                        preempted_uuids.push(vu.clone());
                        victim_evicted = true;
                    }
                    Err(_) if !vpol.guest_resumed => {
                        vpol.preempted_want_mb = vmb.min(vpol.max_vram_mb);
                        vpol.preempted_at_s = (self.clock)();
                    }
                    _ => {}
                }
            }
            if !victim_evicted {
                continue;
            }
            match self.backend.resume(req_uuid, Some(want_mb)) {
                Ok(sl) => return Ok((sl, preempted_uuids)),
                Err(re_err) if re_err.code != "ENOSPC" => {
                    self.compensate_failed_request(policies, req_uuid, prev_active_mb);
                    return Err(re_err);
                }
                Err(_) => {}
            }
        }
        self.compensate_failed_request(policies, req_uuid, prev_active_mb);
        Err(CoordError::new(
            "ENOSPC",
            format!("insufficient free/preemptible VRAM for {want_mb} MiB request by {req_name}"),
        ))
    }

    fn handle_same_size_request(
        &self,
        mut txn: StateTxn<'_>,
        u: &str,
        want_mb: u64,
        cur: &SliceInfo,
    ) -> Result<String, CoordError> {
        let now = (self.clock)();
        let (action, guest_ok) = {
            let pol = txn
                .policies
                .get_mut(u)
                .ok_or_else(|| CoordError::new("ENOENT", format!("mdev {u} is not registered")))?;
            let act = if pol.guest_resumed {
                "noop"
            } else {
                let _ = self.resume_guest(pol, want_mb);
                "resumed_guest"
            };
            pol.last_active_s = now;
            if pol.guest_resumed {
                pol.preempted_want_mb = 0;
                pol.preempted_at_s = 0;
            } else {
                pol.preempted_want_mb = want_mb;
                pol.preempted_at_s = now;
            }
            (act, pol.guest_resumed)
        };
        txn.commit()?;
        Ok(format!(
            "{{\"ok\":true,\"action\":{},\"guest_resumed\":{},\"slice\":{},\"preempted\":[],\"auto_resumed\":[]}}",
            json_str(action),
            guest_ok,
            cur.to_json(),
        ))
    }

    /// Request a VRAM slice size (grow, shrink, or resume from parked/evicted),
    /// enforcing quota and preempting lower-priority VMs on `-ENOSPC`.
    ///
    /// # Errors
    /// Returns `CoordError` on quota violation, quarantine, hook failure, or `-ENOSPC`.
    pub fn request_vram(&self, uuid: &str, want_mb: u64) -> Result<String, CoordError> {
        let want_mb = validate_size_mb(want_mb)?;
        let u = normalize_uuid(uuid)?;
        let mut txn = self.begin_txn(true)?;

        let (req_name, req_prio, max_mb) = {
            let pol = txn
                .policies
                .get(&u)
                .ok_or_else(|| CoordError::new("ENOENT", format!("mdev {u} is not registered")))?;
            (pol.name.clone(), pol.priority, pol.max_vram_mb)
        };
        if want_mb > max_mb {
            return Err(CoordError::new(
                "EACCES",
                format!("requested {want_mb} MiB exceeds quota {max_mb} MiB for {req_name}"),
            ));
        }

        let cur = self.backend.get_slice(&u)?;
        if cur.state == "quarantined" {
            return Err(CoordError::new("EIO", format!("mdev {u} is quarantined")));
        }

        if cur.state == "active" && cur.size_mb == want_mb {
            return self.handle_same_size_request(txn, &u, want_mb, &cur);
        }

        let prev_active_mb = (cur.state == "active").then_some(cur.size_mb);
        if let Some(prev_mb) = prev_active_mb {
            let ev_res = {
                let pol = txn
                    .policies
                    .get_mut(&u)
                    .ok_or_else(|| CoordError::new("ENOENT", format!("mdev {u} is not registered")))?;
                self.graceful_evict(pol, prev_mb, false, false)
            };
            if let Err(err) = ev_res {
                // If sysfs evict write succeeded before readback failed, compensate/queue requester.
                let guest_paused = txn.policies.get(&u).is_some_and(|p| !p.guest_resumed);
                let needs_comp = match self.backend.get_slice(&u) {
                    Ok(post) => post.state == "evicted",
                    Err(_) => guest_paused,
                };
                if needs_comp {
                    self.compensate_failed_request(&mut txn.policies, &u, prev_active_mb);
                }
                return Err(err);
            }
        }

        let (new_sl, preempted_uuids) = match self.backend.resume(&u, Some(want_mb)) {
            Ok(sl) => (sl, Vec::new()),
            Err(err) if err.code != "ENOSPC" => {
                self.compensate_failed_request(&mut txn.policies, &u, prev_active_mb);
                return Err(err);
            }
            Err(_) => self.preempt_and_resume(
                &mut txn.policies,
                &u,
                &req_name,
                req_prio,
                want_mb,
                prev_active_mb,
            )?,
        };

        let guest_ok = {
            let now = (self.clock)();
            let pol = txn
                .policies
                .get_mut(&u)
                .ok_or_else(|| CoordError::new("ENOENT", format!("mdev {u} is not registered")))?;
            let ok = self.resume_guest(pol, want_mb);
            pol.last_active_s = now;
            if ok {
                pol.preempted_want_mb = 0;
                pol.preempted_at_s = 0;
            } else {
                pol.preempted_want_mb = want_mb;
                pol.preempted_at_s = now;
            }
            ok
        };
        let auto_resumed = self.try_resume_preempted(&mut txn.policies);
        txn.commit()?;
        let action = if prev_active_mb.is_some() {
            "resized"
        } else {
            "resumed"
        };
        Ok(format!(
            "{{\"ok\":true,\"action\":{},\"guest_resumed\":{},\"slice\":{},\"preempted\":{},\"auto_resumed\":{}}}",
            json_str(action),
            guest_ok,
            new_sl.to_json(),
            json_str_array(&preempted_uuids),
            json_str_array(&auto_resumed),
        ))
    }

    /// Gracefully evict an active mdev's VRAM slice and auto-resume any waiting VMs.
    ///
    /// # Errors
    /// Returns `CoordError` if `uuid` is unregistered or eviction fails.
    pub fn release_vram(&self, uuid: &str) -> Result<String, CoordError> {
        let u = normalize_uuid(uuid)?;
        let mut txn = self.begin_txn(true)?;
        let mut cur = self.backend.get_slice(&u)?;
        {
            let pol = txn
                .policies
                .get_mut(&u)
                .ok_or_else(|| CoordError::new("ENOENT", format!("mdev {u} is not registered")))?;
            if cur.state == "active" {
                cur = self.graceful_evict(pol, cur.size_mb, false, false)?;
            }
            pol.preempted_want_mb = 0;
            pol.preempted_at_s = 0;
        }
        let auto_resumed = self.try_resume_preempted(&mut txn.policies);
        txn.commit()?;
        Ok(format!(
            "{{\"ok\":true,\"slice\":{},\"auto_resumed\":{}}}",
            cur.to_json(),
            json_str_array(&auto_resumed),
        ))
    }

    /// Evict active VMs exceeding their `idle_timeout_s` and always retry queued waiters.
    ///
    /// # Errors
    /// Returns `CoordError("EIO", ...)` if the state file is corrupt.
    pub fn sweep_idle(&self) -> Result<String, CoordError> {
        let mut txn = self.begin_txn(true)?;
        let now = (self.clock)();
        let uuids: Vec<String> = txn.policies.keys().cloned().collect();
        let mut evicted = Vec::new();
        for u in uuids {
            let should_check = txn
                .policies
                .get(&u)
                .is_some_and(|p| p.idle_timeout_s > 0 && now.saturating_sub(p.last_active_s) >= p.idle_timeout_s);
            if !should_check {
                continue;
            }
            let Ok(cur) = self.backend.get_slice(&u) else {
                continue;
            };
            if cur.state == "active" {
                if let Some(pol) = txn.policies.get_mut(&u) {
                    if self.graceful_evict(pol, cur.size_mb, true, true).is_ok() {
                        evicted.push(u);
                    }
                }
            }
        }
        let auto_resumed = self.try_resume_preempted(&mut txn.policies);
        txn.commit()?;
        Ok(format!(
            "{{\"ok\":true,\"evicted\":{},\"auto_resumed\":{}}}",
            json_str_array(&evicted),
            json_str_array(&auto_resumed),
        ))
    }

    /// Return a JSON status snapshot of all registered VMs (or a single `only_uuid`).
    ///
    /// # Errors
    /// Returns `CoordError("EIO", ...)` if the state file is corrupt.
    pub fn status(&self, only_uuid: Option<&str>) -> Result<String, CoordError> {
        let txn = self.begin_txn(false)?;
        let now = (self.clock)();
        let mut items: Vec<&VmPolicy> = txn
            .policies
            .values()
            .filter(|p| only_uuid.is_none_or(|u| p.uuid == u))
            .collect();
        items.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.uuid.cmp(&b.uuid)));

        let mut out = String::from("{\"ok\":true,\"vms\":[");
        for (idx, pol) in items.into_iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let slice_json = match self.backend.get_slice(&pol.uuid) {
                Ok(sl) => sl.to_json(),
                Err(e) => format!("{{\"state\":{}}}", json_str(&format!("error:{}", e.code))),
            };
            let cid_json = pol
                .guest_cid
                .map_or_else(|| String::from("null"), |c| c.to_string());
            let idle_s = now.saturating_sub(pol.last_active_s);
            let _ = write!(
                out,
                "{{\"uuid\":{},\"name\":{},\"priority\":{},\"max_vram_mb\":{},\
                 \"preemptible\":{},\"guest_cid\":{},\"idle_timeout_s\":{},\"idle_s\":{},\
                 \"preempted_want_mb\":{},\"guest_resumed\":{},\"slice\":{}}}",
                json_str(&pol.uuid),
                json_str(&pol.name),
                pol.priority,
                pol.max_vram_mb,
                pol.preemptible,
                cid_json,
                pol.idle_timeout_s,
                idle_s,
                pol.preempted_want_mb,
                pol.guest_resumed,
                slice_json,
            );
        }
        out.push_str("]}");
        Ok(out)
    }

    /// Dispatch a single JSON-line RPC message over admin Unix socket or guest `AF_VSOCK`.
    #[must_use]
    pub fn handle_rpc(&self, line: &str, is_admin: bool, bound_uuid: Option<&str>) -> String {
        match self.handle_rpc_inner(line, is_admin, bound_uuid) {
            Ok(resp) => resp,
            Err(err) => err.to_json(),
        }
    }

    fn handle_rpc_inner(
        &self,
        line: &str,
        is_admin: bool,
        bound_uuid: Option<&str>,
    ) -> Result<String, CoordError> {
        let msg = parse_flat_object(line)?;
        let op = match msg.get("op") {
            Some(JsonVal::Str(s)) => s.as_str(),
            _ => return Err(CoordError::new("EINVAL", "missing string field 'op'")),
        };

        if !is_admin {
            let Some(cid_uuid) = bound_uuid else {
                return Err(CoordError::new("EACCES", "unregistered guest CID"));
            };
            if !matches!(op, "request_vram" | "release_vram" | "heartbeat" | "status") {
                return Err(CoordError::new(
                    "EACCES",
                    format!("op {op:?} requires admin socket"),
                ));
            }
            if op == "status" {
                return self.status(Some(cid_uuid));
            }
            let req_uuid = match msg.get("uuid") {
                Some(JsonVal::Str(s)) => normalize_uuid(s)?,
                None => cid_uuid.to_owned(),
                _ => return Err(CoordError::new("EINVAL", "uuid must be a string")),
            };
            if req_uuid != cid_uuid {
                return Err(CoordError::new(
                    "EACCES",
                    "guest may only manage its own mdev UUID",
                ));
            }
            return match op {
                "request_vram" => self.request_vram(cid_uuid, extract_size_mb(&msg, "size_mb")?),
                "release_vram" => self.release_vram(cid_uuid),
                _ => self.heartbeat(cid_uuid),
            };
        }

        match op {
            "register" => {
                let uuid = require_str(&msg, "uuid")?;
                let name = optional_str(&msg, "name")?;
                let priority = optional_i32(&msg, "priority", 10)?;
                let max_vram_mb = if msg.contains_key("max_vram_mb") {
                    extract_size_mb(&msg, "max_vram_mb")?
                } else {
                    8192
                };
                let idle_timeout_s = optional_u64(&msg, "idle_timeout_s", 0)?;
                let preemptible = optional_bool(&msg, "preemptible", true)?;
                let force_evict_on_timeout = optional_bool(&msg, "force_evict_on_timeout", false)?;
                let guest_cid = optional_u32(&msg, "guest_cid")?;
                let guest_pause_cmd = optional_str(&msg, "guest_pause_cmd")?;
                let guest_resume_cmd = optional_str(&msg, "guest_resume_cmd")?;
                self.register(RegisterParams {
                    uuid,
                    name,
                    priority,
                    max_vram_mb,
                    idle_timeout_s,
                    preemptible,
                    force_evict_on_timeout,
                    guest_cid,
                    guest_pause_cmd,
                    guest_resume_cmd,
                    allow_hooks: false,
                })
            }
            "request_vram" => {
                self.request_vram(&require_str(&msg, "uuid")?, extract_size_mb(&msg, "size_mb")?)
            }
            "release_vram" => self.release_vram(&require_str(&msg, "uuid")?),
            "heartbeat" => self.heartbeat(&require_str(&msg, "uuid")?),
            "sweep_idle" => self.sweep_idle(),
            "status" => self.status(None),
            _ => Err(CoordError::new("EINVAL", format!("unknown op {op:?}"))),
        }
    }
}

fn require_str(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<String, CoordError> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => Ok(s.clone()),
        _ => Err(CoordError::new("EINVAL", format!("missing string field {key:?}"))),
    }
}

fn optional_str(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<Option<String>, CoordError> {
    match map.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s.clone())),
        _ => Err(CoordError::new("EINVAL", format!("field {key:?} must be a string"))),
    }
}

fn optional_bool(map: &BTreeMap<String, JsonVal>, key: &str, default: bool) -> Result<bool, CoordError> {
    match map.get(key) {
        None => Ok(default),
        Some(JsonVal::Bool(b)) => Ok(*b),
        _ => Err(CoordError::new("EINVAL", format!("field {key:?} must be a boolean"))),
    }
}

fn optional_i32(map: &BTreeMap<String, JsonVal>, key: &str, default: i32) -> Result<i32, CoordError> {
    match map.get(key) {
        None => Ok(default),
        Some(JsonVal::Int(v)) => {
            i32::try_from(*v).map_err(|_| CoordError::new("EINVAL", format!("{key:?} out of range")))
        }
        _ => Err(CoordError::new("EINVAL", format!("field {key:?} must be an integer"))),
    }
}

fn optional_u64(map: &BTreeMap<String, JsonVal>, key: &str, default: u64) -> Result<u64, CoordError> {
    match map.get(key) {
        None => Ok(default),
        Some(JsonVal::Int(v)) => {
            u64::try_from(*v).map_err(|_| CoordError::new("EINVAL", format!("{key:?} must be >= 0")))
        }
        _ => Err(CoordError::new("EINVAL", format!("field {key:?} must be an integer >= 0"))),
    }
}

fn optional_u32(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<Option<u32>, CoordError> {
    match map.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Int(v)) => u32::try_from(*v)
            .map(Some)
            .map_err(|_| CoordError::new("EINVAL", format!("{key:?} out of u32 range"))),
        _ => Err(CoordError::new("EINVAL", format!("field {key:?} must be an integer"))),
    }
}

fn extract_size_mb(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<u64, CoordError> {
    match map.get(key) {
        Some(JsonVal::Int(v)) => {
            let mb = u64::try_from(*v)
                .map_err(|_| CoordError::new("EINVAL", format!("{key:?} must be >= 0")))?;
            validate_size_mb(mb)
        }
        Some(JsonVal::Str(s)) => parse_size_mb(s),
        _ => Err(CoordError::new(
            "EINVAL",
            format!("field {key:?} must be an integer MiB or size string"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    const U1: &str = "11111111-1111-4111-8111-111111111111";
    const U2: &str = "22222222-2222-4222-8222-222222222222";
    const U3: &str = "33333333-3333-4333-8333-333333333333";

    struct FakeState {
        total_mb: u64,
        used_mb: u64,
        generation: u64,
        next_vm_id: u32,
        mdevs: BTreeMap<String, SliceInfo>,
        fail_resume_once: Option<String>,
        quarantine_on_evict_once: Option<String>,
    }

    #[derive(Clone)]
    struct FakeBackend(Arc<Mutex<FakeState>>);

    impl FakeBackend {
        fn new(total_mb: u64) -> Self {
            Self(Arc::new(Mutex::new(FakeState {
                total_mb,
                used_mb: 0,
                generation: 0,
                next_vm_id: 1,
                mdevs: BTreeMap::new(),
                fail_resume_once: None,
                quarantine_on_evict_once: None,
            })))
        }

        fn add_mdev(&self, uuid: &str, size_mb: u64, active: bool) {
            if let Ok(mut st) = self.0.lock() {
                st.generation = st.generation.saturating_add(1);
                let sl = if active {
                    let base = 0x620_0000_u64.saturating_add(st.used_mb << 20);
                    st.used_mb = st.used_mb.saturating_add(size_mb);
                    let vm_id = st.next_vm_id;
                    st.next_vm_id = st.next_vm_id.saturating_add(1);
                    SliceInfo {
                        base,
                        size_mb,
                        generation: st.generation,
                        vm_id,
                        bar1_slot: String::from("0"),
                        state: String::from("active"),
                    }
                } else {
                    SliceInfo {
                        base: 0,
                        size_mb,
                        generation: st.generation,
                        vm_id: 0,
                        bar1_slot: String::from("trapped"),
                        state: String::from("evicted"),
                    }
                };
                st.mdevs.insert(uuid.to_owned(), sl);
            }
        }
    }

    impl MdevBackend for FakeBackend {
        fn get_slice(&self, uuid: &str) -> Result<SliceInfo, CoordError> {
            let st = self
                .0
                .lock()
                .map_err(|_| CoordError::new("EIO", "lock poisoned"))?;
            st.mdevs
                .get(uuid)
                .cloned()
                .ok_or_else(|| CoordError::new("ENOENT", uuid))
        }

        fn evict(&self, uuid: &str) -> Result<SliceInfo, CoordError> {
            let mut st = self
                .0
                .lock()
                .map_err(|_| CoordError::new("EIO", "lock poisoned"))?;
            if st.quarantine_on_evict_once.as_deref() == Some(uuid) {
                st.quarantine_on_evict_once = None;
                let sl = st
                    .mdevs
                    .get(uuid)
                    .cloned()
                    .ok_or_else(|| CoordError::new("ENOENT", uuid))?;
                if sl.state == "active" {
                    st.used_mb = st.used_mb.saturating_sub(sl.size_mb);
                }
                st.mdevs.insert(
                    uuid.to_owned(),
                    SliceInfo {
                        base: 0,
                        size_mb: sl.size_mb,
                        generation: sl.generation,
                        vm_id: 0,
                        bar1_slot: String::from("trapped"),
                        state: String::from("quarantined"),
                    },
                );
                return Err(CoordError::new("EIO", "scrub failed; slice quarantined"));
            }
            let sl = st
                .mdevs
                .get(uuid)
                .cloned()
                .ok_or_else(|| CoordError::new("ENOENT", uuid))?;
            if sl.state == "active" {
                st.used_mb = st.used_mb.saturating_sub(sl.size_mb);
                let ev = SliceInfo {
                    base: 0,
                    size_mb: sl.size_mb,
                    generation: sl.generation,
                    vm_id: 0,
                    bar1_slot: String::from("trapped"),
                    state: String::from("evicted"),
                };
                st.mdevs.insert(uuid.to_owned(), ev.clone());
                return Ok(ev);
            }
            Ok(sl)
        }

        fn resume(&self, uuid: &str, size_mb: Option<u64>) -> Result<SliceInfo, CoordError> {
            let mut st = self
                .0
                .lock()
                .map_err(|_| CoordError::new("EIO", "lock poisoned"))?;
            if st.fail_resume_once.as_deref() == Some(uuid) {
                st.fail_resume_once = None;
                return Err(CoordError::new("EIO", "injected resume EIO"));
            }
            let sl = st
                .mdevs
                .get(uuid)
                .cloned()
                .ok_or_else(|| CoordError::new("ENOENT", uuid))?;
            let req = size_mb.unwrap_or(sl.size_mb);
            if sl.state == "active" {
                if req == sl.size_mb {
                    return Ok(sl);
                }
                return Err(CoordError::new("EBUSY", "already active"));
            }
            if st.used_mb.saturating_add(req) > st.total_mb {
                return Err(CoordError::new("ENOSPC", "No space left on device"));
            }
            st.generation = st.generation.saturating_add(1);
            let base = 0x620_0000_u64.saturating_add(st.used_mb << 20);
            st.used_mb = st.used_mb.saturating_add(req);
            let vm_id = st.next_vm_id;
            st.next_vm_id = st.next_vm_id.saturating_add(1);
            let active = SliceInfo {
                base,
                size_mb: req,
                generation: st.generation,
                vm_id,
                bar1_slot: String::from("0"),
                state: String::from("active"),
            };
            st.mdevs.insert(uuid.to_owned(), active.clone());
            Ok(active)
        }
    }

    fn reg_params(uuid: &str, name: &str, prio: i32, max_mb: u64) -> RegisterParams {
        RegisterParams {
            uuid: uuid.to_owned(),
            name: Some(name.to_owned()),
            priority: prio,
            max_vram_mb: max_mb,
            idle_timeout_s: 0,
            preemptible: true,
            force_evict_on_timeout: false,
            guest_cid: None,
            guest_pause_cmd: None,
            guest_resume_cmd: None,
            allow_hooks: true,
        }
    }

    #[test]
    fn quota_exact_sizes_resize_and_same_size_resume_retry() {
        let backend = FakeBackend::new(16_384);
        backend.add_mdev(U1, 1024, true);
        let events = Arc::new(Mutex::new(Vec::<(String, HookAction, u64)>::new()));
        let fail_resume = Arc::new(AtomicBool::new(false));
        let ev_c = Arc::clone(&events);
        let fr_c = Arc::clone(&fail_resume);
        let coord = Coordinator::with_hooks(
            backend.clone(),
            Some(Box::new(move |pol, act, sz| {
                if let Ok(mut v) = ev_c.lock() {
                    v.push((pol.uuid.clone(), act, sz));
                }
                !(act == HookAction::Resume && fr_c.load(Ordering::Acquire))
            })),
            Box::new(|| 1000),
            None,
        );
        assert!(coord.is_ok());
        let Ok(coord) = coord else { return };
        assert!(coord.register(reg_params(U1, "agent1", 10, 8192)).is_ok());

        // Non-exact LOCAL_MEMORY_RANGE size rejected.
        assert_eq!(parse_size_mb("1026").err().map(|e| e.code), Some("EINVAL"));
        assert_eq!(
            coord.request_vram(U1, 16_384).err().map(|e| e.code),
            Some("EACCES")
        );

        // Grow 1g -> 8g.
        let r = coord.request_vram(U1, 8192);
        assert!(r.as_ref().is_ok_and(|s| s.contains("\"action\":\"resized\"") && s.contains("\"size_mb\":8192")));

        // Shrink 8g -> 512m with failing resume hook -> retry on same-size request.
        fail_resume.store(true, Ordering::Release);
        let r2 = coord.request_vram(U1, 512);
        assert!(r2.as_ref().is_ok_and(|s| s.contains("\"guest_resumed\":false") && s.contains("\"size_mb\":512")));
        fail_resume.store(false, Ordering::Release);
        let r3 = coord.request_vram(U1, 512);
        assert!(r3.as_ref().is_ok_and(|s| s.contains("\"action\":\"resumed_guest\"") && s.contains("\"guest_resumed\":true")));
    }

    #[test]
    fn preemption_quota_clamp_and_eio_compensation() {
        let backend = FakeBackend::new(16_384);
        backend.add_mdev(U1, 8192, true);
        backend.add_mdev(U2, 8192, true);
        backend.add_mdev(U3, 8192, false);
        let Ok(coord) = Coordinator::with_hooks(
            backend.clone(),
            Some(Box::new(|_, _, _| true)),
            Box::new(|| 1000),
            None,
        ) else {
            return;
        };
        assert!(coord.register(reg_params(U1, "low", 10, 8192)).is_ok());
        assert!(coord.register(reg_params(U2, "med", 20, 8192)).is_ok());
        let mut p3 = reg_params(U3, "high", 50, 8192);
        p3.preemptible = false;
        assert!(coord.register(p3).is_ok());

        let r = coord.request_vram(U3, 8192);
        assert!(r.as_ref().is_ok_and(|s| s.contains(U1)));
        assert_eq!(backend.get_slice(U1).ok().map(|s| s.state), Some(String::from("evicted")));

        // Lowering U1 quota before U3 releases clamps auto-resume to 512 MiB.
        assert!(coord.register(reg_params(U1, "low", 10, 512)).is_ok());
        let rel = coord.release_vram(U3);
        assert!(rel.as_ref().is_ok_and(|s| s.contains(U1)));
        assert_eq!(backend.get_slice(U1).ok().map(|s| s.size_mb), Some(512));

        // EIO on resize resume compensates requester back to active 512 MiB.
        assert!(coord.register(reg_params(U1, "low", 10, 1024)).is_ok());
        if let Ok(mut st) = backend.0.lock() {
            st.fail_resume_once = Some(U1.to_owned());
        }
        assert_eq!(coord.request_vram(U1, 1024).err().map(|e| e.code), Some("EIO"));
        assert_eq!(backend.get_slice(U1).ok().map(|s| (s.state, s.size_mb)), Some((String::from("active"), 512)));
    }

    #[test]
    fn quarantined_evict_never_resumes_guest_and_sweep_retries_waiters() {
        let backend = FakeBackend::new(16_384);
        backend.add_mdev(U1, 1024, true);
        backend.add_mdev(U2, 1024, false);
        let events = Arc::new(Mutex::new(Vec::<(String, HookAction)>::new()));
        let ev_c = Arc::clone(&events);
        let Ok(coord) = Coordinator::with_hooks(
            backend.clone(),
            Some(Box::new(move |pol, act, _| {
                if let Ok(mut v) = ev_c.lock() {
                    v.push((pol.uuid.clone(), act));
                }
                true
            })),
            Box::new(|| 1000),
            None,
        ) else {
            return;
        };
        assert!(coord.register(reg_params(U1, "q", 10, 4096)).is_ok());
        assert!(coord.register(reg_params(U2, "w", 10, 4096)).is_ok());

        if let Ok(mut st) = backend.0.lock() {
            st.quarantine_on_evict_once = Some(U1.to_owned());
        }
        assert_eq!(coord.release_vram(U1).err().map(|e| e.code), Some("EIO"));
        assert_eq!(
            events.lock().ok().map(|v| v.clone()),
            Some(vec![(U1.to_owned(), HookAction::Pause)])
        );

        // Queued waiter retried on sweep_idle even when 0 new idle evictions occurred.
        if let Ok(mut m) = coord.policies.lock() {
            if let Some(p2) = m.get_mut(U2) {
                p2.preempted_want_mb = 1024;
                p2.preempted_at_s = 1000;
            }
        }
        let sw = coord.sweep_idle();
        assert!(sw.as_ref().is_ok_and(|s| s.contains("\"evicted\":[]") && s.contains(U2)));
        assert_eq!(backend.get_slice(U2).ok().map(|s| s.state), Some(String::from("active")));
    }

    #[test]
    fn guest_rpc_isolation_hook_lockdown_and_unix_server() {
        let backend = FakeBackend::new(16_384);
        backend.add_mdev(U1, 1024, true);
        backend.add_mdev(U2, 1024, true);
        let now = Arc::new(AtomicU64::new(1000));
        let now_c = Arc::clone(&now);
        let Ok(coord) = Coordinator::with_hooks(
            backend.clone(),
            Some(Box::new(|_, _, _| true)),
            Box::new(move || now_c.load(Ordering::Acquire)),
            None,
        ) else {
            return;
        };
        let mut p1 = reg_params(U1, "vm1", 10, 4096);
        p1.guest_cid = Some(10);
        p1.idle_timeout_s = 60;
        let mut p2 = reg_params(U2, "vm2", 10, 4096);
        p2.guest_cid = Some(11);
        p2.idle_timeout_s = 60;
        assert!(coord.register(p1).is_ok());
        assert!(coord.register(p2).is_ok());

        // Admin RPC cannot set hooks.
        let r_hook = coord.handle_rpc(
            &format!("{{\"op\":\"register\",\"uuid\":\"{U1}\",\"guest_pause_cmd\":\"/bin/true\"}}"),
            true,
            None,
        );
        assert!(r_hook.contains("\"code\":\"EACCES\""));

        // Guest RPC cannot register or touch U2.
        let r_other = coord.handle_rpc(
            &format!("{{\"op\":\"release_vram\",\"uuid\":\"{U2}\"}}"),
            false,
            Some(U1),
        );
        assert!(r_other.contains("\"code\":\"EACCES\""));

        // Guest RPC can resize its own bound UUID.
        let r_self = coord.handle_rpc(
            &format!("{{\"op\":\"request_vram\",\"uuid\":\"{U1}\",\"size_mb\":2048}}"),
            false,
            Some(U1),
        );
        assert!(r_self.contains("\"ok\":true") && r_self.contains("\"size_mb\":2048"));

        // Idle sweep evicts U2 while U1 stayed active.
        now.store(1040, Ordering::Release);
        assert!(coord.heartbeat(U1).is_ok());
        now.store(1065, Ordering::Release);
        let sw = coord.sweep_idle();
        assert!(sw.as_ref().is_ok_and(|s| s.contains(U2) && !s.contains(U1)));

        // Unix domain socket integration test.
        let sock_path = std::env::temp_dir().join(format!(
            "vgpu-coord-test-{}.sock",
            std::process::id()
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let coord_arc = Arc::new(coord);
        let srv_coord = Arc::clone(&coord_arc);
        let srv_stop = Arc::clone(&stop);
        let srv_path = sock_path.clone();
        let handle = thread::spawn(move || {
            let _ = transport::serve_unix(&srv_coord, &srv_path, 0, &srv_stop);
        });
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        if let Ok(mut stream) = UnixStream::connect(&sock_path) {
            let req = format!("{{\"op\":\"request_vram\",\"uuid\":\"{U2}\",\"size_mb\":4096}}\n");
            assert!(stream.write_all(req.as_bytes()).is_ok());
            let mut line = String::new();
            let mut rdr = BufReader::new(stream);
            assert!(rdr.read_line(&mut line).is_ok());
            assert!(line.contains("\"ok\":true") && line.contains("\"size_mb\":4096"));
        }
        stop.store(true, Ordering::Release);
        let _ = handle.join();
        let _ = fs::remove_file(&sock_path);
    }

    #[test]
    fn corrupt_state_fails_closed_and_pause_only_default_hook_preserves_waiter() {
        let state_path = std::env::temp_dir().join(format!(
            "vgpu-coord-corrupt-{}.state",
            std::process::id()
        ));
        let _ = fs::write(&state_path, "not-a-valid-header\n");
        let backend = FakeBackend::new(16_384);
        assert_eq!(
            Coordinator::new(backend.clone(), Some(state_path.clone()))
                .err()
                .map(|e| e.code),
            Some("EIO")
        );
        assert_eq!(
            fs::read_to_string(&state_path).ok(),
            Some(String::from("not-a-valid-header\n"))
        );
        let _ = fs::remove_file(&state_path);
        let mut lock_os = state_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let _ = fs::remove_file(PathBuf::from(lock_os));

        // Pause-only default hook preserves waiter until guest_resume_cmd is added.
        backend.add_mdev(U1, 1024, false);
        let Ok(c) = Coordinator::new(backend, None) else {
            return;
        };
        let mut p = reg_params(U1, "pause_only", 10, 2048);
        p.guest_pause_cmd = Some(String::from("/usr/bin/true"));
        assert!(c.register(p).is_ok());
        if let Ok(mut m) = c.policies.lock() {
            if let Some(pol) = m.get_mut(U1) {
                pol.preempted_want_mb = 1024;
                pol.preempted_at_s = 1000;
            }
        }
        let sw1 = c.sweep_idle();
        assert!(sw1.as_ref().is_ok_and(|s| s.contains("\"auto_resumed\":[]")));
        let mut p2 = reg_params(U1, "pause_only", 10, 2048);
        p2.guest_pause_cmd = Some(String::from("/usr/bin/true"));
        p2.guest_resume_cmd = Some(String::from("/usr/bin/true"));
        assert!(c.register(p2).is_ok());
        let sw2 = c.sweep_idle();
        assert!(sw2.as_ref().is_ok_and(|s| s.contains(U1)));
    }
}
