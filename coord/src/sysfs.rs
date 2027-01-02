//! Direct `/sys/bus/mdev/devices/<uuid>/vram_*` backend and `MdevBackend` trait.

use crate::json::json_str;
use crate::{CoordError, normalize_uuid};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Parsed snapshot of `/sys/bus/mdev/devices/<uuid>/vram_slice`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceInfo {
    /// Physical VRAM slice base offset in bytes (`0` when evicted/parked).
    pub base: u64,
    /// Configured or active slice size in MiB.
    pub size_mb: u64,
    /// Monotonic slice generation counter.
    pub generation: u64,
    /// Active leased hardware `vm_id` (`1..=32`, or `0` when parked/evicted).
    pub vm_id: u32,
    /// Active EPT BAR1 slot index (`"0"`..`"23"`) or `"trapped"`.
    pub bar1_slot: String,
    /// Kernel release-machine state (`"active"`, `"evicted"`, `"quarantined"`, `"zero_fb"`).
    pub state: String,
}

impl SliceInfo {
    /// Render this slice snapshot as a compact JSON object.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"base\":{},\"size_mb\":{},\"gen\":{},\"vm_id\":{},\"bar1_slot\":{},\"state\":{}}}",
            self.base,
            self.size_mb,
            self.generation,
            self.vm_id,
            json_str(&self.bar1_slot),
            json_str(&self.state),
        );
        out
    }

    /// Render a tenant-redacted JSON object (omits host `base`, `vm_id`, and `bar1_slot`, F-4).
    #[must_use]
    pub fn to_guest_json(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"size_mb\":{},\"gen\":{},\"state\":{}}}",
            self.size_mb,
            self.generation,
            json_str(&self.state),
        );
        out
    }
}

/// Abstract backend for reading and mutating per-mdev VRAM slice state.
pub trait MdevBackend: Send + Sync {
    /// Read current slice metadata for `uuid`.
    ///
    /// # Errors
    /// Returns `CoordError` if the mdev is missing or unreadable.
    fn get_slice(&self, uuid: &str) -> Result<SliceInfo, CoordError>;

    /// Evict and scrub the active slice for `uuid`.
    ///
    /// # Errors
    /// Returns `CoordError` if eviction fails in the kernel.
    fn evict(&self, uuid: &str) -> Result<SliceInfo, CoordError>;

    /// Resume an evicted slice, optionally resizing to `size_mb`.
    ///
    /// # Errors
    /// Returns `CoordError("ENOSPC", ...)` when VRAM or active slots are exhausted,
    /// or another `CoordError` code on kernel error.
    fn resume(&self, uuid: &str, size_mb: Option<u64>) -> Result<SliceInfo, CoordError>;
}

/// Parse kernel `vram_slice` sysfs content into [`SliceInfo`].
///
/// Expected format:
/// `base=0x... size=0x... gen=<N> [vm_id=<N>] [bar1_slot=<N|trapped>] state=<S>`
///
/// # Errors
/// Returns `CoordError("EIO", ...)` if any required field is missing or malformed.
pub fn parse_slice_line(text: &str) -> Result<SliceInfo, CoordError> {
    let mut base: Option<u64> = None;
    let mut size_bytes: Option<u64> = None;
    let mut generation: Option<u64> = None;
    let mut vm_id: u32 = 0;
    let mut bar1_slot = String::from("trapped");
    let mut state: Option<String> = None;

    for tok in text.split_whitespace() {
        if let Some(hex) = tok.strip_prefix("base=0x").or_else(|| tok.strip_prefix("base=0X")) {
            base = u64::from_str_radix(hex, 16).ok();
        } else if let Some(hex) =
            tok.strip_prefix("size=0x").or_else(|| tok.strip_prefix("size=0X"))
        {
            size_bytes = u64::from_str_radix(hex, 16).ok();
        } else if let Some(v) = tok.strip_prefix("gen=") {
            generation = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("vm_id=") {
            vm_id = v
                .parse::<u32>()
                .map_err(|_| CoordError::new("EIO", format!("bad vm_id in vram_slice: {text}")))?;
        } else if let Some(v) = tok.strip_prefix("bar1_slot=") {
            v.clone_into(&mut bar1_slot);
        } else if let Some(v) = tok.strip_prefix("state=") {
            state = Some(v.to_owned());
        }
    }

    let Some(base_val) = base else {
        return Err(CoordError::new("EIO", format!("missing base in vram_slice: {text}")));
    };
    let Some(size_val) = size_bytes else {
        return Err(CoordError::new("EIO", format!("missing size in vram_slice: {text}")));
    };
    let Some(gen_val) = generation else {
        return Err(CoordError::new("EIO", format!("missing gen in vram_slice: {text}")));
    };
    let Some(state_val) = state else {
        return Err(CoordError::new("EIO", format!("missing state in vram_slice: {text}")));
    };

    Ok(SliceInfo {
        base: base_val,
        size_mb: size_val >> 20,
        generation: gen_val,
        vm_id,
        bar1_slot,
        state: state_val,
    })
}

fn map_io_err(err: &io::Error) -> CoordError {
    let code = match err.raw_os_error() {
        Some(2) => "ENOENT",
        Some(13) => "EACCES",
        Some(16) => "EBUSY",
        Some(22) => "EINVAL",
        Some(28) => "ENOSPC",
        _ => match err.kind() {
            io::ErrorKind::NotFound => "ENOENT",
            io::ErrorKind::PermissionDenied => "EACCES",
            io::ErrorKind::InvalidInput => "EINVAL",
            _ => "EIO",
        },
    };
    CoordError::new(code, err.to_string())
}

/// Real Linux sysfs backend talking to `/sys/bus/mdev/devices/<uuid>/vram_*`.
#[derive(Debug, Clone)]
pub struct SysfsBackend {
    root: PathBuf,
}

impl SysfsBackend {
    /// Create a sysfs backend rooted at `root` (normally `/sys/bus/mdev/devices`).
    #[must_use]
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    fn mdev_dir(&self, uuid: &str) -> Result<PathBuf, CoordError> {
        let norm = normalize_uuid(uuid)?;
        let dir = self.root.join(&norm);
        if !dir.exists() {
            return Err(CoordError::new(
                "ENOENT",
                format!("mdev {norm} not found under {}", self.root.display()),
            ));
        }
        Ok(dir)
    }
}

impl MdevBackend for SysfsBackend {
    fn get_slice(&self, uuid: &str) -> Result<SliceInfo, CoordError> {
        let path = self.mdev_dir(uuid)?.join("vram_slice");
        let text = fs::read_to_string(&path).map_err(|e| map_io_err(&e))?;
        parse_slice_line(text.trim())
    }

    fn evict(&self, uuid: &str) -> Result<SliceInfo, CoordError> {
        let path = self.mdev_dir(uuid)?.join("vram_evict");
        fs::write(&path, b"1").map_err(|e| map_io_err(&e))?;
        self.get_slice(uuid)
    }

    fn resume(&self, uuid: &str, size_mb: Option<u64>) -> Result<SliceInfo, CoordError> {
        let dir = self.mdev_dir(uuid)?;
        if let Some(mb) = size_mb {
            fs::write(dir.join("vram_resume_mb"), mb.to_string()).map_err(|e| map_io_err(&e))?;
        } else {
            fs::write(dir.join("vram_evict"), b"0").map_err(|e| map_io_err(&e))?;
        }
        self.get_slice(uuid)
    }
}
