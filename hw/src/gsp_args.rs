//! Guest `GSP_ARGUMENTS_CACHED` start-up block: generation detect and queue arguments.
//!
//! A guest driver hands the module one block (the libos `RMARGS` region) that tells the
//! "GSP" where the message queues are. Two layouts exist:
//!
//! - **570 layout** (drivers 570..61x, e.g. 572.83): the block starts directly with
//!   `MESSAGE_QUEUE_INIT_ARGUMENTS` (`sharedMemPhysAddr` at offset 0).
//! - **62x layout** (620.85.02, 621.47): the block starts with a 16-byte header
//!   (`magic = "GSP "`, `size`, `flags`), then a reordered 64-byte
//!   `MESSAGE_QUEUE_INIT_ARGUMENTS` at offset 16.
//!
//! The switch is the first 32-bit word. A valid 570 block starts with a page-aligned
//! address, so its low 12 bits are zero and it can never equal the magic (`0x347` low bits).
//!
//! Strictly `#![no_std]`, zero `unsafe`, zero panics, zero heap allocation.

/// `GSP_ARGUMENTS_MAGIC_VALUE`: `"GSP "` as a little-endian word.
pub const GSP_ARGS_MAGIC: u32 = 0x2050_5347;

/// `GSP_ARGUMENTS_FLAG_IN_PM_TRANSITION`.
pub const GSP_ARGS_FLAG_IN_PM_TRANSITION: u64 = 0x01;
/// `GSP_ARGUMENTS_FLAG_STACK_IN_DMEM`.
pub const GSP_ARGS_FLAG_STACK_IN_DMEM: u64 = 0x02;
/// `GSP_ARGUMENTS_FLAG_RECOVERY_MARGIN_PRESENT`.
pub const GSP_ARGS_FLAG_RECOVERY_MARGIN_PRESENT: u64 = 0x04;
/// `GSP_ARGUMENTS_FLAG_SCAN_RECOVERY_MARGIN`.
pub const GSP_ARGS_FLAG_SCAN_RECOVERY_MARGIN: u64 = 0x08;

/// `MESSAGE_QUEUE_INIT_FLAG_ENCRYPTION` (confidential-compute queues; not supported).
pub const MQ_INIT_FLAG_ENCRYPTION: u64 = 0x01;

/// Bytes of the 62x block this parser needs: header (16) + queue arguments (64).
pub const GSP_ARGS_62X_PREFIX_SIZE: usize = 0x50;
/// `sizeof(GSP_ARGUMENTS_CACHED)` in the 62x tree (and what 621.47 reports in `size`).
pub const GSP_ARGS_62X_FULL_SIZE: usize = 0xc8;
/// Bytes of the 570 block this parser needs (`MESSAGE_QUEUE_INIT_ARGUMENTS`, 32 bytes).
pub const GSP_ARGS_570_PREFIX_SIZE: usize = 0x20;

/// 62x queue element header without encryption (`MCTP` magic, sizes, NVDM header).
pub const ELEM_HDR_SIZE_62X: u32 = 0x18;
/// Queue element size the module supports (4 KiB slots).
pub const ELEM_SIZE_MIN_62X: u32 = 0x1000;
/// Largest message the 62x driver announces (16 slots).
pub const ELEM_SIZE_MAX_62X_LIMIT: u32 = 0x1_0000;
/// `queueElementAlign` the module supports (log2; 4 KiB).
pub const ELEM_ALIGN_62X: u32 = 12;
/// Upper bound on the page-table entry count (same bound as the 570 path).
pub const MAX_GUEST_MQ_PTES: u32 = 1024;
/// `sizeof(msgqTxHeader)` in the 62x tree (v2.0 header).
pub const MSGQ_V2_TX_HDR_SIZE: u32 = 32;

// 62x offsets (bytes from the start of `GSP_ARGUMENTS_CACHED`).
const OFF62_SIZE: usize = 0x04;
const OFF62_FLAGS: usize = 0x08;
const OFF62_MQ_FLAGS: usize = 0x10;
const OFF62_SHARED_PA: usize = 0x18;
const OFF62_CMD_OFF: usize = 0x20;
const OFF62_STAT_OFF: usize = 0x28;
const OFF62_ELEM_HDR: usize = 0x30;
const OFF62_ELEM_MIN: usize = 0x34;
const OFF62_ELEM_MAX: usize = 0x38;
const OFF62_HDR_ALIGN: usize = 0x3c;
const OFF62_ELEM_ALIGN: usize = 0x40;
const OFF62_PTE_COUNT: usize = 0x44;

// 570 offsets.
const OFF570_SHARED_PA: usize = 0x00;
const OFF570_PTE_COUNT: usize = 0x08;
const OFF570_CMD_OFF: usize = 0x10;
const OFF570_STAT_OFF: usize = 0x18;

/// Why a start-up block was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GspArgsError {
    /// The buffer is shorter than the fields that have to be read.
    TooShort,
    /// 62x `size` field is smaller than the header + queue arguments, or larger than a page.
    BadSize,
    /// The queue arguments ask for encrypted queues.
    EncryptedUnsupported,
    /// Queue-argument flag bits the module does not know.
    UnknownMqFlags,
    /// Shared-memory address is zero or not page-aligned.
    BadAddress,
    /// Page-table entry count is zero or above [`MAX_GUEST_MQ_PTES`].
    BadPteCount,
    /// Element header size, element sizes or alignments are not the supported 62x values.
    BadElement,
    /// Queue offsets do not describe two non-overlapping queues inside the shared memory.
    BadGeometry,
}

/// Queue arguments in the 570 layout, decoded but **not** validated.
///
/// The kernel glue keeps its own validation for this layout; this struct exists so the
/// detector has one return type and the 570 decode is testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MqArgs570 {
    /// `sharedMemPhysAddr`.
    pub shared_mem_pa: u64,
    /// `pageTableEntryCount`.
    pub pte_count: u32,
    /// `cmdQueueOffset`.
    pub cmd_queue_off: u64,
    /// `statQueueOffset`.
    pub stat_queue_off: u64,
}

/// Validated queue arguments of a 62x guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MqArgs62x {
    /// `GSP_ARGUMENTS_CACHED.size` as the guest reported it.
    pub args_size: u32,
    /// `GSP_ARGUMENTS_CACHED.flags` (`GSP_ARGS_FLAG_*`). Not validated: unknown bits pass.
    pub args_flags: u64,
    /// `MESSAGE_QUEUE_INIT_ARGUMENTS.flags` (always 0 once validated).
    pub mq_flags: u64,
    /// Guest-physical address of the shared memory (it starts with its own page table).
    pub shared_mem_pa: u64,
    /// Number of page-table entries (pages of shared memory).
    pub pte_count: u32,
    /// Byte offset of the command queue (guest to GSP) in the shared memory.
    pub cmd_queue_off: u64,
    /// Byte offset of the status queue (GSP to guest) in the shared memory.
    pub stat_queue_off: u64,
    /// Command queue size in bytes (`stat_queue_off - cmd_queue_off`).
    pub cmd_queue_size: u32,
    /// Status queue size in bytes (shared memory end minus `stat_queue_off`).
    pub stat_queue_size: u32,
    /// Offset of the first element inside each queue (`ALIGN_UP(32, 1 << elem_align)`).
    pub entry_off: u32,
    /// Element slots in the command queue.
    pub cmd_msg_count: u32,
    /// Element slots in the status queue.
    pub stat_msg_count: u32,
    /// `queueElementHdrSize` (0x18).
    pub elem_hdr_size: u32,
    /// `queueElementSizeMin` (slot size, 0x1000).
    pub elem_size_min: u32,
    /// `queueElementSizeMax` (largest message, bytes).
    pub elem_size_max: u32,
    /// `queueHeaderAlign` (log2).
    pub hdr_align: u32,
    /// `queueElementAlign` (log2).
    pub elem_align: u32,
}

/// Result of looking at a guest start-up block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestGspArgs {
    /// No magic: today's 570 layout. Fields are decoded only.
    Layout570(MqArgs570),
    /// `"GSP "` magic: 62x layout, validated.
    Layout62x(MqArgs62x),
}

fn le16(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let bytes: [u8; 2] = buf.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn le32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn le64(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// `true` when the block starts with the 62x `"GSP "` magic.
#[must_use]
pub fn has_62x_magic(buf: &[u8]) -> bool {
    le32(buf, 0) == Some(GSP_ARGS_MAGIC)
}

/// Looks at the first bytes of a guest start-up block and decodes the queue arguments.
///
/// - No magic: returns [`GuestGspArgs::Layout570`] with the fields decoded and no checks
///   (needs [`GSP_ARGS_570_PREFIX_SIZE`] bytes).
/// - Magic present: returns [`GuestGspArgs::Layout62x`] after full validation
///   (needs [`GSP_ARGS_62X_PREFIX_SIZE`] bytes), or the reason it was refused.
///
/// # Errors
/// [`GspArgsError`] when the buffer is too short or a 62x block is inconsistent.
pub fn parse_guest_gsp_args(buf: &[u8]) -> Result<GuestGspArgs, GspArgsError> {
    if has_62x_magic(buf) {
        return parse_62x(buf).map(GuestGspArgs::Layout62x);
    }
    let t = GspArgsError::TooShort;
    Ok(GuestGspArgs::Layout570(MqArgs570 {
        shared_mem_pa: le64(buf, OFF570_SHARED_PA).ok_or(t)?,
        pte_count: le32(buf, OFF570_PTE_COUNT).ok_or(t)?,
        cmd_queue_off: le64(buf, OFF570_CMD_OFF).ok_or(t)?,
        stat_queue_off: le64(buf, OFF570_STAT_OFF).ok_or(t)?,
    }))
}

fn parse_62x(buf: &[u8]) -> Result<MqArgs62x, GspArgsError> {
    let t = GspArgsError::TooShort;
    if buf.len() < GSP_ARGS_62X_PREFIX_SIZE {
        return Err(t);
    }
    let args_size = u32::from(le16(buf, OFF62_SIZE).ok_or(t)?);
    let size_ok = usize::try_from(args_size)
        .is_ok_and(|s| (GSP_ARGS_62X_PREFIX_SIZE..=4096).contains(&s));
    if !size_ok {
        return Err(GspArgsError::BadSize);
    }
    let args_flags = le64(buf, OFF62_FLAGS).ok_or(t)?;

    let mq_flags = le64(buf, OFF62_MQ_FLAGS).ok_or(t)?;
    if mq_flags & MQ_INIT_FLAG_ENCRYPTION != 0 {
        return Err(GspArgsError::EncryptedUnsupported);
    }
    if mq_flags != 0 {
        return Err(GspArgsError::UnknownMqFlags);
    }

    let shared_mem_pa = le64(buf, OFF62_SHARED_PA).ok_or(t)?;
    let cmd_queue_off = le64(buf, OFF62_CMD_OFF).ok_or(t)?;
    let stat_queue_off = le64(buf, OFF62_STAT_OFF).ok_or(t)?;
    let elem_hdr_size = le32(buf, OFF62_ELEM_HDR).ok_or(t)?;
    let elem_size_min = le32(buf, OFF62_ELEM_MIN).ok_or(t)?;
    let elem_size_max = le32(buf, OFF62_ELEM_MAX).ok_or(t)?;
    let hdr_align = le32(buf, OFF62_HDR_ALIGN).ok_or(t)?;
    let elem_align = le32(buf, OFF62_ELEM_ALIGN).ok_or(t)?;
    let pte_count = le32(buf, OFF62_PTE_COUNT).ok_or(t)?;

    if shared_mem_pa == 0 || shared_mem_pa & 0xfff != 0 {
        return Err(GspArgsError::BadAddress);
    }
    if pte_count == 0 || pte_count > MAX_GUEST_MQ_PTES {
        return Err(GspArgsError::BadPteCount);
    }

    // Element framing: only the plain (no encryption) 62x framing with 4 KiB slots.
    if elem_hdr_size != ELEM_HDR_SIZE_62X
        || elem_size_min != ELEM_SIZE_MIN_62X
        || elem_align != ELEM_ALIGN_62X
        || hdr_align > elem_align
        || elem_size_max < elem_size_min
        || elem_size_max > ELEM_SIZE_MAX_62X_LIMIT
        || elem_size_max.checked_rem(elem_size_min) != Some(0)
    {
        return Err(GspArgsError::BadElement);
    }
    // entryOff = ALIGN_UP(sizeof(msgqTxHeader), 1 << queueElementAlign) (msgq.c).
    let entry_off = MSGQ_V2_TX_HDR_SIZE
        .checked_next_multiple_of(ELEM_SIZE_MIN_62X)
        .ok_or(GspArgsError::BadElement)?;

    // Geometry, in full 64-bit width before narrowing.
    let g = GspArgsError::BadGeometry;
    let total = u64::from(pte_count) << 12u32;
    let table_bytes = u64::from(pte_count)
        .checked_mul(8)
        .and_then(|b| b.checked_next_multiple_of(0x1000))
        .ok_or(g)?;
    if cmd_queue_off & 0xfff != 0 || stat_queue_off & 0xfff != 0 {
        return Err(g);
    }
    if cmd_queue_off < table_bytes || cmd_queue_off >= stat_queue_off || stat_queue_off >= total {
        return Err(g);
    }
    let cmd_sz64 = stat_queue_off.checked_sub(cmd_queue_off).ok_or(g)?;
    let stat_sz64 = total.checked_sub(stat_queue_off).ok_or(g)?;
    let min_q = u64::from(entry_off)
        .checked_add(u64::from(elem_size_min))
        .ok_or(g)?;
    if cmd_sz64 < min_q || stat_sz64 < min_q {
        return Err(g);
    }
    let cmd_queue_size = u32::try_from(cmd_sz64).map_err(|_| g)?;
    let stat_queue_size = u32::try_from(stat_sz64).map_err(|_| g)?;
    let cmd_msg_count = cmd_queue_size
        .checked_sub(entry_off)
        .and_then(|v| v.checked_div(elem_size_min))
        .ok_or(g)?;
    let stat_msg_count = stat_queue_size
        .checked_sub(entry_off)
        .and_then(|v| v.checked_div(elem_size_min))
        .ok_or(g)?;
    // A message of elem_size_max bytes has to fit in each ring.
    let max_slots = elem_size_max.checked_div(elem_size_min).ok_or(g)?;
    if cmd_msg_count < max_slots || stat_msg_count < max_slots {
        return Err(g);
    }

    Ok(MqArgs62x {
        args_size,
        args_flags,
        mq_flags,
        shared_mem_pa,
        pte_count,
        cmd_queue_off,
        stat_queue_off,
        cmd_queue_size,
        stat_queue_size,
        entry_off,
        cmd_msg_count,
        stat_msg_count,
        elem_hdr_size,
        elem_size_min,
        elem_size_max,
        hdr_align,
        elem_align,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// First 256 bytes a 621.47 guest handed over (`RmGspBootInitialShift=0`).
    const DUMP_A: [u32; 64] = [
        0x2050_5347, 0x0000_00c8, 0x0000_0002, 0x0000_0000, // 00
        0x0000_0000, 0x0000_0000, 0x1002_a000, 0x0000_0001, // 10
        0x0000_1000, 0x0000_0000, 0x0004_1000, 0x0000_0000, // 20
        0x0000_0018, 0x0000_1000, 0x0001_0000, 0x0000_0004, // 30
        0x0000_000c, 0x0000_00c1, 0x0000_0000, 0x0000_0000, // 40
        0, 0, 0, 0, // 50
        0, 0, 0, 0, // 60
        0, 0, 0, 0, // 70
        0x0000_0000, 0x0000_0000, 0xffed_b000, 0x0000_0001, // 80
        0x0000_1000, 0x0000_0000, 0xf5a6_6000, 0x0000_0001, // 90
        0x0358_7400, 0x0000_0000, 0x0000_0000, 0x0000_0000, // a0
        0x0000_0000, 0x0000_0000, 0x3926_6000, 0x0000_0001, // b0
        0x0018_0000, 0x0000_0000, 0x0000_0000, 0x0000_0000, // c0
        0, 0, 0, 0, // d0
        0, 0, 0, 0, // e0
        0, 0, 0, 0, // f0
    ];

    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn dump_a() -> Vec<u8> {
        bytes(&DUMP_A)
    }

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn parse62(b: &[u8]) -> Result<MqArgs62x, GspArgsError> {
        match parse_guest_gsp_args(b)? {
            GuestGspArgs::Layout62x(a) => Ok(a),
            GuestGspArgs::Layout570(_) => panic!("expected the 62x layout"),
        }
    }

    #[test]
    fn dump_a_decodes() {
        let a = parse62(&dump_a()).unwrap();
        assert_eq!(
            a,
            MqArgs62x {
                args_size: 0xc8,
                args_flags: GSP_ARGS_FLAG_STACK_IN_DMEM,
                mq_flags: 0,
                shared_mem_pa: 0x1_1002_a000,
                pte_count: 0xc1,
                cmd_queue_off: 0x1000,
                stat_queue_off: 0x4_1000,
                cmd_queue_size: 0x4_0000,
                stat_queue_size: 0x8_0000,
                entry_off: 0x1000,
                cmd_msg_count: 63,
                stat_msg_count: 127,
                elem_hdr_size: 0x18,
                elem_size_min: 0x1000,
                elem_size_max: 0x1_0000,
                hdr_align: 4,
                elem_align: 12,
            }
        );
        // The reported size is exactly the 62x struct size.
        assert_eq!(usize::try_from(a.args_size).unwrap(), GSP_ARGS_62X_FULL_SIZE);
        // Page table (0xc1 entries -> one page) + command queue + status queue fill the memory.
        assert_eq!(
            0x1000 + u64::from(a.cmd_queue_size) + u64::from(a.stat_queue_size),
            u64::from(a.pte_count) << 12
        );
    }

    #[test]
    fn dump_a_prefix_is_enough() {
        let full = dump_a();
        assert_eq!(
            parse62(&full[..GSP_ARGS_62X_PREFIX_SIZE]).unwrap(),
            parse62(&full).unwrap()
        );
        assert_eq!(
            parse_guest_gsp_args(&full[..GSP_ARGS_62X_PREFIX_SIZE - 1]),
            Err(GspArgsError::TooShort)
        );
        assert_eq!(parse_guest_gsp_args(&full[..4]), Err(GspArgsError::TooShort));
    }

    #[test]
    fn dump_b_known_words() {
        // Dump B (shift=2): only the words at 0x08 and 0x18 are known to differ.
        let mut b = dump_a();
        put32(&mut b, 0x08, 0x0000_000e);
        put32(&mut b, 0x18, 0x173f_a000);
        put32(&mut b, 0x1c, 0x0000_0001);
        let a = parse62(&b).unwrap();
        assert_eq!(
            a.args_flags,
            GSP_ARGS_FLAG_STACK_IN_DMEM
                | GSP_ARGS_FLAG_RECOVERY_MARGIN_PRESENT
                | GSP_ARGS_FLAG_SCAN_RECOVERY_MARGIN
        );
        assert_eq!(a.shared_mem_pa, 0x1_173f_a000);
        assert_eq!(a.pte_count, 0xc1);
        assert_eq!(a.stat_msg_count, 127);
    }

    #[test]
    fn layout_570_block_is_not_62x() {
        // 570 layout: sharedMemPhysAddr, pageTableEntryCount, cmd/stat offsets, then
        // GSP_SR_INIT_ARGUMENTS and the rest.
        let mut b = [0u8; 256];
        put64(&mut b, 0x00, 0x1_2345_6000);
        put32(&mut b, 0x08, 0x81);
        put64(&mut b, 0x10, 0x1000);
        put64(&mut b, 0x18, 0x4_1000);
        assert!(!has_62x_magic(&b));
        assert_eq!(
            parse_guest_gsp_args(&b),
            Ok(GuestGspArgs::Layout570(MqArgs570 {
                shared_mem_pa: 0x1_2345_6000,
                pte_count: 0x81,
                cmd_queue_off: 0x1000,
                stat_queue_off: 0x4_1000,
            }))
        );
        // The 570 decode needs only its own 32 bytes.
        assert!(parse_guest_gsp_args(&b[..GSP_ARGS_570_PREFIX_SIZE]).is_ok());
        assert_eq!(
            parse_guest_gsp_args(&b[..GSP_ARGS_570_PREFIX_SIZE - 1]),
            Err(GspArgsError::TooShort)
        );
    }

    #[test]
    fn page_aligned_570_address_never_matches_magic() {
        // Any page-aligned address has zero low 12 bits; the magic does not.
        assert_ne!(GSP_ARGS_MAGIC & 0xfff, 0);
        // A 62x block read as 570 (what the module did before): bogus address, ptes = flags.
        let b = dump_a();
        let pa = le64(&b, 0).unwrap();
        assert_eq!(pa, 0xc8_2050_5347);
        assert_eq!(le32(&b, 8).unwrap(), 2);
    }

    #[test]
    fn garbage_is_rejected_or_570() {
        assert_eq!(parse_guest_gsp_args(&[]), Err(GspArgsError::TooShort));
        // All-ones: no magic, decoded as 570 with nonsense the C checks refuse (ptes > 1024).
        let ff = [0xffu8; 256];
        match parse_guest_gsp_args(&ff).unwrap() {
            GuestGspArgs::Layout570(a) => assert!(a.pte_count > MAX_GUEST_MQ_PTES),
            GuestGspArgs::Layout62x(_) => panic!("garbage accepted as 62x"),
        }
        // Magic followed by zeros.
        let mut z = [0u8; 256];
        put32(&mut z, 0, GSP_ARGS_MAGIC);
        assert_eq!(parse_guest_gsp_args(&z), Err(GspArgsError::BadSize));
        // Magic followed by all-ones.
        let mut f = [0xffu8; 256];
        put32(&mut f, 0, GSP_ARGS_MAGIC);
        assert_eq!(parse_guest_gsp_args(&f), Err(GspArgsError::BadSize));
        // Magic, a valid size, then all-ones.
        put32(&mut f, 4, 0xc8);
        assert_eq!(parse_guest_gsp_args(&f), Err(GspArgsError::EncryptedUnsupported));
    }

    fn reject(off: usize, val: u32, want: GspArgsError) {
        let mut b = dump_a();
        put32(&mut b, off, val);
        assert_eq!(parse_guest_gsp_args(&b), Err(want), "off={off:#x} val={val:#x}");
    }

    #[test]
    fn inconsistent_62x_values_are_rejected() {
        use GspArgsError as E;
        reject(0x04, 0x4f, E::BadSize);
        reject(0x04, 0x1001, E::BadSize);
        reject(0x10, 1, E::EncryptedUnsupported);
        reject(0x10, 2, E::UnknownMqFlags);
        reject(0x14, 1, E::UnknownMqFlags);
        // Address: zero (both halves) or not page-aligned.
        reject(0x18, 0x1002_a004, E::BadAddress);
        let mut b = dump_a();
        put64(&mut b, 0x18, 0);
        assert_eq!(parse_guest_gsp_args(&b), Err(E::BadAddress));
        // PTE count.
        reject(0x44, 0, E::BadPteCount);
        reject(0x44, 1025, E::BadPteCount);
        // Element framing.
        reject(0x30, 0x30, E::BadElement); // 570 header size
        reject(0x30, 0x28, E::BadElement); // encrypted header size
        reject(0x34, 0x2000, E::BadElement);
        reject(0x34, 0, E::BadElement);
        reject(0x38, 0x800, E::BadElement);
        reject(0x38, 0x1800, E::BadElement);
        reject(0x38, 0x2_0000, E::BadElement);
        reject(0x3c, 13, E::BadElement);
        reject(0x40, 16, E::BadElement);
        // Geometry.
        reject(0x20, 0, E::BadGeometry); // command queue over the page table
        reject(0x20, 0x1800, E::BadGeometry); // not page-aligned
        reject(0x20, 0x4_1000, E::BadGeometry); // cmd == stat
        reject(0x24, 1, E::BadGeometry); // cmd offset above 4 GiB
        reject(0x28, 0xc_1000, E::BadGeometry); // stat at the end
        reject(0x2c, 1, E::BadGeometry);
        reject(0x28, 0x2000, E::BadGeometry); // command queue of one page: no room
        reject(0x28, 0xc_0000, E::BadGeometry); // status queue of one page
        reject(0x28, 0x1_0000, E::BadGeometry); // command ring (14 slots) below a max message
        reject(0x44, 0x50, E::BadGeometry); // status ring too small for a max message
    }

    #[test]
    fn unknown_top_level_flags_pass_through() {
        let mut b = dump_a();
        put64(&mut b, 0x08, 0x8000_0000_0000_000f);
        assert_eq!(parse62(&b).unwrap().args_flags, 0x8000_0000_0000_000f);
    }

    #[test]
    fn largest_pte_count_is_accepted() {
        // 1024 entries need two page-table pages: command queue may not start below 0x2000.
        let mut b = dump_a();
        put32(&mut b, 0x44, 1024);
        put32(&mut b, 0x20, 0x2000);
        let a = parse62(&b).unwrap();
        assert_eq!(a.cmd_queue_size, 0x3_f000);
        assert_eq!(a.stat_queue_size, 0x40_0000 - 0x4_1000);
        put32(&mut b, 0x20, 0x1000);
        assert_eq!(parse_guest_gsp_args(&b), Err(GspArgsError::BadGeometry));
    }
}
