//! Deterministic, zero-dependency property and adversarial fuzz-style tests
//! for `vgpu-coord` JSON parsing, RPC dispatch, cross-tenant redaction,
//! CID authentication, and slowloris/flood resilience.
//!
//! Adds 0 bytes to shipping `vgpu-rs-coord` (compiled only under `cargo test`).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::indexing_slicing,
    clippy::items_after_statements,
    clippy::too_many_lines,
    clippy::unwrap_used
)]

use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use vgpu_coord::json::parse_flat_object;
use vgpu_coord::sysfs::{MdevBackend, SliceInfo, SysfsBackend};
use vgpu_coord::transport::serve_unix;
use vgpu_coord::{CoordError, Coordinator, RegisterParams};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

struct MockBackend {
    slices: Mutex<BTreeMap<String, SliceInfo>>,
    free_mb: Mutex<u64>,
}

impl MockBackend {
    fn new(entries: &[(&str, u64)], free_mb: u64) -> Self {
        let mut map = BTreeMap::new();
        for (i, (u, sz)) in entries.iter().enumerate() {
            map.insert(
                (*u).to_string(),
                SliceInfo {
                    base: 0x1000_0000u64 + (i as u64) * 0x1_0000_0000,
                    size_mb: *sz,
                    generation: 1,
                    vm_id: (i as u32) + 1,
                    bar1_slot: i.to_string(),
                    state: "active".to_string(),
                },
            );
        }
        Self {
            slices: Mutex::new(map),
            free_mb: Mutex::new(free_mb),
        }
    }
}

impl MdevBackend for MockBackend {
    fn get_slice(&self, uuid: &str) -> Result<SliceInfo, CoordError> {
        self.slices
            .lock()
            .unwrap()
            .get(uuid)
            .cloned()
            .ok_or_else(|| CoordError::new("ENOENT", "missing"))
    }
    fn evict(&self, uuid: &str) -> Result<SliceInfo, CoordError> {
        let mut map = self.slices.lock().unwrap();
        let s = map
            .get_mut(uuid)
            .ok_or_else(|| CoordError::new("ENOENT", "missing"))?;
        if s.state == "active" {
            *self.free_mb.lock().unwrap() += s.size_mb;
            s.state = "evicted".to_string();
            s.size_mb = 0;
            s.base = 0;
            s.vm_id = 0;
        }
        Ok(s.clone())
    }
    fn resume(&self, uuid: &str, size_mb: Option<u64>) -> Result<SliceInfo, CoordError> {
        let mut map = self.slices.lock().unwrap();
        let s = map
            .get_mut(uuid)
            .ok_or_else(|| CoordError::new("ENOENT", "missing"))?;
        let want = size_mb.unwrap_or(512);
        let mut free = self.free_mb.lock().unwrap();
        if *free < want {
            return Err(CoordError::new("ENOSPC", "insufficient vram"));
        }
        *free -= want;
        s.state = "active".to_string();
        s.size_mb = want;
        s.generation += 1;
        s.base = 0x2000_0000;
        s.vm_id = 1;
        Ok(s.clone())
    }
}

#[test]
fn fuzz_coord_json_parser_and_rpc_isolation() {
    let mut rng = SplitMix64::new(0xc00d_cafe_0110_2027);
    let alphabet = [
        "{", "}", ":", ",", "\"", "\\", "\\\"", "\\n", "\\u0041", "\\uD800", "true", "false",
        "null", "0", "-1", "9999999999999999999999", " ", "\t", "é", "中", "😀", "op", "size_mb",
        "uuid", "request_vram", "release_vram", "status", "register", "heartbeat",
    ];

    // 1. 4,000 randomized JSON strings — must never panic and must finish quickly (O(N)).
    let t0 = Instant::now();
    for _ in 0..4000 {
        let parts = rng.next_usize(18) + 1;
        let mut s = String::with_capacity(128);
        for _ in 0..parts {
            s.push_str(alphabet[rng.next_usize(alphabet.len())]);
        }
        let _ = parse_flat_object(&s);
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "JSON fuzzing regressed performance: {:?}",
        t0.elapsed()
    );

    // 2. Hostile RPC dispatch fuzzing (unregistered CIDs, cross-tenant redaction, traversal).
    const U1: &str = "11111111-1111-1111-1111-111111111111";
    const U2: &str = "22222222-2222-2222-2222-222222222222";
    let dir = std::env::temp_dir().join(format!(
        "vgpu_coord_fuzz_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let state_path = dir.join("state.db");
    let backend = MockBackend::new(&[(U1, 4096), (U2, 4096)], 8192);
    let coord =
        Coordinator::with_hooks(backend, None, Box::new(|| 1_000_000), Some(state_path)).unwrap();
    coord
        .register(RegisterParams {
            uuid: U1.to_string(),
            name: Some("vm1".to_string()),
            priority: 10,
            max_vram_mb: 8192,
            idle_timeout_s: 0,
            preemptible: true,
            force_evict_on_timeout: false,
            guest_cid: Some(11),
            guest_pause_cmd: None,
            guest_resume_cmd: None,
            allow_hooks: false,
        })
        .unwrap();
    coord
        .register(RegisterParams {
            uuid: U2.to_string(),
            name: Some("vm2".to_string()),
            priority: 20,
            max_vram_mb: 8192,
            idle_timeout_s: 0,
            preemptible: true,
            force_evict_on_timeout: false,
            guest_cid: Some(12),
            guest_pause_cmd: None,
            guest_resume_cmd: None,
            allow_hooks: false,
        })
        .unwrap();

    // Unregistered CIDs (0..10, 13..50) must always be denied.
    for cid in [0u32, 1, 2, 3, 10, 13, 99, u32::MAX] {
        let r = coord.handle_rpc_for_cid("{\"op\":\"status\"}", cid);
        assert!(r.contains("\"ok\":false"), "unregistered cid {cid} succeeded: {r}");
        assert!(!r.contains(U1) && !r.contains(U2));
    }

    // 500 randomized guest RPCs from CID 11 (U1) must NEVER leak U2 or host metadata,
    // and must NEVER allow admin-only ops (register / evict / sweep_idle).
    let guest_ops = [
        "{\"op\":\"status\"}",
        "{\"op\":\"heartbeat\"}",
        "{\"op\":\"request_vram\",\"size_mb\":4096}",
        "{\"op\":\"request_vram\",\"size_mb\":999999999}",
        "{\"op\":\"request_vram\",\"size_mb\":0}",
        "{\"op\":\"release_vram\"}",
        "{\"op\":\"register\",\"uuid\":\"22222222-2222-2222-2222-222222222222\",\"max_vram_mb\":8192}",
        "{\"op\":\"evict\",\"uuid\":\"22222222-2222-2222-2222-222222222222\"}",
        "{\"op\":\"sweep_idle\"}",
        "{\"op\":\"status\",\"uuid\":\"22222222-2222-2222-2222-222222222222\"}",
        "{malformed",
    ];
    for _ in 0..500 {
        let msg = guest_ops[rng.next_usize(guest_ops.len())];
        let resp = coord.handle_rpc_for_cid(msg, 11);
        assert!(
            !resp.contains(U2),
            "guest CID 11 leaked sibling UUID U2 on {msg}: {resp}"
        );
        assert!(
            !resp.contains("\"base\":")
                && !resp.contains("\"vm_id\":")
                && !resp.contains("\"bar1_slot\":"),
            "guest CID 11 leaked host placement fields on {msg}: {resp}"
        );
        if msg.contains("register") || msg.contains("evict") || msg.contains("sweep_idle") {
            assert!(resp.contains("\"ok\":false"), "admin op allowed for guest: {resp}");
        }
    }

    // SysfsBackend path traversal fuzzing (F-6).
    let sys_b = SysfsBackend::new(dir.clone());
    for bad in [
        "../etc/passwd",
        "../../root",
        "/etc/shadow",
        "11111111-1111-1111-1111-111111111111/../../x",
        "11111111-1111-1111-1111-11111111111g",
        "",
    ] {
        assert_eq!(sys_b.get_slice(bad).err().map(|e| e.code), Some("EINVAL"));
    }

    // 3. Red-team slowloris / connection flood over Unix transport: slow partial writers
    //    must not block concurrent healthy requests.
    let sock_path = dir.join("admin.sock");
    let _ = std::fs::remove_file(&sock_path);
    let coord_arc = Arc::new(coord);
    let c_srv = Arc::clone(&coord_arc);
    let sp_srv = sock_path.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let _ = serve_unix(&c_srv, &sp_srv, 0, &stop_srv);
    });
    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    // Spawn 6 slowloris partial writers that send bytes without newline.
    let mut stalls = Vec::new();
    for _ in 0..6 {
        let mut s = UnixStream::connect(&sock_path).unwrap();
        let _ = s.write_all(b"{\"op\":\"sta");
        stalls.push(s);
    }
    // Healthy client must still get a prompt response!
    let mut healthy = UnixStream::connect(&sock_path).unwrap();
    healthy
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    healthy.write_all(b"{\"op\":\"status\"}\n").unwrap();
    let mut buf = [0u8; 4096];
    let n = healthy.read(&mut buf).unwrap();
    let reply = core::str::from_utf8(&buf[..n]).unwrap();
    assert!(reply.contains("\"ok\":true"), "healthy admin blocked by slowloris: {reply}");
    drop(stalls);
    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    let _ = srv.join();

    let _ = std::fs::remove_dir_all(&dir);
}
