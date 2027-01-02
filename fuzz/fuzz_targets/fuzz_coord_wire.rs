#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::sync::Mutex;
use vgpu_coord::json::parse_flat_object;
use vgpu_coord::sysfs::{MdevBackend, SliceInfo};
use vgpu_coord::{CoordError, Coordinator, RegisterParams, normalize_uuid, parse_size_mb};

struct MockBackend {
    slices: Mutex<BTreeMap<String, SliceInfo>>,
}

impl MockBackend {
    fn new() -> Self {
        let mut map = BTreeMap::new();
        map.insert(
            "11111111-1111-4111-8111-111111111111".to_string(),
            SliceInfo {
                base: 0x1000_0000,
                size_mb: 4096,
                generation: 1,
                vm_id: 1,
                bar1_slot: "0".to_string(),
                state: "active".to_string(),
            },
        );
        map.insert(
            "22222222-2222-4222-8222-222222222222".to_string(),
            SliceInfo {
                base: 0x2_0000_0000,
                size_mb: 4096,
                generation: 2,
                vm_id: 2,
                bar1_slot: "1".to_string(),
                state: "active".to_string(),
            },
        );
        Self {
            slices: Mutex::new(map),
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
        s.state = "evicted".to_string();
        s.base = 0;
        s.vm_id = 0;
        Ok(s.clone())
    }
    fn resume(&self, uuid: &str, size_mb: Option<u64>) -> Result<SliceInfo, CoordError> {
        let mut map = self.slices.lock().unwrap();
        let s = map
            .get_mut(uuid)
            .ok_or_else(|| CoordError::new("ENOENT", "missing"))?;
        s.state = "active".to_string();
        s.size_mb = size_mb.unwrap_or(4096);
        s.generation = s.generation.saturating_add(1);
        Ok(s.clone())
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = core::str::from_utf8(data) else {
        return;
    };
    if s.len() > 8192 {
        return;
    }

    // 1. JSON parser, size parser, and UUID normalizer must never panic.
    let _ = parse_flat_object(s);
    let _ = parse_size_mb(s);
    let _ = normalize_uuid(s);

    // 2. Guest-scoped coordinator RPC dispatch must NEVER leak sibling UUIDs or host base/vm_id/bar1_slot (F-4).
    let coord =
        Coordinator::with_hooks(MockBackend::new(), None, Box::new(|| 1_000_000), None).unwrap();
    let _ = coord.register(RegisterParams {
        uuid: "11111111-1111-4111-8111-111111111111".to_string(),
        name: Some("vm1".to_string()),
        priority: 10,
        max_vram_mb: 8192,
        idle_timeout_s: 0,
        preemptible: true,
        force_evict_on_timeout: false,
        guest_cid: Some(10),
        guest_pause_cmd: None,
        guest_resume_cmd: None,
        allow_hooks: false,
    });
    let _ = coord.register(RegisterParams {
        uuid: "22222222-2222-4222-8222-222222222222".to_string(),
        name: Some("vm2".to_string()),
        priority: 20,
        max_vram_mb: 8192,
        idle_timeout_s: 0,
        preemptible: true,
        force_evict_on_timeout: false,
        guest_cid: Some(20),
        guest_pause_cmd: None,
        guest_resume_cmd: None,
        allow_hooks: false,
    });

    let guest_resp = coord.handle_rpc_for_cid(s, 10);
    if guest_resp.contains("\"ok\":true") {
        assert!(
            !guest_resp.contains("22222222-2222-4222-8222-222222222222"),
            "guest RPC leaked sibling UUID: {guest_resp}"
        );
    }
    assert!(
        !guest_resp.contains("\"bar1_slot\"")
            && !guest_resp.contains("\"vm_id\"")
            && !guest_resp.contains("\"base\":"),
        "guest RPC leaked host slot/vm_id/base metadata: {guest_resp}"
    );

    // Unregistered CID must always fail closed.
    let unreg_resp = coord.handle_rpc_for_cid(s, 999);
    assert!(
        unreg_resp.contains("\"ok\":false"),
        "unregistered CID succeeded: {unreg_resp}"
    );

    // 3. Admin-scoped dispatch must also never panic on arbitrary input.
    let _ = coord.handle_rpc(s, true, None);
});
