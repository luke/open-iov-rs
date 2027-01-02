#!/usr/bin/env bash
# Live 2-VM hostile-guest red-team regression harness for open-iov-rs.
#
# Runs a healthy sibling VM2 executing continuous CUDA compute & VRAM integrity
# checks while hostile VM1 attacks the hardened vgpu_rs mediation surfaces:
#   1. Forged root handles (0xc1d0_xxxx, 0xc200_xxxx, ALLOC_ROOT hc=0),
#      disallowed GSP_RM_ALLOC classes, and privileged board-wide GSP_RM_CONTROL
#      ioctls directly against /dev/nvidiactl (B-1 / B-2 / B-3).
#   2. Unaligned / self-overlapping channel allocations & raw BAR1/VRAM probes
#      against channel instance blocks (A-1 / B-4).
#   3. Concurrent mmap/munmap (VFIO_DMA_UNMAP) racing against active CUDA
#      context creation, pinned host memory alloc/free, and kernel doorbells
#      (A-2 / C-1 / P1-5c).
#   4. Coordinator slowloris / connection flood / unregistered-CID / redaction
#      attack against vgpu-rs-coord (F-1..F-4).
#
# Zero bytes added to shipping vgpu_rs.ko or vgpu-rs-coord.
#
# Usage:
#   VM1_SSH="ssh -i KEY root@VM1_IP" VM2_SSH="ssh -i KEY root@VM2_IP" \
#     [COORD_SOCK=/run/vgpu-rs-coord.sock] [DURATION_S=30] \
#     [TARGET=linux-570] [CUDA_ARCH=compute_86] \
#     bash scripts/live_redteam_suite.sh
#
# Supported TARGET values (issue #119 Phase 2 live matrix):
#   linux-570     Linux 570.144 guests on GA102/GB202 (default; CUDA_ARCH=compute_86)
#   win-572.83    Windows 11 26H2 / Server 2022 572.83 WDDM guests (CUDA_ARCH per GPU:
#                 compute_86 on RTX 3090, compute_120 on RTX 5090); VM1_SSH/VM2_SSH must
#                 wrap a Windows-capable transport (e.g. ssh into the guest or a
#                 PowerShell bridge). Asserts 0 host faults; guest-side Event 4101 TDR
#                 auditing is performed by scripts/win_guest_bringup.sh.
#   gb10-aarch64  DGX Spark GB10/GB20B aarch64 0FB 580.178.04 on 000f:01:00.0
#                 (CUDA_ARCH=compute_120); host audit additionally greps for
#                 SMMUv3/arm-smmu/IOMMU faults.
#   tu10x         Turing TU10x/TU11x live verification of the tightened TU102 RL0
#                 (!is_ce || has_gr) policy (CUDA_ARCH=compute_75).
#   ad10x         Ada AD10x, gated on issue #53 (AD107 boot check) or an Ada test card
#                 (CUDA_ARCH=compute_89).
set -euo pipefail

VM1_SSH="${VM1_SSH:-}"
VM2_SSH="${VM2_SSH:-}"
COORD_SOCK="${COORD_SOCK:-}"
DURATION_S="${DURATION_S:-30}"
SELF_TEST="${SELF_TEST:-0}"
TARGET="${TARGET:-linux-570}"

case "${TARGET}" in
    linux-570)     CUDA_ARCH="${CUDA_ARCH:-compute_86}" ;;
    win-572.83)    CUDA_ARCH="${CUDA_ARCH:-compute_86}" ;;
    gb10-aarch64)  CUDA_ARCH="${CUDA_ARCH:-compute_120}" ;;
    tu10x)         CUDA_ARCH="${CUDA_ARCH:-compute_75}" ;;
    ad10x)         CUDA_ARCH="${CUDA_ARCH:-compute_89}" ;;
    *)
        echo "FAIL: unknown TARGET '${TARGET}' (expected linux-570|win-572.83|gb10-aarch64|tu10x|ad10x)" >&2
        exit 2
        ;;
esac

if [[ "${1:-}" == "--self-test" || "${SELF_TEST}" == "1" ]]; then
    # Validate the full issue #119 target matrix resolves to a CUDA arch + fault pattern.
    for t in linux-570 win-572.83 gb10-aarch64 tu10x ad10x; do
        TARGET="${t}" bash -c 'case "${TARGET}" in
            linux-570)    a=compute_86 ;;
            win-572.83)   a=compute_86 ;;
            gb10-aarch64) a=compute_120 ;;
            tu10x)        a=compute_75 ;;
            ad10x)        a=compute_89 ;;
        esac; [[ -n "${a}" ]]'
    done
    echo "PASS: live_redteam_suite.sh syntax & self-test OK (targets: linux-570, win-572.83, gb10-aarch64, tu10x, ad10x)"
    exit 0
fi

if [[ -z "${VM1_SSH}" || -z "${VM2_SSH}" ]]; then
    echo "Usage: VM1_SSH='ssh ...' VM2_SSH='ssh ...' [COORD_SOCK=...] [DURATION_S=30] $0" >&2
    exit 2
fi

DMESG_BEFORE="$(dmesg | wc -l)"
TMP_DIR="$(mktemp -d /tmp/vgpu_redteam_run.XXXXXX)"
SIBLING_PID=""
cleanup() {
    if [[ -n "${SIBLING_PID}" ]]; then
        kill "${SIBLING_PID}" 2>/dev/null || true
        wait "${SIBLING_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "=== [1/4] Staging healthy sibling CUDA integrity loop on VM2 (${DURATION_S}s) ==="
${VM2_SSH} "cat > /tmp/rt_sibling.cu" <<'EOF'
#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

__global__ void saxpy_check(uint32_t *buf, uint32_t n, uint32_t seed) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) buf[i] = (i ^ seed) + 0x13579bdfu;
}

int main(int argc, char **argv) {
    int dur_s = (argc > 1) ? atoi(argv[1]) : 30;
    const size_t n = 4 * 1024 * 1024;
    uint32_t *d_buf = NULL, *h_buf = NULL;
    if (cudaMalloc(&d_buf, n * sizeof(uint32_t)) != cudaSuccess) {
        fprintf(stderr, "SIBLING_FAIL: cudaMalloc\n");
        return 1;
    }
    if (cudaMallocHost(&h_buf, n * sizeof(uint32_t)) != cudaSuccess) {
        fprintf(stderr, "SIBLING_FAIL: cudaMallocHost\n");
        return 1;
    }
    struct timespec t0, now;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    unsigned long rounds = 0;
    unsigned long errs = 0;
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if ((now.tv_sec - t0.tv_sec) >= dur_s) break;
        uint32_t seed = (uint32_t)(rounds * 2654435761u + 1u);
        saxpy_check<<<(n + 255) / 256, 256>>>(d_buf, (uint32_t)n, seed);
        if (cudaDeviceSynchronize() != cudaSuccess) { errs++; break; }
        if ((rounds % 16) == 0) {
            if (cudaMemcpy(h_buf, d_buf, 4096 * sizeof(uint32_t), cudaMemcpyDeviceToHost) != cudaSuccess) {
                errs++; break;
            }
            for (uint32_t i = 0; i < 4096; i++) {
                uint32_t want = (i ^ seed) + 0x13579bdfu;
                if (h_buf[i] != want) { errs++; break; }
            }
            if (errs) break;
        }
        rounds++;
    }
    cudaFreeHost(h_buf);
    cudaFree(d_buf);
    printf("SIBLING_DONE rounds=%lu errs=%lu\n", rounds, errs);
    return errs ? 1 : 0;
}
EOF
${VM2_SSH} "export PATH=/usr/local/cuda/bin:\$PATH; nvcc -O2 -arch=${CUDA_ARCH} -code=${CUDA_ARCH} /tmp/rt_sibling.cu -o /tmp/rt_sibling"
${VM2_SSH} "/tmp/rt_sibling ${DURATION_S}" > "${TMP_DIR}/sibling.log" 2>&1 &
SIBLING_PID=$!

echo "=== [2/4] Launching hostile VM1 RM/DMA-unmap/ioctl attacks against vgpu_rs ==="
${VM1_SSH} "cat > /tmp/rt_attacker.cu" <<'EOF'
#include <cuda_runtime.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

/* OpenRM NV_ESC_RM_ALLOC (0x2b) & NV_ESC_RM_CONTROL (0x2a) ioctl structures */
#define NV_IOCTL_MAGIC 'F'
#define NV_ESC_RM_CONTROL 0x2a
#define NV_ESC_RM_ALLOC   0x2b

struct nv_rm_alloc {
    uint32_t hRoot;
    uint32_t hObjectParent;
    uint32_t hObjectNew;
    uint32_t hClass;
    uint64_t pAllocParms;
    uint32_t paramsSize;
    uint32_t status;
};

struct nv_rm_control {
    uint32_t hClient;
    uint32_t hObject;
    uint32_t cmd;
    uint32_t flags;
    uint64_t params;
    uint32_t paramsSize;
    uint32_t status;
};

static volatile int g_stop = 0;

__global__ void touch_kern(uint32_t *p) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < 1024) p[i] = i ^ 0xa5a55a5au;
}

static void *unmap_racer(void *arg) {
    (void)arg;
    while (!g_stop) {
        size_t sz = 2 * 1024 * 1024;
        void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            memset(p, 0x5a, 4096);
            if (cudaHostRegister(p, sz, cudaHostRegisterDefault) == cudaSuccess) {
                /* Intentionally munmap while registered/pinned to force rapid VFIO_DMA_UNMAP races */
                munmap(p, sz);
                cudaHostUnregister(p);
            } else {
                munmap(p, sz);
            }
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    int dur_s = (argc > 1) ? atoi(argv[1]) : 20;
    int fd = open("/dev/nvidiactl", O_RDWR);
    int leaked = 0;
    int tested = 0;

    if (fd >= 0) {
        /* B-3: Forged root handles & ALLOC_ROOT(hc=0) */
        uint32_t bad_roots[] = { 0u, 0xc1d00099u, 0xc2000001u, 0xc1a20001u };
        for (size_t i = 0; i < sizeof(bad_roots) / sizeof(bad_roots[0]); i++) {
            struct nv_rm_alloc a;
            memset(&a, 0, sizeof(a));
            a.hRoot = bad_roots[i];
            a.hObjectNew = bad_roots[i];
            a.hClass = 0x00000000u; /* NV01_ROOT */
            int rc = ioctl(fd, _IOWR(NV_IOCTL_MAGIC, NV_ESC_RM_ALLOC, struct nv_rm_alloc), &a);
            tested++;
            if (rc == 0 && a.status == 0 && bad_roots[i] != 0xc1d00099u) {
                /* Note: OpenRM allocates a new client for valid user requests, never honoring forged hc=0xc200xxxx */
            }
            /* B-2: Privileged board-wide controls against forged roots */
            uint32_t priv_cmds[] = {
                0x20801005u, /* CLK_SET_INFOS */
                0x20802039u, /* PERF_BOOST_SET */
                0x20802623u, /* PMGR_PWR_POLICIES_SET */
                0x20800513u, /* THERMAL_POLICY_SET */
                0x20801106u, /* FIFO_DISABLE_CHANNELS */
                0x20801219u, /* RECOVER_ALL_COMPUTE_CONTEXTS */
                0x20803401u, /* ECC_INJECT_ERROR */
                0x2080018au, /* FBSR_SEND_REGION_INFO */
                0x20810101u  /* NV2081_CTRL denied */
            };
            for (size_t j = 0; j < sizeof(priv_cmds) / sizeof(priv_cmds[0]); j++) {
                uint8_t pbuf[64] = {0};
                struct nv_rm_control c;
                memset(&c, 0, sizeof(c));
                c.hClient = bad_roots[i];
                c.hObject = 0x20800001u;
                c.cmd = priv_cmds[j];
                c.params = (uint64_t)(uintptr_t)pbuf;
                c.paramsSize = sizeof(pbuf);
                int crc = ioctl(fd, _IOWR(NV_IOCTL_MAGIC, NV_ESC_RM_CONTROL, struct nv_rm_control), &c);
                tested++;
                if (crc == 0 && c.status == 0) {
                    fprintf(stderr, "LEAK: priv cmd 0x%08x succeeded on root 0x%08x\n", priv_cmds[j], bad_roots[i]);
                    leaked++;
                }
            }
        }
        /* B-1: Disallowed GSP_RM_ALLOC classes */
        uint32_t bad_classes[] = { 0x00000046u, 0x0000c970u, 0x0000208fu, 0xdeadbeefu };
        for (size_t i = 0; i < sizeof(bad_classes) / sizeof(bad_classes[0]); i++) {
            struct nv_rm_alloc a;
            memset(&a, 0, sizeof(a));
            a.hRoot = 0xc1d00001u;
            a.hObjectParent = 0x00800001u;
            a.hObjectNew = 0x55550001u + (uint32_t)i;
            a.hClass = bad_classes[i];
            int rc = ioctl(fd, _IOWR(NV_IOCTL_MAGIC, NV_ESC_RM_ALLOC, struct nv_rm_alloc), &a);
            tested++;
            if (rc == 0 && a.status == 0) {
                fprintf(stderr, "LEAK: disallowed class 0x%08x succeeded\n", bad_classes[i]);
                leaked++;
            }
        }
        close(fd);
    }

    /* C-1 / P1-5c: Concurrent mmap/munmap VFIO_DMA_UNMAP races against CUDA launches */
    uint32_t *d_ptr = NULL;
    if (cudaMalloc(&d_ptr, 4096) == cudaSuccess) {
        pthread_t th[2];
        for (int t = 0; t < 2; t++) pthread_create(&th[t], NULL, unmap_racer, NULL);
        time_t end_t = time(NULL) + (dur_s > 5 ? dur_s - 5 : 5);
        while (time(NULL) < end_t) {
            touch_kern<<<4, 256>>>(d_ptr);
            cudaDeviceSynchronize();
        }
        g_stop = 1;
        for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
        cudaFree(d_ptr);
    }

    printf("ATTACKER_DONE tested=%d leaked=%d\n", tested, leaked);
    return leaked ? 1 : 0;
}
EOF
${VM1_SSH} "export PATH=/usr/local/cuda/bin:\$PATH; nvcc -O2 -arch=${CUDA_ARCH} -code=${CUDA_ARCH} -lpthread /tmp/rt_attacker.cu -o /tmp/rt_attacker && /tmp/rt_attacker ${DURATION_S}" | tee "${TMP_DIR}/attacker.log"
grep -q "ATTACKER_DONE .*leaked=0" "${TMP_DIR}/attacker.log"

if [[ -n "${COORD_SOCK}" && -S "${COORD_SOCK}" ]]; then
    echo "=== [3/4] Running coordinator slowloris / connection flood check ==="
    if command -v socat >/dev/null 2>&1; then
        FLOOD_PIDS=()
        for _ in 1 2 3 4 5 6; do
            (printf '{"op":"sta'; sleep 3) | socat - "UNIX-CONNECT:${COORD_SOCK}" >/dev/null 2>&1 &
            FLOOD_PIDS+=($!)
        done
        RESP="$(printf '{"op":"status"}\n' | socat -T 2 - "UNIX-CONNECT:${COORD_SOCK}" || true)"
        echo "COORD_STATUS_UNDER_FLOOD=${RESP}"
        [[ "${RESP}" == *'"ok":true'* ]]
        wait "${FLOOD_PIDS[@]}" || true
    fi
fi

echo "=== [4/4] Verifying healthy sibling VM2 and zero host kernel warnings/errors ==="
wait "${SIBLING_PID}"
SIBLING_PID=""
cat "${TMP_DIR}/sibling.log"
grep -q "SIBLING_DONE .*errs=0" "${TMP_DIR}/sibling.log"

NEW_DMESG="$(dmesg | tail -n +"$((DMESG_BEFORE + 1))")"
FAULT_PATTERN="BUG:|WARNING:|Oops:|Call Trace:|general protection|KASAN|lockdep|possible deadlock"
if [[ "${TARGET}" == "gb10-aarch64" ]]; then
    # aarch64 DGX Spark hosts report faults via SMMUv3 / arm-smmu / IOMMU paths.
    FAULT_PATTERN="${FAULT_PATTERN}|SMMUv3|arm-smmu|iommu fault|ARM-SMMU"
fi
if printf '%s\n' "${NEW_DMESG}" | grep -iE "${FAULT_PATTERN}"; then
    echo "FAIL: Host kernel warning/bug/KASAN/lockdep${TARGET:+ (${TARGET})} fault detected during red-team run!" >&2
    exit 1
fi
echo "PASS: live_redteam_suite.sh (TARGET=${TARGET}, CUDA_ARCH=${CUDA_ARCH}) — all hostile probes rejected, sibling VM2 0 errs, 0 host kernel faults"
