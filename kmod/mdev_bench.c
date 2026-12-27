// SPDX-License-Identifier: GPL-2.0
/*
 * Firmware test bench (debug only, off by default).
 *
 * Lets root send one RPC to the live GSP-RM from the host and see what it did:
 * the reply plus a snapshot of every engine runlist's registers and the GR
 * channel RAM taken just before and just after the call.
 *
 *   echo 1 > /sys/module/vgpu_rs/parameters/bench   (2 = also allow non-control RPCs)
 *   write a request to /sys/kernel/debug/vgpu_rs_bench/rpc, then read the result back.
 *
 * Request  (little endian): u32 magic 'OBQ1', u32 function, u32 req_len, u8 payload[req_len]
 * Response (little endian): struct bench_resp below, followed by reply_len reply bytes.
 *
 * Calls are serialised with guest RPC traffic by d->rpc_lock (vgpu_rs_host_raw_rpc).
 * A bad request can crash GSP-RM; recovering needs a module reload.
 */
#include <linux/debugfs.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#include "vgpu_rs_kmod.h"

#define BENCH_REQ_MAGIC 0x3151424fu /* "OBQ1" */
#define BENCH_RESP_MAGIC 0x3152424fu /* "OBR1" */
#define BENCH_FN_RM_CONTROL 76u
#define BENCH_MAX_PAYLOAD (VGPU_RX_BUF_SIZE - 0x100u)
#define BENCH_MAX_RL 16u
#define BENCH_RL_REGS 11u
#define BENCH_CHRAM 64u

static const u16 bench_rl_off[BENCH_RL_REGS] = {
	0x0, 0x4, 0x80, 0x84, 0x88, 0x8c, 0x98, 0x100, 0x200, 0x204, 0x208,
};

struct bench_rl {
	u32 type;
	u32 inst;
	u32 base;
	u32 regs[BENCH_RL_REGS];
};

struct bench_snap {
	u32 n_rl;
	u32 gr_chram_base;
	struct bench_rl rl[BENCH_MAX_RL];
	u32 gr_chram[BENCH_CHRAM];
};

struct bench_resp {
	u32 magic;
	s32 rc;
	u32 rpc_result;
	u32 function;
	u32 reply_len;
	u32 seq;
	u64 duration_ns;
	struct bench_snap before;
	struct bench_snap after;
};

static unsigned int bench;
module_param(bench, uint, 0644);
MODULE_PARM_DESC(bench, "Firmware test bench: 0 off (default), 1 RM controls only, 2 any RPC");

static struct vgpu_rs_dev *bench_dev;
static struct dentry *bench_dir;
static DEFINE_MUTEX(bench_lock);
static u8 *bench_out;      /* struct bench_resp + reply bytes */
static size_t bench_out_len;
static u32 bench_seq;

static void bench_snapshot(struct vgpu_rs_dev *d, struct bench_snap *s)
{
	u32 rows[3] = { 0, 0, 0 };
	u32 nrow = 0, i, k;

	memset(s, 0, sizeof(*s));
	for (i = 0; i < 353u; i++) {
		u32 v = vgpu_rs_phys_read32(d, 0x22800u + i * 4u);

		if (v == 0u && nrow == 0u)
			continue;
		if (nrow < 3u)
			rows[nrow] = v;
		nrow++;
		if (v >> 31)
			continue;
		{
			u32 typ = (rows[0] >> 24) & 0x7fu, inst = (rows[0] >> 16) & 0xffu;
			u32 is_eng = (rows[1] >> 30) & 1u;
			u32 rl = ((rows[2] >> 10) & 0xffffu) << 10;

			if (is_eng && rl && nrow <= 3u && s->n_rl < BENCH_MAX_RL) {
				struct bench_rl *r = &s->rl[s->n_rl++];

				r->type = typ;
				r->inst = inst;
				r->base = rl;
				for (k = 0; k < BENCH_RL_REGS; k++)
					r->regs[k] = vgpu_rs_phys_read32(d, rl + bench_rl_off[k]);
				if (typ == 0u && !s->gr_chram_base) {
					u32 cb = r->regs[1] & ~0xfu;

					if (cb && cb < 0x01000000u) {
						s->gr_chram_base = cb;
						for (k = 0; k < BENCH_CHRAM; k++)
							s->gr_chram[k] = vgpu_rs_phys_read32(d, cb + k * 4u);
					}
				}
			}
		}
		nrow = 0u;
		rows[0] = rows[1] = rows[2] = 0u;
	}
}

static ssize_t bench_rpc_write(struct file *f, const char __user *ubuf,
			       size_t len, loff_t *ppos)
{
	struct vgpu_rs_dev *d = READ_ONCE(bench_dev);
	struct bench_resp *resp;
	u32 hdr[3], function, req_len, mode = READ_ONCE(bench);
	u8 *req = NULL;
	size_t reply_len = 0;
	u64 t0;
	int rc;

	if (!mode)
		return -EPERM;
	if (!d)
		return -ENODEV;
	if (len < sizeof(hdr) || len > sizeof(hdr) + BENCH_MAX_PAYLOAD)
		return -EINVAL;
	if (copy_from_user(hdr, ubuf, sizeof(hdr)))
		return -EFAULT;
	function = le32_to_cpu(hdr[1]);
	req_len = le32_to_cpu(hdr[2]);
	if (le32_to_cpu(hdr[0]) != BENCH_REQ_MAGIC || req_len != len - sizeof(hdr))
		return -EINVAL;
	if (mode < 2 && function != BENCH_FN_RM_CONTROL)
		return -EPERM;

	req = kvzalloc(max_t(size_t, req_len, 1), GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	if (req_len && copy_from_user(req, ubuf + sizeof(hdr), req_len)) {
		kvfree(req);
		return -EFAULT;
	}

	mutex_lock(&bench_lock);
	kvfree(bench_out);
	bench_out_len = 0;
	bench_out = kvzalloc(sizeof(*resp) + BENCH_MAX_PAYLOAD, GFP_KERNEL);
	if (!bench_out) {
		mutex_unlock(&bench_lock);
		kvfree(req);
		return -ENOMEM;
	}
	resp = (struct bench_resp *)bench_out;
	resp->magic = BENCH_RESP_MAGIC;
	resp->function = function;
	resp->seq = ++bench_seq;

	bench_snapshot(d, &resp->before);
	t0 = ktime_get_ns();
	rc = vgpu_rs_host_raw_rpc(d, function, req, req_len, &resp->rpc_result,
				  bench_out + sizeof(*resp), BENCH_MAX_PAYLOAD,
				  &reply_len);
	resp->duration_ns = ktime_get_ns() - t0;
	bench_snapshot(d, &resp->after);
	resp->rc = rc;
	resp->reply_len = rc == 0 ? (u32)reply_len : 0;
	bench_out_len = sizeof(*resp) + resp->reply_len;

	pr_info("vgpu_rs: BENCH #%u fn=%u cmd=0x%08x len=%u rc=%d rpc_res=0x%x reply=%u %lluus\n",
		resp->seq, function,
		function == BENCH_FN_RM_CONTROL && req_len >= 12u ? get_unaligned_le32(req + 8) : 0u,
		req_len, rc, resp->rpc_result, resp->reply_len,
		resp->duration_ns / 1000u);
	mutex_unlock(&bench_lock);
	kvfree(req);
	return len;
}

static ssize_t bench_rpc_read(struct file *f, char __user *ubuf, size_t len,
			      loff_t *ppos)
{
	ssize_t n;

	mutex_lock(&bench_lock);
	n = bench_out ? simple_read_from_buffer(ubuf, len, ppos, bench_out, bench_out_len) : 0;
	mutex_unlock(&bench_lock);
	return n;
}

static const struct file_operations bench_rpc_fops = {
	.owner = THIS_MODULE,
	.write = bench_rpc_write,
	.read = bench_rpc_read,
	.llseek = default_llseek,
};

void vgpu_rs_bench_init(struct vgpu_rs_dev *d)
{
	WRITE_ONCE(bench_dev, d);
	bench_dir = debugfs_create_dir("vgpu_rs_bench", NULL);
	if (IS_ERR_OR_NULL(bench_dir)) {
		bench_dir = NULL;
		return;
	}
	debugfs_create_file("rpc", 0600, bench_dir, NULL, &bench_rpc_fops);
}

void vgpu_rs_bench_exit(void)
{
	WRITE_ONCE(bench_dev, NULL);
	debugfs_remove_recursive(bench_dir);
	bench_dir = NULL;
	mutex_lock(&bench_lock);
	kvfree(bench_out);
	bench_out = NULL;
	bench_out_len = 0;
	mutex_unlock(&bench_lock);
}
