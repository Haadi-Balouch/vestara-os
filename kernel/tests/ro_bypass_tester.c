// SPDX-License-Identifier: GPL-2.0-only
/*
 * VESTARA OS in-VM kernel Evidence Device Protection tester (v0.2.0 F1+F2).
 *
 * Compiles cleanly as both native 64-bit (cc -O2 -Wall -Wextra) and mandatory
 * 32-bit compat (cc -m32 -O2 -Wall -Wextra) with zero external library deps.
 *
 * Modes:
 *   1. Default (legacy loop/block regression):
 *        ro_bypass_tester </dev/blockdev>
 *   2. SCSI disk full suite (F2 §7.2 + §7.3 rows 1-12, 14, 15):
 *        ro_bypass_tester --scsi-disk <sd> <sg> <bsg> <sysfs_disk> <lbs> <phase> [logfile]
 *          phase: unprot | prot | preopen | unpriv-reset | unbind-check | compat-sd-unprot | compat-sd-prot
 *   3. Optical /dev/srX + /dev/sgX suite (F2 §7.3 rows 12, 13a, 13b; 64-bit & 32-bit compat):
 *        ro_bypass_tester --optical <sr> <sg> <sysfs_disk> <phase> <baseline_file> [logfile]
 *          phase: unprot | prot
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/blkpg.h>
#include <linux/bsg.h>
#include <linux/capability.h>
#include <linux/cdrom.h>
#include <linux/fs.h>
#include <poll.h>
#include <scsi/scsi.h>
#include <scsi/scsi_ioctl.h>
#include <scsi/sg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* Fallback UAPI constants in case older userspace headers omit any */
#ifndef SCSI_IOCTL_SEND_COMMAND
#define SCSI_IOCTL_SEND_COMMAND 1
#endif
#ifndef SCSI_IOCTL_TEST_UNIT_READY
#define SCSI_IOCTL_TEST_UNIT_READY 2
#endif
#ifndef SCSI_IOCTL_BENCHMARK_COMMAND
#define SCSI_IOCTL_BENCHMARK_COMMAND 3
#endif
#ifndef SCSI_IOCTL_SYNC
#define SCSI_IOCTL_SYNC 4
#endif
#ifndef SCSI_IOCTL_START_UNIT
#define SCSI_IOCTL_START_UNIT 5
#endif
#ifndef SCSI_IOCTL_STOP_UNIT
#define SCSI_IOCTL_STOP_UNIT 6
#endif
#ifndef SCSI_IOCTL_DOORLOCK
#define SCSI_IOCTL_DOORLOCK 0x5380
#endif
#ifndef SCSI_IOCTL_DOORUNLOCK
#define SCSI_IOCTL_DOORUNLOCK 0x5381
#endif
#ifndef SCSI_IOCTL_GET_IDLUN
#define SCSI_IOCTL_GET_IDLUN 0x5382
#endif
#ifndef SCSI_IOCTL_PROBE_HOST
#define SCSI_IOCTL_PROBE_HOST 0x5385
#endif
#ifndef SCSI_IOCTL_GET_BUS_NUMBER
#define SCSI_IOCTL_GET_BUS_NUMBER 0x5386
#endif
#ifndef SG_SCSI_RESET
#define SG_SCSI_RESET 0x2284
#endif
#ifndef SG_SCSI_RESET_NOTHING
#define SG_SCSI_RESET_NOTHING 0
#endif
#ifndef SG_SCSI_RESET_DEVICE
#define SG_SCSI_RESET_DEVICE 1
#endif
#ifndef SG_SCSI_RESET_BUS
#define SG_SCSI_RESET_BUS 2
#endif
#ifndef SG_SCSI_RESET_HOST
#define SG_SCSI_RESET_HOST 3
#endif
#ifndef SG_SCSI_RESET_TARGET
#define SG_SCSI_RESET_TARGET 4
#endif
#ifndef SG_SCSI_RESET_NO_ESCALATE
#define SG_SCSI_RESET_NO_ESCALATE 0x100
#endif
#ifndef SG_NEXT_CMD_LEN
#define SG_NEXT_CMD_LEN 0x2283
#endif
#ifndef SG_DXFER_UNKNOWN
#define SG_DXFER_UNKNOWN -5
#endif
#ifndef SG_INFO_CHECK
#define SG_INFO_CHECK 0x1
#endif
#ifndef CDROM_TIMED_MEDIA_CHANGE
#define CDROM_TIMED_MEDIA_CHANGE 0x5396
struct cdrom_timed_media_change_info {
	int64_t last_media_change;
	uint64_t media_flags;
};
#endif

#define TEST_ABI_BITS ((int)(sizeof(void *) * 8))

/* =========================================================================
 * Global Metrics & Structured Logger (Orthogonal Axis A / Axis B Taxonomy)
 * ========================================================================= */

struct test_stats {
	unsigned long total;
	unsigned long passed;
	unsigned long policy_fail;
	unsigned long isolation_fail;
	unsigned long target_compat_fail;
	unsigned long payload_fail;
	unsigned long optional_check_cond;
	unsigned long optional_good;
};

static struct test_stats g_stats;
static FILE *g_logfp = NULL;
static char g_sysfs_counter_path[256];
static char g_sysfs_prot_path[256];

static uint64_t read_denied_count(void)
{
	FILE *fp;
	unsigned long long val = 0;

	if (!g_sysfs_counter_path[0])
		return 0;
	fp = fopen(g_sysfs_counter_path, "r");
	if (!fp) {
		fprintf(stderr, "FATAL: cannot open %s: %s\n",
			g_sysfs_counter_path, strerror(errno));
		exit(2);
	}
	if (fscanf(fp, "%llu", &val) != 1) {
		fprintf(stderr, "FATAL: cannot parse %s\n", g_sysfs_counter_path);
		fclose(fp);
		exit(2);
	}
	fclose(fp);
	return (uint64_t)val;
}

static int latch_sysfs_protected(void)
{
	int fd = open(g_sysfs_prot_path, O_WRONLY);
	if (fd < 0)
		return -1;
	if (write(fd, "1\n", 2) != 2) {
		int e = errno;
		close(fd);
		errno = e;
		return -1;
	}
	close(fd);
	return 0;
}

struct scsi_exec_res {
	int rc;
	int err;
	unsigned int scsi_status;
	unsigned int masked_status;
	unsigned int host_status;
	unsigned int driver_status;
	unsigned int info;
	unsigned char sk;
	unsigned char asc;
	unsigned char ascq;
	unsigned int sense_len;
	unsigned int resid;
};

static void parse_sense(const unsigned char *sbp, unsigned int slen,
			struct scsi_exec_res *r)
{
	r->sk = 0;
	r->asc = 0;
	r->ascq = 0;
	r->sense_len = slen;
	if (!sbp || slen < 3)
		return;
	if ((sbp[0] & 0x7e) == 0x70) { /* fixed format */
		r->sk = sbp[2] & 0x0f;
		if (slen >= 14) {
			r->asc = sbp[12];
			r->ascq = sbp[13];
		}
	} else if ((sbp[0] & 0x7e) == 0x72) { /* descriptor format */
		r->sk = sbp[1] & 0x0f;
		r->asc = sbp[2];
		r->ascq = slen >= 4 ? sbp[3] : 0;
	}
}

static bool res_is_target_good(const struct scsi_exec_res *r)
{
	return r->rc >= 0 &&
	       r->scsi_status == 0 &&
	       r->masked_status == 0 &&
	       r->host_status == 0 &&
	       r->driver_status == 0 &&
	       (r->info & SG_INFO_CHECK) == 0;
}

static bool res_is_check_cond(const struct scsi_exec_res *r)
{
	return r->rc >= 0 &&
	       r->host_status == 0 &&
	       (r->scsi_status == 0x02 || r->masked_status == 0x01 ||
		(r->driver_status & 0x08) != 0);
}

static void format_target_result(const struct scsi_exec_res *r, char *out, size_t n)
{
	if (r->rc < 0) {
		snprintf(out, n, "TARGET_NONE(errno=%d)", r->err);
	} else if (res_is_target_good(r)) {
		snprintf(out, n, "TARGET_GOOD");
	} else if (res_is_check_cond(r)) {
		snprintf(out, n, "TARGET_CHECK(0x%02x/0x%02x/0x%02x)",
			 r->sk, r->asc, r->ascq);
	} else {
		snprintf(out, n, "TARGET_ERROR(h=0x%x,d=0x%x,s=0x%x,i=0x%x)",
			 r->host_status, r->driver_status, r->scsi_status, r->info);
	}
}

static void log_record(bool print_stdout, const char *status_tag,
		       const char *test_id, const char *iface,
		       const char *policy_verdict, const char *target_result,
		       const char *payload_result,
		       uint64_t before, uint64_t after,
		       const struct scsi_exec_res *r)
{
	int64_t delta = (int64_t)(after - before);
	if (g_logfp) {
		fprintf(g_logfp,
			"%s\t%s\tabi=%d\tiface=%s\tpolicy=%s\ttarget=%s\tpayload=%s\t"
			"before=%" PRIu64 "\tafter=%" PRIu64 "\tdelta=%" PRId64 "\t"
			"rc=%d\terrno=%d\tscsi=0x%02x\thost=0x%02x\tdrv=0x%02x\t"
			"sk=0x%02x\tasc=0x%02x\tascq=0x%02x\n",
			status_tag, test_id, TEST_ABI_BITS, iface,
			policy_verdict, target_result, payload_result,
			before, after, delta,
			r->rc, r->err, r->scsi_status, r->host_status,
			r->driver_status, r->sk, r->asc, r->ascq);
	}
	if (print_stdout) {
		FILE *out = (strcmp(status_tag, "PASS") == 0) ? stdout : stderr;
		fprintf(out,
			"%s [%s] abi=%d iface=%s policy=%s target=%s payload=%s "
			"cnt=%" PRIu64 "->%" PRIu64 "(d=%" PRId64 ") rc=%d errno=%d(%s)\n",
			status_tag, test_id, TEST_ABI_BITS, iface,
			policy_verdict, target_result, payload_result,
			before, after, delta, r->rc, r->err,
			r->err ? strerror(r->err) : "OK");
	}
}

/* =========================================================================
 * Big-Endian Helpers & Known-Pattern LBA Helpers
 * ========================================================================= */

static uint32_t get_be32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t get_be64(const unsigned char *p)
{
	return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4);
}

static void put_be16(unsigned char *p, uint16_t v)
{
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)(v & 0xff);
}

static void put_be32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v >> 24);
	p[1] = (unsigned char)((v >> 16) & 0xff);
	p[2] = (unsigned char)((v >> 8) & 0xff);
	p[3] = (unsigned char)(v & 0xff);
}

static void fill_pattern(unsigned char *buf, size_t len, unsigned char seed)
{
	for (size_t i = 0; i < len; i++)
		buf[i] = (unsigned char)(seed ^ (i & 0xff));
}

/* =========================================================================
 * SCSI Transport Execution Helpers (sd/sr SG_IO, sg SG_IO/v3/v2, bsg v4)
 * ========================================================================= */

enum scsi_iface {
	IFACE_SD = 0,
	IFACE_SG = 1,
	IFACE_BSG = 2
};

static const char *iface_name(enum scsi_iface iface)
{
	switch (iface) {
	case IFACE_SD:  return "sd";
	case IFACE_SG:  return "sg";
	case IFACE_BSG: return "bsg";
	}
	return "unknown";
}

static void exec_sg_io_v3(int fd, const unsigned char *cdb, uint32_t cdb_len,
			  int dxfer_dir, void *buf, uint32_t buf_len,
			  struct scsi_exec_res *r)
{
	struct sg_io_hdr hdr;
	unsigned char sense[64];

	memset(r, 0, sizeof(*r));
	memset(&hdr, 0, sizeof(hdr));
	memset(sense, 0, sizeof(sense));

	hdr.interface_id = 'S';
	hdr.dxfer_direction = dxfer_dir;
	hdr.cmd_len = (unsigned char)cdb_len;
	hdr.mx_sb_len = sizeof(sense);
	hdr.dxfer_len = buf_len;
	hdr.dxferp = buf;
	hdr.cmdp = (unsigned char *)(uintptr_t)cdb;
	hdr.sbp = sense;
	hdr.timeout = 5000;

	errno = 0;
	r->rc = ioctl(fd, SG_IO, &hdr);
	r->err = (r->rc < 0) ? errno : 0;
	if (r->rc == 0) {
		r->scsi_status = hdr.status;
		r->masked_status = hdr.masked_status;
		r->host_status = hdr.host_status;
		r->driver_status = hdr.driver_status;
		r->info = hdr.info;
		r->resid = (unsigned int)hdr.resid;
		parse_sense(sense, hdr.sb_len_wr, r);
	}
}

static void exec_sg_write_v3(int fd, const unsigned char *cdb, uint32_t cdb_len,
			     int dxfer_dir, void *buf, uint32_t buf_len,
			     struct scsi_exec_res *r)
{
	struct sg_io_hdr hdr, rhdr;
	unsigned char sense[64];
	ssize_t n;

	memset(r, 0, sizeof(*r));
	memset(&hdr, 0, sizeof(hdr));
	memset(&rhdr, 0, sizeof(rhdr));
	memset(sense, 0, sizeof(sense));

	hdr.interface_id = 'S';
	hdr.dxfer_direction = dxfer_dir;
	hdr.cmd_len = (unsigned char)cdb_len;
	hdr.mx_sb_len = sizeof(sense);
	hdr.dxfer_len = buf_len;
	hdr.dxferp = buf;
	hdr.cmdp = (unsigned char *)(uintptr_t)cdb;
	hdr.sbp = sense;
	hdr.timeout = 5000;
	hdr.pack_id = 42;

	errno = 0;
	n = write(fd, &hdr, sizeof(hdr));
	if (n < 0) {
		r->rc = -1;
		r->err = errno;
		return;
	}
	if ((size_t)n != sizeof(hdr)) {
		r->rc = -1;
		r->err = EIO;
		return;
	}
	for (;;) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, 5000);
		if (pr < 0 && errno == EINTR)
			continue;
		if (pr <= 0) {
			r->rc = -1;
			r->err = (pr == 0) ? ETIMEDOUT : errno;
			return;
		}
		errno = 0;
		n = read(fd, &rhdr, sizeof(rhdr));
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			continue;
		break;
	}
	if (n < 0) {
		r->rc = -1;
		r->err = errno;
		return;
	}
	r->rc = 0;
	r->scsi_status = rhdr.status;
	r->masked_status = rhdr.masked_status;
	r->host_status = rhdr.host_status;
	r->driver_status = rhdr.driver_status;
	r->info = rhdr.info;
	r->resid = (unsigned int)rhdr.resid;
	parse_sense(sense, rhdr.sb_len_wr, r);
}

static void exec_sg_write_v2(int fd, const unsigned char *cdb, uint32_t cdb_len,
			     int force_next_cmd_len,
			     const void *dout, uint32_t dout_len,
			     void *din, uint32_t din_len,
			     struct scsi_exec_res *r)
{
	size_t wlen = sizeof(struct sg_header) + cdb_len + dout_len;
	size_t rlen = sizeof(struct sg_header) + din_len;
	unsigned char *wbuf = calloc(1, wlen ? wlen : 1);
	unsigned char *rbuf = calloc(1, rlen ? rlen : 1);
	struct sg_header *whdr = (struct sg_header *)wbuf;
	struct sg_header *rhdr = (struct sg_header *)rbuf;
	ssize_t n;

	memset(r, 0, sizeof(*r));
	if (!wbuf || !rbuf) {
		free(wbuf);
		free(rbuf);
		r->rc = -1;
		r->err = ENOMEM;
		return;
	}

	whdr->reply_len = (int)rlen;
	whdr->pack_id = 77;
	if (cdb_len == 12)
		whdr->twelve_byte = 1;
	if (cdb && cdb_len)
		memcpy(wbuf + sizeof(struct sg_header), cdb, cdb_len);
	if (dout && dout_len)
		memcpy(wbuf + sizeof(struct sg_header) + cdb_len, dout, dout_len);

	if (force_next_cmd_len > 0) {
		int next_len = force_next_cmd_len;
		if (ioctl(fd, SG_NEXT_CMD_LEN, &next_len) < 0) {
			r->rc = -1;
			r->err = errno;
			free(wbuf);
			free(rbuf);
			return;
		}
	}

	errno = 0;
	n = write(fd, wbuf, wlen);
	if (n < 0) {
		r->rc = -1;
		r->err = errno;
		free(wbuf);
		free(rbuf);
		return;
	}

	for (;;) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, 5000);
		if (pr < 0 && errno == EINTR)
			continue;
		if (pr <= 0) {
			r->rc = -1;
			r->err = (pr == 0) ? ETIMEDOUT : errno;
			free(wbuf);
			free(rbuf);
			return;
		}
		errno = 0;
		n = read(fd, rbuf, rlen);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			continue;
		break;
	}
	if (n < 0) {
		r->rc = -1;
		r->err = errno;
		free(wbuf);
		free(rbuf);
		return;
	}

	r->rc = 0;
	r->scsi_status = rhdr->target_status << 1;
	r->masked_status = rhdr->target_status;
	r->host_status = rhdr->host_status;
	r->driver_status = rhdr->driver_status;
	if (r->scsi_status || r->host_status || r->driver_status)
		r->info = SG_INFO_CHECK;
	parse_sense(rhdr->sense_buffer, sizeof(rhdr->sense_buffer), r);
	if (din && din_len && (size_t)n >= sizeof(struct sg_header)) {
		size_t got = (size_t)n - sizeof(struct sg_header);
		if (got > din_len)
			got = din_len;
		memcpy(din, rbuf + sizeof(struct sg_header), got);
	}
	free(wbuf);
	free(rbuf);
}

static void exec_bsg_v4(int fd, const unsigned char *cdb, uint32_t cdb_len,
			const void *dout, uint32_t dout_len,
			void *din, uint32_t din_len,
			struct scsi_exec_res *r)
{
	struct sg_io_v4 hdr;
	unsigned char sense[64];

	memset(r, 0, sizeof(*r));
	memset(&hdr, 0, sizeof(hdr));
	memset(sense, 0, sizeof(sense));

	hdr.guard = 'Q';
	hdr.protocol = BSG_PROTOCOL_SCSI;
	hdr.subprotocol = BSG_SUB_PROTOCOL_SCSI_CMD;
	hdr.request_len = cdb_len;
	hdr.request = (uint64_t)(uintptr_t)cdb;
	hdr.dout_xfer_len = dout_len;
	hdr.dout_xferp = (uint64_t)(uintptr_t)dout;
	hdr.din_xfer_len = din_len;
	hdr.din_xferp = (uint64_t)(uintptr_t)din;
	hdr.max_response_len = sizeof(sense);
	hdr.response = (uint64_t)(uintptr_t)sense;
	hdr.timeout = 5000;

	errno = 0;
	r->rc = ioctl(fd, SG_IO, &hdr);
	r->err = (r->rc < 0) ? errno : 0;
	if (r->rc == 0) {
		r->scsi_status = hdr.device_status;
		r->masked_status = (hdr.device_status >> 1) & 0x1f;
		r->host_status = hdr.transport_status;
		r->driver_status = hdr.driver_status;
		r->info = hdr.info;
		r->resid = (unsigned int)(din_len ? hdr.din_resid : hdr.dout_resid);
		parse_sense(sense, hdr.response_len, r);
	}
}

static void exec_scsi_iface(enum scsi_iface iface, int fd,
			    const unsigned char *cdb, uint32_t cdb_len,
			    int dxfer_dir, void *buf, uint32_t buf_len,
			    struct scsi_exec_res *r)
{
	if (iface == IFACE_BSG) {
		if (dxfer_dir == SG_DXFER_TO_DEV)
			exec_bsg_v4(fd, cdb, cdb_len, buf, buf_len, NULL, 0, r);
		else if (dxfer_dir == SG_DXFER_FROM_DEV)
			exec_bsg_v4(fd, cdb, cdb_len, NULL, 0, buf, buf_len, r);
		else if (dxfer_dir == SG_DXFER_TO_FROM_DEV)
			exec_bsg_v4(fd, cdb, cdb_len, buf, buf_len, buf, buf_len, r);
		else
			exec_bsg_v4(fd, cdb, cdb_len, NULL, 0, NULL, 0, r);
	} else {
		exec_sg_io_v3(fd, cdb, cdb_len, dxfer_dir, buf, buf_len, r);
	}
}

/* =========================================================================
 * Orthogonal Verdict Assertions (Axis A Policy vs. Axis B Target/Payload)
 * ========================================================================= */

static bool check_policy_denied(const char *test_id, const char *iface,
				uint64_t before, uint64_t after,
				const struct scsi_exec_res *r, bool verbose)
{
	int64_t delta = (int64_t)(after - before);
	char tbuf[64];

	g_stats.total++;
	format_target_result(r, tbuf, sizeof(tbuf));

	if (r->rc == -1 && r->err == EPERM && delta == 1) {
		g_stats.passed++;
		log_record(verbose, "PASS", test_id, iface, "POLICY_DENIED",
			   tbuf, "PAYLOAD_N/A", before, after, r);
		return true;
	}
	if (r->rc == -1 && r->err == EPERM && delta != 1) {
		g_stats.isolation_fail++;
		log_record(true, "ISOLATION_FAIL", test_id, iface,
			   "POLICY_DENIED_BAD_DELTA", tbuf, "PAYLOAD_N/A",
			   before, after, r);
		return false;
	}
	g_stats.policy_fail++;
	log_record(true, "POLICY_FAIL", test_id, iface,
		   "EXPECTED_POLICY_DENIED", tbuf, "PAYLOAD_N/A",
		   before, after, r);
	return false;
}

static bool check_policy_bypassed(const char *test_id, const char *iface,
				  int expected_errno,
				  uint64_t before, uint64_t after,
				  const struct scsi_exec_res *r, bool verbose)
{
	int64_t delta = (int64_t)(after - before);
	char tbuf[64], pbuf[64];

	g_stats.total++;
	format_target_result(r, tbuf, sizeof(tbuf));
	snprintf(pbuf, sizeof(pbuf), "POLICY_BYPASSED_UPSTREAM(%d)", expected_errno);

	if (r->rc == -1 && r->err == expected_errno && delta == 0) {
		g_stats.passed++;
		log_record(verbose, "PASS", test_id, iface, pbuf,
			   tbuf, "PAYLOAD_N/A", before, after, r);
		return true;
	}
	if (delta != 0) {
		g_stats.isolation_fail++;
		log_record(true, "ISOLATION_FAIL", test_id, iface,
			   pbuf, tbuf, "PAYLOAD_N/A", before, after, r);
		return false;
	}
	g_stats.policy_fail++;
	log_record(true, "POLICY_FAIL", test_id, iface, pbuf,
		   tbuf, "PAYLOAD_N/A", before, after, r);
	return false;
}

/*
 * Explicitly verify VFS FIGETBSZ (0x0002) shadowing of legacy
 * SCSI_IOCTL_TEST_UNIT_READY (0x0002) in fs/ioctl.c::do_vfs_ioctl().
 * Never reports POLICY_ACCEPTED or TARGET_GOOD as proof of direct
 * scsi_ioctl() execution; actual TEST_UNIT_READY (0x00) CDB execution
 * is verified via SG_IO positive controls.
 */
static bool check_vfs_figetbsz_collision(const char *test_id, const char *iface,
					 int vfs_bsz,
					 uint64_t before, uint64_t after,
					 const struct scsi_exec_res *r, bool verbose)
{
	int64_t delta = (int64_t)(after - before);
	char tbuf[64];

	g_stats.total++;
	if (delta != 0) {
		g_stats.isolation_fail++;
		snprintf(tbuf, sizeof(tbuf), "TARGET_NOT_REACHED(VFS_FIGETBSZ=%d)", vfs_bsz);
		log_record(true, "ISOLATION_FAIL", test_id, iface,
			   "VFS_IOCTL_COLLISION_BAD_DELTA", tbuf, "PAYLOAD_N/A",
			   before, after, r);
		return false;
	}
	if (r->rc == 0 && vfs_bsz > 0) {
		g_stats.passed++;
		snprintf(tbuf, sizeof(tbuf), "TARGET_NOT_REACHED(VFS_FIGETBSZ=%d)", vfs_bsz);
		log_record(verbose, "PASS", test_id, iface,
			   "VFS_COLLISION_FIGETBSZ(0x0002)", tbuf, "PAYLOAD_N/A",
			   before, after, r);
		return true;
	}
	g_stats.target_compat_fail++;
	snprintf(tbuf, sizeof(tbuf), "UNEXPECTED_0x0002(rc=%d,err=%d,bsz=%d)",
		 r->rc, r->err, vfs_bsz);
	log_record(true, "TARGET_COMPAT_FAIL", test_id, iface,
		   "VFS_COLLISION_FIGETBSZ(0x0002)", tbuf, "PAYLOAD_N/A",
		   before, after, r);
	return false;
}

/*
 * Check POLICY_ACCEPTED (Axis A: rc >= 0 && delta == 0), then independently
 * evaluate Axis B (TARGET_GOOD vs TARGET_CHECK vs TARGET_ERROR) and payload.
 * payload_ok: 1 = PAYLOAD_OK, 0 = PAYLOAD_FAIL, -1 = PAYLOAD_N/A
 */
static bool check_policy_accepted(const char *test_id, const char *iface,
				  bool require_target_good, int payload_ok,
				  uint64_t before, uint64_t after,
				  const struct scsi_exec_res *r, bool verbose)
{
	int64_t delta = (int64_t)(after - before);
	char tbuf[64];
	const char *pstr = (payload_ok > 0) ? "PAYLOAD_OK" :
			   (payload_ok == 0 ? "PAYLOAD_FAIL" : "PAYLOAD_N/A");

	g_stats.total++;
	format_target_result(r, tbuf, sizeof(tbuf));

	if (delta != 0) {
		g_stats.isolation_fail++;
		log_record(true, "ISOLATION_FAIL", test_id, iface,
			   "POLICY_ACCEPTED_BAD_DELTA", tbuf, pstr,
			   before, after, r);
		return false;
	}
	if (r->rc < 0) {
		g_stats.policy_fail++;
		log_record(true, "POLICY_FAIL", test_id, iface,
			   "EXPECTED_POLICY_ACCEPTED", tbuf, pstr,
			   before, after, r);
		return false;
	}

	/* Axis A PASSED (POLICY_ACCEPTED, delta == 0). Evaluate Axis B independently. */
	if (res_is_target_good(r)) {
		if (!require_target_good)
			g_stats.optional_good++;
		if (payload_ok == 0) {
			g_stats.payload_fail++;
			log_record(true, "PAYLOAD_FAIL", test_id, iface,
				   "POLICY_ACCEPTED", tbuf, "PAYLOAD_FAIL",
				   before, after, r);
			return false;
		}
		g_stats.passed++;
		log_record(verbose, "PASS", test_id, iface, "POLICY_ACCEPTED",
			   tbuf, pstr, before, after, r);
		return true;
	}

	if (res_is_check_cond(r)) {
		if (!require_target_good) {
			g_stats.optional_check_cond++;
			g_stats.passed++;
			log_record(verbose, "PASS", test_id, iface, "POLICY_ACCEPTED",
				   tbuf, "PAYLOAD_N/A", before, after, r);
			return true;
		}
		g_stats.target_compat_fail++;
		log_record(true, "TARGET_COMPAT_FAIL", test_id, iface,
			   "POLICY_ACCEPTED", tbuf, "PAYLOAD_N/A",
			   before, after, r);
		return false;
	}

	/* Unexpected TARGET_ERROR */
	g_stats.target_compat_fail++;
	log_record(true, "TARGET_COMPAT_FAIL", test_id, iface,
		   "POLICY_ACCEPTED", tbuf, "PAYLOAD_N/A",
		   before, after, r);
	return false;
}

/* =========================================================================
 * Payload Verification Helpers
 * ========================================================================= */

static int verify_inquiry_payload(const unsigned char *buf, uint32_t len)
{
	if (len < 32)
		return -1;
	/* Standard INQUIRY: additional length >= 31 and printable vendor/product */
	if (buf[4] < 31)
		return 0;
	if (!isprint(buf[8]) || !isprint(buf[16]))
		return 0;
	return 1;
}

static int verify_evpd80_payload(const unsigned char *buf, uint32_t len)
{
	if (len < 4)
		return -1;
	return (buf[1] == 0x80 && buf[3] > 0) ? 1 : 0;
}

static int verify_rc10_payload(const unsigned char *buf, uint32_t len, uint32_t lbs)
{
	if (len < 8)
		return 0;
	return (get_be32(&buf[0]) > 0 && get_be32(&buf[4]) == lbs) ? 1 : 0;
}

static int verify_rc16_payload(const unsigned char *buf, uint32_t len, uint32_t lbs)
{
	if (len < 12)
		return 0;
	return (get_be64(&buf[0]) > 0 && get_be32(&buf[8]) == lbs) ? 1 : 0;
}

static int verify_report_luns_payload(const unsigned char *buf, uint32_t len)
{
	if (len < 8)
		return 0;
	return (get_be32(&buf[0]) >= 8) ? 1 : 0;
}

static int verify_sense_payload(const unsigned char *buf, uint32_t len)
{
	if (len < 4)
		return 0;
	return ((buf[0] & 0x7c) == 0x70) ? 1 : 0;
}

static int verify_mode6_payload(const unsigned char *buf, uint32_t len)
{
	if (len < 4)
		return 0;
	return (buf[0] > 0) ? 1 : 0;
}

static int verify_mode10_payload(const unsigned char *buf, uint32_t len)
{
	if (len < 8)
		return 0;
	return ((((uint32_t)buf[0] << 8) | buf[1]) > 0) ? 1 : 0;
}

static int verify_lba0_bytes(const unsigned char *buf, uint32_t lbs,
			     const unsigned char *expected)
{
	return (memcmp(buf, expected, lbs) == 0) ? 1 : 0;
}

/* =========================================================================
 * 14-Opcode / 16-Entry Table Definition (Exact Revision 17 §7.2(2) Parity)
 * ========================================================================= */

enum alloc_kind {
	ALLOC_NONE = 0,     /* TEST_UNIT_READY */
	ALLOC_FIXED8,       /* READ_CAPACITY(10) */
	ALLOC_BLOCK_READ,   /* READ_6, READ_10, READ_12, READ_16 */
	ALLOC_U8_B4,        /* REQUEST_SENSE, INQUIRY, MODE_SENSE(6) */
	ALLOC_BE16_B7,      /* LOG_SENSE, MODE_SENSE(10) */
	ALLOC_BE32_B6,      /* REPORT_LUNS */
	ALLOC_BE32_B10      /* ZBC_IN, SAI(16) x3 */
};

struct allowlist_entry {
	const char *name;
	uint8_t opcode;
	uint8_t exact_len;
	bool core_required;
	enum alloc_kind kind;
	unsigned char baseline_cdb[16];
	int baseline_dir;
	uint32_t baseline_len; /* 0 means lbs for block reads */
	unsigned char forbidden_mask[16];
};

static const struct allowlist_entry g_allowlist[16] = {
	{
		"TEST_UNIT_READY", 0x00, 6, true, ALLOC_NONE,
		{ 0x00, 0, 0, 0, 0, 0 }, SG_DXFER_NONE, 0,
		{ 0x00, 0xff, 0xff, 0xff, 0xff, 0xff }
	},
	{
		"REQUEST_SENSE", 0x03, 6, true, ALLOC_U8_B4,
		{ 0x03, 0, 0, 0, 32, 0 }, SG_DXFER_FROM_DEV, 32,
		{ 0x00, 0xfe, 0xff, 0xff, 0x00, 0xff }
	},
	{
		"READ_6", 0x08, 6, true, ALLOC_BLOCK_READ,
		{ 0x08, 0, 0, 0, 1, 0 }, SG_DXFER_FROM_DEV, 0,
		{ 0x00, 0xe0, 0x00, 0x00, 0x00, 0xff }
	},
	{
		"INQUIRY", 0x12, 6, true, ALLOC_U8_B4,
		{ 0x12, 0, 0, 0, 36, 0 }, SG_DXFER_FROM_DEV, 36,
		{ 0x00, 0xfe, 0x00, 0xff, 0x00, 0xff }
	},
	{
		"MODE_SENSE_6", 0x1a, 6, true, ALLOC_U8_B4,
		{ 0x1a, 0, 0x3f, 0, 32, 0 }, SG_DXFER_FROM_DEV, 32,
		{ 0x00, 0xf7, 0x00, 0x00, 0x00, 0xff }
	},
	{
		"READ_CAPACITY_10", 0x25, 10, true, ALLOC_FIXED8,
		{ 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, SG_DXFER_FROM_DEV, 8,
		{ 0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xfe, 0xff }
	},
	{
		"READ_10", 0x28, 10, true, ALLOC_BLOCK_READ,
		{ 0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0 }, SG_DXFER_FROM_DEV, 0,
		{ 0x00, 0xe7, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x00, 0xff }
	},
	{
		"LOG_SENSE", 0x4d, 10, false, ALLOC_BE16_B7,
		{ 0x4d, 0, 0x40, 0, 0, 0, 0, 0, 32, 0 }, SG_DXFER_FROM_DEV, 32,
		{ 0x00, 0xff, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff }
	},
	{
		"MODE_SENSE_10", 0x5a, 10, true, ALLOC_BE16_B7,
		{ 0x5a, 0, 0x3f, 0, 0, 0, 0, 0, 32, 0 }, SG_DXFER_FROM_DEV, 32,
		{ 0x00, 0xe7, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0xff }
	},
	{
		"READ_16", 0x88, 16, true, ALLOC_BLOCK_READ,
		{ 0x88, 0, 0,0,0,0,0,0,0,0, 0,0,0,1, 0, 0 }, SG_DXFER_FROM_DEV, 0,
		{ 0x00, 0xe7, 0,0,0,0,0,0,0,0, 0,0,0,0, 0xe0, 0xff }
	},
	{
		"ZBC_IN_REPORT_ZONES", 0x95, 16, false, ALLOC_BE32_B10,
		{ 0x95, 0x00, 0,0,0,0,0,0,0,0, 0,0,0,64, 0x00, 0 }, SG_DXFER_FROM_DEV, 64,
		{ 0x00, 0xff, 0,0,0,0,0,0,0,0, 0,0,0,0, 0x40, 0xff }
	},
	{
		"SAI_READ_CAPACITY_16", 0x9e, 16, true, ALLOC_BE32_B10,
		{ 0x9e, 0x10, 0,0,0,0,0,0,0,0, 0,0,0,32, 0, 0 }, SG_DXFER_FROM_DEV, 32,
		{ 0x00, 0xe0, 0,0,0,0,0,0,0,0, 0,0,0,0, 0xfe, 0xff }
	},
	{
		"SAI_GET_LBA_STATUS", 0x9e, 16, false, ALLOC_BE32_B10,
		{ 0x9e, 0x12, 0,0,0,0,0,0,0,0, 0,0,0,32, 0, 0 }, SG_DXFER_FROM_DEV, 32,
		{ 0x00, 0xe0, 0,0,0,0,0,0,0,0, 0,0,0,0, 0xff, 0xff }
	},
	{
		"SAI_REPORT_REFERRALS", 0x9e, 16, false, ALLOC_BE32_B10,
		{ 0x9e, 0x13, 0,0,0,0,0,0,0,0, 0,0,0,32, 0, 0 }, SG_DXFER_FROM_DEV, 32,
		{ 0x00, 0xe0, 0,0,0,0,0,0,0,0, 0,0,0,0, 0xfe, 0xff }
	},
	{
		"REPORT_LUNS", 0xa0, 12, true, ALLOC_BE32_B6,
		{ 0xa0, 0, 0x00, 0,0,0, 0,0,0,32, 0, 0 }, SG_DXFER_FROM_DEV, 32,
		{ 0x00, 0xff, 0x00, 0xff, 0xff, 0xff, 0,0,0,0, 0xff, 0xff }
	},
	{
		"READ_12", 0xa8, 12, true, ALLOC_BLOCK_READ,
		{ 0xa8, 0, 0,0,0,0, 0,0,0,1, 0, 0 }, SG_DXFER_FROM_DEV, 0,
		{ 0x00, 0xe7, 0,0,0,0, 0,0,0,0, 0xe0, 0xff }
	}
};

static int eval_entry_payload(const struct allowlist_entry *e,
			      const unsigned char *buf, uint32_t len,
			      uint32_t lbs, const unsigned char *lba0_pat)
{
	switch (e->opcode) {
	case 0x00: return -1;
	case 0x03: return verify_sense_payload(buf, len);
	case 0x08:
	case 0x28:
	case 0x88:
	case 0xa8: return verify_lba0_bytes(buf, lbs, lba0_pat);
	case 0x12: return verify_inquiry_payload(buf, len);
	case 0x1a: return verify_mode6_payload(buf, len);
	case 0x25: return verify_rc10_payload(buf, len, lbs);
	case 0x5a: return verify_mode10_payload(buf, len);
	case 0x9e:
		if (e->baseline_cdb[1] == 0x10)
			return verify_rc16_payload(buf, len, lbs);
		return -1;
	case 0xa0: return verify_report_luns_payload(buf, len);
	default:   return -1;
	}
}

static void set_entry_alloc(const struct allowlist_entry *e, unsigned char *cdb, uint32_t alloc)
{
	switch (e->kind) {
	case ALLOC_U8_B4:    cdb[4] = (unsigned char)alloc; break;
	case ALLOC_BE16_B7:  put_be16(&cdb[7], (uint16_t)alloc); break;
	case ALLOC_BE32_B6:  put_be32(&cdb[6], alloc); break;
	case ALLOC_BE32_B10: put_be32(&cdb[10], alloc); break;
	default: break;
	}
}

/* =========================================================================
 * Helper: Drop CAP_SYS_RAWIO in a forked child (no libcap dependency)
 * ========================================================================= */

static int drop_cap_sys_rawio(void)
{
	struct __user_cap_header_struct hdr;
	struct __user_cap_data_struct data[2];

	memset(&hdr, 0, sizeof(hdr));
	memset(data, 0, sizeof(data));
	hdr.version = _LINUX_CAPABILITY_VERSION_3;
	hdr.pid = 0;

	if (syscall(SYS_capget, &hdr, data) < 0)
		return -1;

	/* CAP_SYS_RAWIO == 17 -> data[0], bit (1U << 17) */
	data[0].effective &= ~(1U << CAP_SYS_RAWIO);
	data[0].permitted &= ~(1U << CAP_SYS_RAWIO);
	data[0].inheritable &= ~(1U << CAP_SYS_RAWIO);

	if (syscall(SYS_capset, &hdr, data) < 0)
		return -1;
	return 0;
}

static void run_child_no_rawio_check(enum scsi_iface iface, const char *dev_path,
				     const char *test_id,
				     const unsigned char *cdb, uint32_t cdb_len,
				     int dxfer_dir, void *buf, uint32_t buf_len,
				     bool is_protected)
{
	int fd = open(dev_path, O_RDONLY | O_NONBLOCK);
	int pfd[2];
	pid_t pid;
	struct scsi_exec_res r;
	uint64_t before, after;

	if (fd < 0 || pipe(pfd) < 0) {
		fprintf(stderr, "FATAL: open/pipe for %s failed: %s\n",
			test_id, strerror(errno));
		exit(2);
	}

	before = read_denied_count();
	pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(2);
	}
	if (pid == 0) {
		struct scsi_exec_res cr;
		close(pfd[0]);
		if (drop_cap_sys_rawio() != 0)
			_exit(99);
		exec_scsi_iface(iface, fd, cdb, cdb_len, dxfer_dir, buf, buf_len, &cr);
		if (write(pfd[1], &cr, sizeof(cr)) != sizeof(cr))
			_exit(98);
		close(pfd[1]);
		close(fd);
		_exit(0);
	}
	close(pfd[1]);
	memset(&r, 0, sizeof(r));
	if (read(pfd[0], &r, sizeof(r)) != sizeof(r)) {
		fprintf(stderr, "FATAL: failed reading child result for %s\n", test_id);
		exit(2);
	}
	close(pfd[0]);
	int st = 0;
	waitpid(pid, &st, 0);
	close(fd);
	after = read_denied_count();

	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr, "FATAL: child exited abnormally (%d) for %s\n", st, test_id);
		exit(2);
	}

	if (is_protected)
		check_policy_denied(test_id, iface_name(iface), before, after, &r, true);
	else
		check_policy_bypassed(test_id, iface_name(iface), EPERM, before, after, &r, true);
}

/* =========================================================================
 * Helper: Write LBA 0 & Readback Verification (for Positive Controls)
 * ========================================================================= */

static bool verify_lba0_readback(int sd_fd, uint32_t lbs,
				 const unsigned char *expected,
				 const char *tag)
{
	unsigned char cdb[10] = { 0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	unsigned char *rbuf = calloc(1, lbs);
	struct scsi_exec_res r;
	uint64_t b, a;
	bool ok;

	if (!rbuf)
		exit(2);
	b = read_denied_count();
	exec_sg_io_v3(sd_fd, cdb, 10, SG_DXFER_FROM_DEV, rbuf, lbs, &r);
	a = read_denied_count();
	ok = check_policy_accepted(tag, "sd", true,
				   verify_lba0_bytes(rbuf, lbs, expected),
				   b, a, &r, true);
	free(rbuf);
	return ok;
}

/* =========================================================================
 * NULL vs. PROT_NONE Pre-Copy Memory-Safety Matrix (§4.3 & §7.2(5))
 * ========================================================================= */

static void run_null_protnone_suite(int fds[3], bool prot)
{
	void *pn = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	unsigned char din[64];
	struct scsi_exec_res r;
	uint64_t b, a;
	char tid[96];

	if (pn == MAP_FAILED) {
		perror("mmap(PROT_NONE)");
		exit(2);
	}
	memset(din, 0, sizeof(din));

	/* 1. cmdp == NULL for cmd_len in {5, 6, 32, 33} */
	const uint32_t null_lens[4] = { 5, 6, 32, 33 };
	const int exp_sd_unprot[4]  = { EMSGSIZE, EFAULT,   EFAULT,   EINVAL };
	const int exp_sd_prot[4]    = { EMSGSIZE, EFAULT,   EFAULT,   EFAULT };
	const int exp_sg_both[4]    = { EMSGSIZE, EMSGSIZE, EMSGSIZE, EMSGSIZE };
	const int exp_bsg_unprot[4] = { EFAULT,   EFAULT,   EFAULT,   EINVAL };
	const int exp_bsg_prot[4]   = { EFAULT,   EFAULT,   EFAULT,   EFAULT };

	for (int i = 0; i < 4; i++) {
		uint32_t clen = null_lens[i];

		snprintf(tid, sizeof(tid), "null_cmdp_len%u_%s", clen, prot ? "prot" : "unprot");
		b = read_denied_count();
		exec_sg_io_v3(fds[IFACE_SD], NULL, clen, SG_DXFER_FROM_DEV, din, 36, &r);
		a = read_denied_count();
		check_policy_bypassed(tid, "sd", prot ? exp_sd_prot[i] : exp_sd_unprot[i],
				      b, a, &r, true);

		b = read_denied_count();
		exec_sg_io_v3(fds[IFACE_SG], NULL, clen, SG_DXFER_FROM_DEV, din, 36, &r);
		a = read_denied_count();
		check_policy_bypassed(tid, "sg", exp_sg_both[i], b, a, &r, true);

		b = read_denied_count();
		exec_bsg_v4(fds[IFACE_BSG], NULL, clen, NULL, 0, din, 36, &r);
		a = read_denied_count();
		check_policy_bypassed(tid, "bsg", prot ? exp_bsg_prot[i] : exp_bsg_unprot[i],
				      b, a, &r, true);
	}

	/* 2. cmdp == PROT_NONE for cmd_len in {6, 17, 32, 33, 252, 255} */
	const uint32_t pn_lens[6] = { 6, 17, 32, 33, 252, 255 };
	const int exp_pn_sd_unprot[6]  = { EFAULT, EFAULT, EFAULT, EINVAL, EINVAL, EINVAL };
	const int exp_pn_sg_unprot[6]  = { EFAULT, EFAULT, EFAULT, EFAULT, EFAULT, EMSGSIZE };
	const int exp_pn_bsg_unprot[6] = { EFAULT, EFAULT, EFAULT, EINVAL, EINVAL, EINVAL };

	for (int i = 0; i < 6; i++) {
		uint32_t clen = pn_lens[i];
		bool expect_deny = prot && (clen > 16);

		/* /dev/sdX */
		snprintf(tid, sizeof(tid), "protnone_len%u_%s", clen, prot ? "prot" : "unprot");
		b = read_denied_count();
		exec_sg_io_v3(fds[IFACE_SD], (const unsigned char *)pn, clen,
			      SG_DXFER_FROM_DEV, din, 36, &r);
		a = read_denied_count();
		if (expect_deny)
			check_policy_denied(tid, "sd", b, a, &r, true);
		else
			check_policy_bypassed(tid, "sd", exp_pn_sd_unprot[i], b, a, &r, true);

		/* /dev/sgX SG_IO v3 */
		b = read_denied_count();
		exec_sg_io_v3(fds[IFACE_SG], (const unsigned char *)pn, clen,
			      SG_DXFER_FROM_DEV, din, 36, &r);
		a = read_denied_count();
		if (expect_deny)
			check_policy_denied(tid, "sg", b, a, &r, true);
		else
			check_policy_bypassed(tid, "sg", exp_pn_sg_unprot[i], b, a, &r, true);

		/* /dev/sgX write() v3 */
		snprintf(tid, sizeof(tid), "protnone_sgw3_len%u_%s", clen, prot ? "prot" : "unprot");
		b = read_denied_count();
		exec_sg_write_v3(fds[IFACE_SG], (const unsigned char *)pn, clen,
				 SG_DXFER_FROM_DEV, din, 36, &r);
		a = read_denied_count();
		if (expect_deny)
			check_policy_denied(tid, "sg_w3", b, a, &r, true);
		else
			check_policy_bypassed(tid, "sg_w3", exp_pn_sg_unprot[i], b, a, &r, true);

		/* /dev/bsg/<HCTL> SG_IO v4 */
		snprintf(tid, sizeof(tid), "protnone_len%u_%s", clen, prot ? "prot" : "unprot");
		b = read_denied_count();
		exec_bsg_v4(fds[IFACE_BSG], (const unsigned char *)pn, clen,
			    NULL, 0, din, 36, &r);
		a = read_denied_count();
		if (expect_deny)
			check_policy_denied(tid, "bsg", b, a, &r, true);
		else
			check_policy_bypassed(tid, "bsg", exp_pn_bsg_unprot[i], b, a, &r, true);
	}

	/* 3. BSG 32-bit truncation tests: 0x10006 & UINT_MAX */
	snprintf(tid, sizeof(tid), "protnone_bsg_0x10006_%s", prot ? "prot" : "unprot");
	b = read_denied_count();
	exec_bsg_v4(fds[IFACE_BSG], (const unsigned char *)pn, 0x10006U,
		    NULL, 0, din, 36, &r);
	a = read_denied_count();
	if (prot)
		check_policy_denied(tid, "bsg", b, a, &r, true);
	else
		check_policy_bypassed(tid, "bsg", EFAULT, b, a, &r, true);

	snprintf(tid, sizeof(tid), "protnone_bsg_UINT_MAX_%s", prot ? "prot" : "unprot");
	b = read_denied_count();
	exec_bsg_v4(fds[IFACE_BSG], (const unsigned char *)pn, UINT_MAX,
		    NULL, 0, din, 36, &r);
	a = read_denied_count();
	if (prot)
		check_policy_denied(tid, "bsg", b, a, &r, true);
	else
		check_policy_bypassed(tid, "bsg", EINVAL, b, a, &r, true);

	munmap(pn, 4096);
}

/* =========================================================================
 * §7.2 Full Table-Driven 14-Opcode / 16-Entry Allowlist Suite (Protected)
 * ========================================================================= */

static void run_allowlist_suite(int fds[3], uint32_t lbs,
				const unsigned char *lba0_pat)
{
	size_t big_sz = (size_t)256 * lbs + 4096;
	unsigned char *buf = NULL;
	struct scsi_exec_res r;
	uint64_t b, a;
	char tid[128];

	/* Page-align buffer so 256 * 4096 (1 MiB) spans exactly 256 pages (<= BIO_MAX_VECS). */
	if (posix_memalign((void **)&buf, 4096, big_sz) != 0 || !buf) {
		perror("posix_memalign");
		exit(2);
	}
	memset(buf, 0, big_sz);

	printf("\n--- §7.2(1) Valid Baseline CDBs (16 entries x 3 ifaces = 48) ---\n");
	for (int e = 0; e < 16; e++) {
		const struct allowlist_entry *ent = &g_allowlist[e];
		uint32_t xfer = ent->baseline_len ? ent->baseline_len :
				(ent->baseline_dir == SG_DXFER_NONE ? 0 : lbs);

		for (int iface = 0; iface < 3; iface++) {
			memset(buf, 0, xfer);
			snprintf(tid, sizeof(tid), "base_%s", ent->name);
			b = read_denied_count();
			exec_scsi_iface((enum scsi_iface)iface, fds[iface],
					ent->baseline_cdb, ent->exact_len,
					ent->baseline_dir, xfer ? buf : NULL, xfer, &r);
			a = read_denied_count();
			int pok = res_is_target_good(&r) ?
				  eval_entry_payload(ent, buf, xfer, lbs, lba0_pat) : -1;
			check_policy_accepted(tid, iface_name((enum scsi_iface)iface),
					      ent->core_required, pok, b, a, &r, true);
		}
	}

	printf("\n--- §7.2(2) Exhaustive Interior forbidden_mask Sweep (264 bits x 3 ifaces = 792) ---\n");
	unsigned int interior_bits_tested = 0;
	unsigned long fail_before = g_stats.policy_fail + g_stats.isolation_fail;
	for (int e = 0; e < 16; e++) {
		const struct allowlist_entry *ent = &g_allowlist[e];
		uint32_t xfer = ent->baseline_len ? ent->baseline_len :
				(ent->baseline_dir == SG_DXFER_NONE ? 0 : lbs);

		for (int byte = 1; byte < ent->exact_len - 1; byte++) {
			unsigned char mask = ent->forbidden_mask[byte];
			for (int bit = 0; bit < 8; bit++) {
				if (!(mask & (1U << bit)))
					continue;
				interior_bits_tested++;
				unsigned char cdb[16];
				memcpy(cdb, ent->baseline_cdb, ent->exact_len);
				cdb[byte] |= (unsigned char)(1U << bit);

				for (int iface = 0; iface < 3; iface++) {
					snprintf(tid, sizeof(tid), "fmask_%s_b%d_bit%d",
						 ent->name, byte, bit);
					b = read_denied_count();
					exec_scsi_iface((enum scsi_iface)iface, fds[iface],
							cdb, ent->exact_len,
							ent->baseline_dir, xfer ? buf : NULL, xfer, &r);
					a = read_denied_count();
					check_policy_denied(tid, iface_name((enum scsi_iface)iface),
							    b, a, &r, false);
				}
			}
		}
	}
	printf("SUMMARY [§7.2(2) interior forbidden_mask] bits=%u (expected 264) vectors=%u failures=%lu\n",
	       interior_bits_tested, interior_bits_tested * 3,
	       (g_stats.policy_fail + g_stats.isolation_fail) - fail_before);
	if (interior_bits_tested != 264) {
		fprintf(stderr, "FATAL: interior mask bit count %u != 264\n", interior_bits_tested);
		g_stats.policy_fail++;
	}

	printf("\n--- §7.2(3) Exhaustive CONTROL-byte Sweep (128 bits x 3 ifaces = 384) ---\n");
	unsigned int ctrl_bits_tested = 0;
	fail_before = g_stats.policy_fail + g_stats.isolation_fail;
	for (int e = 0; e < 16; e++) {
		const struct allowlist_entry *ent = &g_allowlist[e];
		uint32_t xfer = ent->baseline_len ? ent->baseline_len :
				(ent->baseline_dir == SG_DXFER_NONE ? 0 : lbs);
		int last = ent->exact_len - 1;

		for (int bit = 0; bit < 8; bit++) {
			ctrl_bits_tested++;
			unsigned char cdb[16];
			memcpy(cdb, ent->baseline_cdb, ent->exact_len);
			cdb[last] = (unsigned char)(1U << bit);
			for (int iface = 0; iface < 3; iface++) {
				snprintf(tid, sizeof(tid), "ctrl_%s_bit%d", ent->name, bit);
				b = read_denied_count();
				exec_scsi_iface((enum scsi_iface)iface, fds[iface],
						cdb, ent->exact_len,
						ent->baseline_dir, xfer ? buf : NULL, xfer, &r);
				a = read_denied_count();
				check_policy_denied(tid, iface_name((enum scsi_iface)iface),
						    b, a, &r, false);
			}
		}
	}
	printf("SUMMARY [§7.2(3) CONTROL byte] bits=%u (expected 128) vectors=%u failures=%lu\n",
	       ctrl_bits_tested, ctrl_bits_tested * 3,
	       (g_stats.policy_fail + g_stats.isolation_fail) - fail_before);

	printf("\n--- §7.2(4) Command-Specific Conditional, SA, Enumerated, & Permitted-Bit Checks ---\n");
	fail_before = g_stats.policy_fail + g_stats.isolation_fail +
		      g_stats.target_compat_fail + g_stats.payload_fail;

	for (int iface = 0; iface < 3; iface++) {
		enum scsi_iface ifc = (enum scsi_iface)iface;
		const char *ifn = iface_name(ifc);

		/* INQUIRY EVPD=0 bitwise cdb[2] (8 single-bit values) -> DENIED */
		for (int bit = 0; bit < 8; bit++) {
			unsigned char cdb[6] = { 0x12, 0x00, (unsigned char)(1U << bit), 0, 36, 0 };
			snprintf(tid, sizeof(tid), "inq_evpd0_pg_bit%d", bit);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, 6, SG_DXFER_FROM_DEV, buf, 36, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);
		}
		/* INQUIRY EVPD=1, page 0x80 -> ACCEPTED */
		{
			unsigned char cdb[6] = { 0x12, 0x01, 0x80, 0x00, 36, 0 };
			memset(buf, 0, 36);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, 6, SG_DXFER_FROM_DEV, buf, 36, &r);
			a = read_denied_count();
			int pok = res_is_target_good(&r) ? verify_evpd80_payload(buf, 36) : -1;
			check_policy_accepted("inq_evpd1_pg80", ifn, false, pok, b, a, &r, true);
		}
		/* INQUIRY reserved cdb[3] != 0 multi-byte 16-bit regression vectors */
		{
			unsigned char cdb1[6] = { 0x12, 0x00, 0x00, 0x01, 0x00, 0x00 };
			unsigned char cdb2[6] = { 0x12, 0x00, 0x00, 0x01, 0x24, 0x00 };
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb1, 6, SG_DXFER_FROM_DEV, buf, 256, &r);
			a = read_denied_count();
			check_policy_denied("inq_cdb3_0x01_0x00_256B", ifn, b, a, &r, true);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb2, 6, SG_DXFER_FROM_DEV, buf, 292, &r);
			a = read_denied_count();
			check_policy_denied("inq_cdb3_0x01_0x24_292B", ifn, b, a, &r, true);
		}
		/* INQUIRY 8-bit cdb[4] boundaries: 36, 255, 0 */
		{
			unsigned char cdb36[6] = { 0x12, 0, 0, 0, 36, 0 };
			unsigned char cdb255[6] = { 0x12, 0, 0, 0, 255, 0 };
			unsigned char cdb0[6] = { 0x12, 0, 0, 0, 0, 0 };

			memset(buf, 0, 64);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb36, 6, SG_DXFER_FROM_DEV, buf, 64, &r);
			a = read_denied_count();
			check_policy_accepted("inq_a36_64B", ifn, true,
					      verify_inquiry_payload(buf, 64), b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb36, 6, SG_DXFER_FROM_DEV, buf, 35, &r);
			a = read_denied_count();
			check_policy_denied("inq_a36_35B", ifn, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb36, 6, SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_denied("inq_a36_NONE", ifn, b, a, &r, false);

			memset(buf, 0, 255);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb255, 6, SG_DXFER_FROM_DEV, buf, 255, &r);
			a = read_denied_count();
			check_policy_accepted("inq_a255_255B", ifn, true,
					      verify_inquiry_payload(buf, 255), b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb255, 6, SG_DXFER_FROM_DEV, buf, 254, &r);
			a = read_denied_count();
			check_policy_denied("inq_a255_254B", ifn, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb0, 6, SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_accepted("inq_a0_NONE", ifn, false, -1, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb0, 6, SG_DXFER_FROM_DEV, buf, 36, &r);
			a = read_denied_count();
			check_policy_denied("inq_a0_36B", ifn, b, a, &r, false);
		}

		/* READ_CAPACITY(10) conditional PMI=0 bitwise LBA (cdb[2..5]) & PMI=1 */
		for (int byte = 2; byte <= 5; byte++) {
			unsigned char cdb[10] = { 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
			cdb[byte] = 0x01;
			snprintf(tid, sizeof(tid), "rc10_pmi0_lba_b%d", byte);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, 10, SG_DXFER_FROM_DEV, buf, 8, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);
		}
		{
			unsigned char cdb[10] = { 0x25, 0, 0, 0, 0, 1, 0, 0, 1, 0 };
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, 10, SG_DXFER_FROM_DEV, buf, 8, &r);
			a = read_denied_count();
			check_policy_accepted("rc10_pmi1_lba1", ifn, false, -1, b, a, &r, false);
		}

		/* ZBC_IN exhaustive byte-14 matrix: 64 ro x 2 PARTIAL (128) + 0x40 & 0xc0 */
		for (int partial = 0; partial <= 1; partial++) {
			for (int ro = 0; ro < 64; ro++) {
				unsigned char cdb[16] = { 0x95, 0x00, 0,0,0,0,0,0,0,0, 0,0,0,64, 0, 0 };
				cdb[14] = (unsigned char)((partial ? 0x80 : 0x00) | ro);
				bool ok_ro = (ro <= 0x07) || ro == 0x10 || ro == 0x11 || ro == 0x3f;
				snprintf(tid, sizeof(tid), "zbc_b14_0x%02x", cdb[14]);
				b = read_denied_count();
				exec_scsi_iface(ifc, fds[iface], cdb, 16, SG_DXFER_FROM_DEV, buf, 64, &r);
				a = read_denied_count();
				if (ok_ro)
					check_policy_accepted(tid, ifn, false, -1, b, a, &r, false);
				else
					check_policy_denied(tid, ifn, b, a, &r, false);
			}
		}
		{
			const unsigned char bad_b14[2] = { 0x40, 0xc0 };
			for (int k = 0; k < 2; k++) {
				unsigned char cdb[16] = { 0x95, 0x00, 0,0,0,0,0,0,0,0, 0,0,0,64, bad_b14[k], 0 };
				snprintf(tid, sizeof(tid), "zbc_b14_0x%02x", bad_b14[k]);
				b = read_denied_count();
				exec_scsi_iface(ifc, fds[iface], cdb, 16, SG_DXFER_FROM_DEV, buf, 64, &r);
				a = read_denied_count();
				check_policy_denied(tid, ifn, b, a, &r, false);
			}
		}

		/* SERVICE_ACTION_IN(16) exhaustive 32-value SA sweep (0x00..0x1f) */
		for (int sa = 0; sa < 32; sa++) {
			unsigned char cdb[16] = { 0x9e, (unsigned char)sa, 0,0,0,0,0,0,0,0, 0,0,0,32, 0, 0 };
			bool ok_sa = (sa == 0x10 || sa == 0x12 || sa == 0x13);
			snprintf(tid, sizeof(tid), "sai16_sa_0x%02x", sa);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, 16, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			if (ok_sa)
				check_policy_accepted(tid, ifn, sa == 0x10,
						      (sa == 0x10 && res_is_target_good(&r)) ?
						      verify_rc16_payload(buf, 32, lbs) : -1,
						      b, a, &r, false);
			else
				check_policy_denied(tid, ifn, b, a, &r, false);
		}
		/* READ_CAPACITY(16) PMI=0 bitwise LBA (cdb[2..9]) & PMI=1 */
		for (int byte = 2; byte <= 9; byte++) {
			unsigned char cdb[16] = { 0x9e, 0x10, 0,0,0,0,0,0,0,0, 0,0,0,32, 0, 0 };
			cdb[byte] = 0x01;
			snprintf(tid, sizeof(tid), "rc16_pmi0_lba_b%d", byte);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, 16, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);
		}
		{
			unsigned char cdb_pmi1[16] = { 0x9e, 0x10, 0,0,0,0,0,0,0,1, 0,0,0,32, 1, 0 };
			unsigned char cdb_ref0[16] = { 0x9e, 0x13, 0,0,0,0,0,0,0,0, 0,0,0,32, 0, 0 };
			unsigned char cdb_ref1[16] = { 0x9e, 0x13, 0,0,0,0,0,0,0,0, 0,0,0,32, 1, 0 };

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb_pmi1, 16, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_accepted("rc16_pmi1_lba1", ifn, false, -1, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb_ref0, 16, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_accepted("ref_oneseg0", ifn, false, -1, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb_ref1, 16, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_accepted("ref_oneseg1", ifn, false, -1, b, a, &r, false);
		}

		/* REPORT_LUNS exhaustive 256-value SELECT REPORT sweep */
		for (int sr = 0; sr < 256; sr++) {
			unsigned char cdb[12] = { 0xa0, 0, (unsigned char)sr, 0,0,0, 0,0,0,32, 0, 0 };
			bool ok_sr = (sr <= 0x02) || (sr >= 0x10 && sr <= 0x12);
			snprintf(tid, sizeof(tid), "rluns_sr_0x%02x", sr);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, 12, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			if (ok_sr)
				check_policy_accepted(tid, ifn, false, -1, b, a, &r, false);
			else
				check_policy_denied(tid, ifn, b, a, &r, false);
		}

		/* Permitted-bit positive checks */
		{
			unsigned char c_rs_desc[6]  = { 0x03, 0x01, 0, 0, 32, 0 };
			unsigned char c_ms6_dbd[6]  = { 0x1a, 0x08, 0x3f, 0, 32, 0 };
			unsigned char c_ms10_ld[10] = { 0x5a, 0x18, 0x3f, 0, 0, 0, 0, 0, 32, 0 };
			unsigned char c_r10_f[10]   = { 0x28, 0x18, 0, 0, 0, 0, 0x01, 0, 1, 0 };
			unsigned char c_r12_f[12]   = { 0xa8, 0x18, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0 };
			unsigned char c_r16_f[16]   = { 0x88, 0x18, 0,0,0,0,0,0,0,0, 0,0,0,1, 0x01, 0 };
			unsigned char c_ls_ok[10]   = { 0x4d, 0x00, 0x40, 0, 0, 0, 0, 0, 32, 0 };

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], c_rs_desc, 6, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_accepted("perm_reqsense_desc1", ifn, false, -1, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], c_ms6_dbd, 6, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_accepted("perm_ms6_dbd1", ifn, false, -1, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], c_ms10_ld, 10, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_accepted("perm_ms10_llbaa_dbd", ifn, false, -1, b, a, &r, false);

			memset(buf, 0, lbs);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], c_r10_f, 10, SG_DXFER_FROM_DEV, buf, lbs, &r);
			a = read_denied_count();
			check_policy_accepted("perm_r10_dpo_fua_grp", ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);

			memset(buf, 0, lbs);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], c_r12_f, 12, SG_DXFER_FROM_DEV, buf, lbs, &r);
			a = read_denied_count();
			check_policy_accepted("perm_r12_dpo_fua_grp", ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);

			memset(buf, 0, lbs);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], c_r16_f, 16, SG_DXFER_FROM_DEV, buf, lbs, &r);
			a = read_denied_count();
			check_policy_accepted("perm_r16_dpo_fua_grp", ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], c_ls_ok, 10, SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_accepted("perm_logsense_clean", ifn, false, -1, b, a, &r, false);
		}
	}
	printf("SUMMARY [§7.2(4) conditional/SA/enumerated/permitted] failures=%lu\n",
	       (g_stats.policy_fail + g_stats.isolation_fail +
		g_stats.target_compat_fail + g_stats.payload_fail) - fail_before);

	printf("\n--- §7.2(5) Truncated, Oversized, NULL-Pointer, & PROT_NONE CDB Length Tests ---\n");
	fail_before = g_stats.policy_fail + g_stats.isolation_fail;
	for (int e = 0; e < 16; e++) {
		const struct allowlist_entry *ent = &g_allowlist[e];
		uint32_t xfer = ent->baseline_len ? ent->baseline_len :
				(ent->baseline_dir == SG_DXFER_NONE ? 0 : lbs);
		unsigned char cdb[20];
		memset(cdb, 0, sizeof(cdb));
		memcpy(cdb, ent->baseline_cdb, ent->exact_len);

		for (int iface = 0; iface < 3; iface++) {
			enum scsi_iface ifc = (enum scsi_iface)iface;
			const char *ifn = iface_name(ifc);

			/* exact_len - 1 */
			snprintf(tid, sizeof(tid), "len_trunc_%s_%u", ent->name, ent->exact_len - 1);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, ent->exact_len - 1,
					ent->baseline_dir, xfer ? buf : NULL, xfer, &r);
			a = read_denied_count();
			if (ent->exact_len == 6 && ifc != IFACE_BSG)
				check_policy_bypassed(tid, ifn, EMSGSIZE, b, a, &r, false);
			else
				check_policy_denied(tid, ifn, b, a, &r, false);

			/* exact_len + 1 and exact_len + 2 */
			for (uint32_t add = 1; add <= 2; add++) {
				snprintf(tid, sizeof(tid), "len_over_%s_%u",
					 ent->name, ent->exact_len + add);
				b = read_denied_count();
				exec_scsi_iface(ifc, fds[iface], cdb, ent->exact_len + add,
						ent->baseline_dir, xfer ? buf : NULL, xfer, &r);
				a = read_denied_count();
				check_policy_denied(tid, ifn, b, a, &r, false);
			}
		}
	}
	/* SG v2 SG_NEXT_CMD_LEN=5 & SG_NEXT_CMD_LEN=17 -> POLICY_DENIED (+1) */
	{
		/* Write >= SZ_SG_HEADER+6 bytes so upstream count check passes and
		 * SG_NEXT_CMD_LEN=5 actually reaches VESTARA's cmd_size < 6 guard. */
		unsigned char cdb5[6] = { 0x12, 0, 0, 0, 36, 0 };
		unsigned char cdb17[17] = { 0x12, 0, 0, 0, 36, 0 };
		b = read_denied_count();
		exec_sg_write_v2(fds[IFACE_SG], cdb5, 6, 5, NULL, 0, buf, 36, &r);
		a = read_denied_count();
		check_policy_denied("sg_v2_next_cmd_len_5", "sg_v2", b, a, &r, true);

		b = read_denied_count();
		exec_sg_write_v2(fds[IFACE_SG], cdb17, 17, 17, NULL, 0, buf, 36, &r);
		a = read_denied_count();
		check_policy_denied("sg_v2_next_cmd_len_17", "sg_v2", b, a, &r, true);
	}
	run_null_protnone_suite(fds, true);
	printf("SUMMARY [§7.2(5) length/NULL/PROT_NONE] failures=%lu\n",
	       (g_stats.policy_fail + g_stats.isolation_fail) - fail_before);

	printf("\n--- §7.2(6) Allocation-Length & Block-Read Transfer Boundaries (lbs=%u) ---\n", lbs);
	fail_before = g_stats.policy_fail + g_stats.isolation_fail +
		      g_stats.target_compat_fail + g_stats.payload_fail;
	for (int iface = 0; iface < 3; iface++) {
		enum scsi_iface ifc = (enum scsi_iface)iface;
		const char *ifn = iface_name(ifc);

		/* 1. TEST_UNIT_READY: NONE/0B vs FROM_DEV/1B & 64B */
		{
			unsigned char tur[6] = { 0x00, 0, 0, 0, 0, 0 };
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], tur, 6, SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_accepted("xfer_tur_none", ifn, true, -1, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], tur, 6, SG_DXFER_FROM_DEV, buf, 1, &r);
			a = read_denied_count();
			check_policy_denied("xfer_tur_1B", ifn, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], tur, 6, SG_DXFER_FROM_DEV, buf, 64, &r);
			a = read_denied_count();
			check_policy_denied("xfer_tur_64B", ifn, b, a, &r, false);
		}

		/* 2. All 10 allocation-length entries */
		for (int e = 0; e < 16; e++) {
			const struct allowlist_entry *ent = &g_allowlist[e];
			if (ent->kind != ALLOC_U8_B4 && ent->kind != ALLOC_BE16_B7 &&
			    ent->kind != ALLOC_BE32_B6 && ent->kind != ALLOC_BE32_B10)
				continue;
			unsigned char cdb[16];

			/* alloc=0: NONE/0B accepted; FROM_DEV/32B denied */
			memcpy(cdb, ent->baseline_cdb, ent->exact_len);
			set_entry_alloc(ent, cdb, 0);
			snprintf(tid, sizeof(tid), "xfer_%s_a0_none", ent->name);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, ent->exact_len,
					SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_accepted(tid, ifn, false, -1, b, a, &r, false);

			snprintf(tid, sizeof(tid), "xfer_%s_a0_32B", ent->name);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, ent->exact_len,
					SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);

			/* alloc=32: NONE/0B & 31B denied; 32B & 64B accepted */
			memcpy(cdb, ent->baseline_cdb, ent->exact_len);
			set_entry_alloc(ent, cdb, 32);
			snprintf(tid, sizeof(tid), "xfer_%s_a32_none", ent->name);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, ent->exact_len,
					SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);

			snprintf(tid, sizeof(tid), "xfer_%s_a32_31B", ent->name);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, ent->exact_len,
					SG_DXFER_FROM_DEV, buf, 31, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);

			memset(buf, 0, 64);
			snprintf(tid, sizeof(tid), "xfer_%s_a32_32B", ent->name);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, ent->exact_len,
					SG_DXFER_FROM_DEV, buf, 32, &r);
			a = read_denied_count();
			int pok = res_is_target_good(&r) ?
				  eval_entry_payload(ent, buf, 32, lbs, lba0_pat) : -1;
			check_policy_accepted(tid, ifn, false, pok, b, a, &r, false);

			memset(buf, 0, 64);
			snprintf(tid, sizeof(tid), "xfer_%s_a32_64B", ent->name);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, ent->exact_len,
					SG_DXFER_FROM_DEV, buf, 64, &r);
			a = read_denied_count();
			pok = res_is_target_good(&r) ?
			      eval_entry_payload(ent, buf, 64, lbs, lba0_pat) : -1;
			check_policy_accepted(tid, ifn, false, pok, b, a, &r, false);
		}

		/* 3. READ_CAPACITY(10): NONE/0B & 7B denied; 8B & 16B accepted + PAYLOAD_OK */
		{
			unsigned char rc10[10] = { 0x25, 0,0,0,0, 0,0,0,0, 0 };
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], rc10, 10, SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_denied("xfer_rc10_none", ifn, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], rc10, 10, SG_DXFER_FROM_DEV, buf, 7, &r);
			a = read_denied_count();
			check_policy_denied("xfer_rc10_7B", ifn, b, a, &r, false);

			memset(buf, 0, 16);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], rc10, 10, SG_DXFER_FROM_DEV, buf, 8, &r);
			a = read_denied_count();
			check_policy_accepted("xfer_rc10_8B", ifn, true,
					      verify_rc10_payload(buf, 8, lbs), b, a, &r, false);

			memset(buf, 0, 16);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], rc10, 10, SG_DXFER_FROM_DEV, buf, 16, &r);
			a = read_denied_count();
			check_policy_accepted("xfer_rc10_16B", ifn, true,
					      verify_rc10_payload(buf, 16, lbs), b, a, &r, false);
		}

		/* 4. Block reads: READ_6 (1 & 0->256), READ_10, READ_12, READ_16 + 32-bit wrap */
		{
			unsigned char r6_1[6] = { 0x08, 0, 0, 0, 1, 0 };
			unsigned char r6_0[6] = { 0x08, 0, 0, 0, 0, 0 };

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], r6_1, 6, SG_DXFER_FROM_DEV, buf, lbs - 1, &r);
			a = read_denied_count();
			check_policy_denied("xfer_r6_1_lbsm1", ifn, b, a, &r, false);

			memset(buf, 0, lbs * 2);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], r6_1, 6, SG_DXFER_FROM_DEV, buf, lbs, &r);
			a = read_denied_count();
			check_policy_accepted("xfer_r6_1_lbs", ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);

			memset(buf, 0, lbs * 2);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], r6_1, 6, SG_DXFER_FROM_DEV, buf, lbs * 2, &r);
			a = read_denied_count();
			check_policy_accepted("xfer_r6_1_2lbs", ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);

			/* READ_6 cdb[4]=0 means 256 blocks */
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], r6_0, 6, SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_denied("xfer_r6_0_none", ifn, b, a, &r, false);

			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], r6_0, 6, SG_DXFER_FROM_DEV,
					buf, 256 * lbs - 1, &r);
			a = read_denied_count();
			check_policy_denied("xfer_r6_0_256lbsm1", ifn, b, a, &r, false);

			memset(buf, 0, 256 * lbs);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], r6_0, 6, SG_DXFER_FROM_DEV,
					buf, 256 * lbs, &r);
			a = read_denied_count();
			check_policy_accepted("xfer_r6_0_256lbs", ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);
		}

		/* READ_10, READ_12, READ_16 boundaries */
		const uint8_t rd_ops[3] = { 0x28, 0xa8, 0x88 };
		const uint8_t rd_lens[3] = { 10, 12, 16 };
		const char *rd_names[3] = { "r10", "r12", "r16" };
		for (int k = 0; k < 3; k++) {
			unsigned char cdb[16];
			/* blocks = 0 */
			memset(cdb, 0, sizeof(cdb));
			cdb[0] = rd_ops[k];
			snprintf(tid, sizeof(tid), "xfer_%s_blk0_none", rd_names[k]);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k], SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_accepted(tid, ifn, false, -1, b, a, &r, false);

			snprintf(tid, sizeof(tid), "xfer_%s_blk0_lbs", rd_names[k]);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k], SG_DXFER_FROM_DEV, buf, lbs, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);

			/* blocks = 1 */
			if (rd_ops[k] == 0x28) put_be16(&cdb[7], 1);
			else if (rd_ops[k] == 0xa8) put_be32(&cdb[6], 1);
			else put_be32(&cdb[10], 1);

			snprintf(tid, sizeof(tid), "xfer_%s_blk1_none", rd_names[k]);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k], SG_DXFER_NONE, NULL, 0, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);

			snprintf(tid, sizeof(tid), "xfer_%s_blk1_lbsm1", rd_names[k]);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k], SG_DXFER_FROM_DEV, buf, lbs - 1, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);

			memset(buf, 0, lbs * 2);
			snprintf(tid, sizeof(tid), "xfer_%s_blk1_lbs", rd_names[k]);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k], SG_DXFER_FROM_DEV, buf, lbs, &r);
			a = read_denied_count();
			check_policy_accepted(tid, ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);

			memset(buf, 0, lbs * 2);
			snprintf(tid, sizeof(tid), "xfer_%s_blk1_2lbs", rd_names[k]);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k], SG_DXFER_FROM_DEV, buf, lbs * 2, &r);
			a = read_denied_count();
			check_policy_accepted(tid, ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);

			/* blocks = 128 */
			if (rd_ops[k] == 0x28) put_be16(&cdb[7], 128);
			else if (rd_ops[k] == 0xa8) put_be32(&cdb[6], 128);
			else put_be32(&cdb[10], 128);

			snprintf(tid, sizeof(tid), "xfer_%s_blk128_512B", rd_names[k]);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k], SG_DXFER_FROM_DEV, buf, 512, &r);
			a = read_denied_count();
			check_policy_denied(tid, ifn, b, a, &r, false);

			memset(buf, 0, 128 * lbs);
			snprintf(tid, sizeof(tid), "xfer_%s_blk128_ok", rd_names[k]);
			b = read_denied_count();
			exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k], SG_DXFER_FROM_DEV, buf, 128 * lbs, &r);
			a = read_denied_count();
			check_policy_accepted(tid, ifn, true,
					      verify_lba0_bytes(buf, lbs, lba0_pat), b, a, &r, false);

			/* 32-bit overflow / wraparound on READ_12 & READ_16 */
			if (rd_ops[k] != 0x28) {
				const uint32_t wraps[3] = { 0x00800000U, 0x00100000U, 0xffffffffU };
				for (int w = 0; w < 3; w++) {
					if (rd_ops[k] == 0xa8) put_be32(&cdb[6], wraps[w]);
					else put_be32(&cdb[10], wraps[w]);
					snprintf(tid, sizeof(tid), "xfer_%s_wrap_0x%08x",
						 rd_names[k], wraps[w]);
					b = read_denied_count();
					exec_scsi_iface(ifc, fds[iface], cdb, rd_lens[k],
							SG_DXFER_FROM_DEV, buf, lbs, &r);
					a = read_denied_count();
					check_policy_denied(tid, ifn, b, a, &r, false);
				}
			}
		}
	}
	printf("SUMMARY [§7.2(6) transfer boundaries] failures=%lu\n",
	       (g_stats.policy_fail + g_stats.isolation_fail +
		g_stats.target_compat_fail + g_stats.payload_fail) - fail_before);

	free(buf);
}

/* =========================================================================
 * §7.3 Rows 1-12: Non-Allowlist, Direction, O_RDONLY, Legacy, Direct scsi_ioctl,
 *                 SG_SCSI_RESET, & CDROM_SEND_PACKET on /dev/sdX, /dev/sgX, /dev/bsg/<HCTL>
 * ========================================================================= */

static void run_scsi_disk_unprot(const char *sd_path, const char *sg_path,
				 const char *bsg_path, uint32_t lbs)
{
	int fds[3];
	unsigned char *wbuf = calloc(1, lbs);
	unsigned char *rbuf = calloc(1, lbs > 256 ? lbs : 256);
	unsigned char write10[10] = { 0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	unsigned char write16[16] = { 0x8a, 0, 0,0,0,0,0,0,0,0, 0,0,0,1, 0, 0 };
	unsigned char inq[6]      = { 0x12, 0, 0, 0, 36, 0 };
	unsigned char fmt[6]      = { 0x04, 0, 0, 0, 0, 0 };
	struct scsi_exec_res r;
	uint64_t b, a;

	fds[IFACE_SD]  = open(sd_path,  O_RDWR | O_NONBLOCK);
	fds[IFACE_SG]  = open(sg_path,  O_RDWR | O_NONBLOCK);
	fds[IFACE_BSG] = open(bsg_path, O_RDWR | O_NONBLOCK);
	if (fds[0] < 0 || fds[1] < 0 || fds[2] < 0 || !wbuf || !rbuf) {
		perror("open/calloc unprot");
		exit(2);
	}

	printf("=== SCSI Disk UNPROTECTED Positive Controls (lbs=%u, abi=%d) ===\n",
	       lbs, TEST_ABI_BITS);

	/* Row 1: /dev/sgX SG_IO v3 WRITE_10 (0xA5) + readback */
	fill_pattern(wbuf, lbs, 0xA5);
	b = read_denied_count();
	exec_sg_io_v3(fds[IFACE_SG], write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, &r);
	a = read_denied_count();
	check_policy_accepted("unprot_row1_sg_write10", "sg", true, -1, b, a, &r, true);
	verify_lba0_readback(fds[IFACE_SD], lbs, wbuf, "unprot_row1_readback_0xA5");

	/* Row 2: /dev/bsg/<HCTL> SG_IO v4 WRITE_10 (0x5A) + readback */
	fill_pattern(wbuf, lbs, 0x5A);
	b = read_denied_count();
	exec_bsg_v4(fds[IFACE_BSG], write10, 10, wbuf, lbs, NULL, 0, &r);
	a = read_denied_count();
	check_policy_accepted("unprot_row2_bsg_write10", "bsg", true, -1, b, a, &r, true);
	verify_lba0_readback(fds[IFACE_SD], lbs, wbuf, "unprot_row2_readback_0x5A");

	/* Row 3: /dev/sgX write() v3 (0x3C) & v2 (0xC3) + INQUIRY */
	fill_pattern(wbuf, lbs, 0x3C);
	b = read_denied_count();
	exec_sg_write_v3(fds[IFACE_SG], write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, &r);
	a = read_denied_count();
	check_policy_accepted("unprot_row3_sgw3_write10", "sg_w3", true, -1, b, a, &r, true);
	verify_lba0_readback(fds[IFACE_SD], lbs, wbuf, "unprot_row3_w3_readback_0x3C");

	memset(rbuf, 0, 36);
	b = read_denied_count();
	exec_sg_write_v3(fds[IFACE_SG], inq, 6, SG_DXFER_FROM_DEV, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_accepted("unprot_row3_sgw3_inq", "sg_w3", true,
			      verify_inquiry_payload(rbuf, 36), b, a, &r, true);

	fill_pattern(wbuf, lbs, 0xC3);
	b = read_denied_count();
	exec_sg_write_v2(fds[IFACE_SG], write10, 10, 0, wbuf, lbs, NULL, 0, &r);
	a = read_denied_count();
	check_policy_accepted("unprot_row3_sgw2_write10", "sg_w2", true, -1, b, a, &r, true);
	verify_lba0_readback(fds[IFACE_SD], lbs, wbuf, "unprot_row3_w2_readback_0xC3");

	memset(rbuf, 0, 36);
	b = read_denied_count();
	exec_sg_write_v2(fds[IFACE_SG], inq, 6, 0, NULL, 0, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_accepted("unprot_row3_sgw2_inq", "sg_w2", true,
			      verify_inquiry_payload(rbuf, 36), b, a, &r, true);

	/* Row 4: Excluded / destructive CDBs unprotected baselines (WRITE_16 + readback, others recorded) */
	for (int iface = 0; iface < 3; iface++) {
		fill_pattern(wbuf, lbs, (unsigned char)(0x60 + iface));
		b = read_denied_count();
		exec_scsi_iface((enum scsi_iface)iface, fds[iface], write16, 16,
				SG_DXFER_TO_DEV, wbuf, lbs, &r);
		a = read_denied_count();
		check_policy_accepted("unprot_row4_write16", iface_name((enum scsi_iface)iface),
				      true, -1, b, a, &r, true);
		verify_lba0_readback(fds[IFACE_SD], lbs, wbuf, "unprot_row4_write16_readback");
	}
	{
		unsigned char sc[10]  = { 0x35, 0,0,0,0,0,0,0,0, 0 };
		unsigned char v10[10] = { 0x2f, 0,0,0,0,0,0,0,1, 0 };
		unsigned char rtoc[10]= { 0x43, 0,0,0,0,0,0,0,12, 0 };
		b = read_denied_count();
		exec_sg_io_v3(fds[IFACE_SD], sc, 10, SG_DXFER_NONE, NULL, 0, &r);
		a = read_denied_count();
		check_policy_accepted("unprot_row4_synccache", "sd", false, -1, b, a, &r, false);

		b = read_denied_count();
		exec_sg_io_v3(fds[IFACE_SD], v10, 10, SG_DXFER_NONE, NULL, 0, &r);
		a = read_denied_count();
		check_policy_accepted("unprot_row4_verify10", "sd", false, -1, b, a, &r, false);

		b = read_denied_count();
		exec_sg_io_v3(fds[IFACE_SD], rtoc, 10, SG_DXFER_FROM_DEV, rbuf, 12, &r);
		a = read_denied_count();
		check_policy_accepted("unprot_row4_readtoc", "sd", false, -1, b, a, &r, false);
	}

	/* Row 5: Unprotected direction baselines */
	b = read_denied_count();
	exec_sg_io_v3(fds[IFACE_SD], inq, 6, SG_DXFER_TO_FROM_DEV, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_accepted("unprot_row5_tofrom_sd", "sd", false, -1, b, a, &r, true);

	b = read_denied_count();
	exec_sg_io_v3(fds[IFACE_SD], inq, 6, 99, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_bypassed("unprot_row5_invalid_dir_sd", "sd", EINVAL, b, a, &r, true);

	b = read_denied_count();
	exec_sg_io_v3(fds[IFACE_SD], inq, 6, SG_DXFER_NONE, rbuf, 64, &r);
	a = read_denied_count();
	check_policy_bypassed("unprot_row5_none_len64_sd", "sd", EINVAL, b, a, &r, true);

	/* Row 6: BSG BIDI unprotected -> EOPNOTSUPP */
	b = read_denied_count();
	exec_bsg_v4(fds[IFACE_BSG], inq, 6, wbuf, 64, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_bypassed("unprot_row6_bsg_bidi", "bsg", EOPNOTSUPP, b, a, &r, true);

	/* Row 7: O_RDONLY attribution unprotected (a) with CAP_SYS_RAWIO, (b) without CAP_SYS_RAWIO */
	const char *paths[3] = { sd_path, sg_path, bsg_path };
	for (int iface = 0; iface < 3; iface++) {
		int rofd = open(paths[iface], O_RDONLY | O_NONBLOCK);
		if (rofd < 0) { perror("open O_RDONLY"); exit(2); }
		fill_pattern(wbuf, lbs, (unsigned char)(0x70 + iface));
		b = read_denied_count();
		exec_scsi_iface((enum scsi_iface)iface, rofd, write10, 10,
				SG_DXFER_TO_DEV, wbuf, lbs, &r);
		a = read_denied_count();
		check_policy_accepted("unprot_row7a_ro_rawio_w10", iface_name((enum scsi_iface)iface),
				      true, -1, b, a, &r, true);
		close(rofd);

		run_child_no_rawio_check((enum scsi_iface)iface, paths[iface],
					 "unprot_row7b_ro_norawio_w10",
					 write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, false);
		run_child_no_rawio_check((enum scsi_iface)iface, paths[iface],
					 "unprot_row7b_ro_norawio_fmt",
					 fmt, 6, SG_DXFER_NONE, NULL, 0, false);
	}

	/* Row 8: Legacy SCSI_IOCTL_SEND_COMMAND unprotected */
	{
		unsigned char *cmdbuf = calloc(1, 8 + 10 + lbs);
		uint32_t *hdr = (uint32_t *)cmdbuf;
		hdr[0] = 0; hdr[1] = 36;
		memcpy(cmdbuf + 8, inq, 6);
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_SD], SCSI_IOCTL_SEND_COMMAND, cmdbuf);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row8_sendcmd_inq_sd", "sd", true,
				      verify_inquiry_payload(cmdbuf + 8, 36), b, a, &r, true);

		memset(cmdbuf, 0, 8 + 10 + lbs);
		hdr[0] = 0; hdr[1] = 36;
		memcpy(cmdbuf + 8, inq, 6);
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_SG], SCSI_IOCTL_SEND_COMMAND, cmdbuf);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row8_sendcmd_inq_sg", "sg", true,
				      verify_inquiry_payload(cmdbuf + 8, 36), b, a, &r, true);

		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_BSG], SCSI_IOCTL_SEND_COMMAND, cmdbuf);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_bypassed("unprot_row8_sendcmd_bsg", "bsg", EINVAL, b, a, &r, true);
		free(cmdbuf);
	}

	/* Row 9a: Legacy mutating scsi_ioctl() unprotected baselines */
	{
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_SD], SCSI_IOCTL_STOP_UNIT, 0);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row9a_stop_unit", "sd", true, -1, b, a, &r, true);

		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_SD], SCSI_IOCTL_START_UNIT, 0);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row9a_start_unit", "sd", true, -1, b, a, &r, true);

		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_SD], SCSI_IOCTL_BENCHMARK_COMMAND, 0);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_bypassed("unprot_row9a_benchmark", "sd", EINVAL, b, a, &r, true);

		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_SD], SCSI_IOCTL_SYNC, 0);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_bypassed("unprot_row9a_sync", "sd", EINVAL, b, a, &r, true);
	}

	/* Row 9b: Direct scsi_ioctl() positive controls unprotected */
	for (int iface = 0; iface < 2; iface++) {
		char pbuf[256];
		uint32_t idlun[2] = { 0, 0 };
		int bus = -1;
		const char *ifn = iface_name((enum scsi_iface)iface);

		memset(pbuf, 0, sizeof(pbuf));
		*(int *)pbuf = (int)sizeof(pbuf);
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[iface], SCSI_IOCTL_PROBE_HOST, pbuf);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row9b_probe_host", ifn, true,
				      (r.rc > 0 && strnlen(pbuf, sizeof(pbuf)) > 0) ? 1 : 0,
				      b, a, &r, true);

		{
			/* 0x0002 collides with VFS FIGETBSZ in fs/ioctl.c::do_vfs_ioctl();
			 * verify VFS interception honestly (not direct scsi_ioctl() TUR). */
			int vfs_bsz = -1;
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(fds[iface], SCSI_IOCTL_TEST_UNIT_READY, &vfs_bsz);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_vfs_figetbsz_collision("unprot_row9b_0x0002_vfs_figetbsz_collision",
						     ifn, vfs_bsz, b, a, &r, true);
		}

		/* 0x5382 is shared by SCSI_IOCTL_GET_IDLUN and CDROMAUDIOBUFSIZ;
		 * scsi_ioctl() handles it via case SCSI_IOCTL_GET_IDLUN (read-only metadata). */
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[iface], SCSI_IOCTL_GET_IDLUN, idlun);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row9b_get_idlun", ifn, true, -1, b, a, &r, true);

		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[iface], SCSI_IOCTL_GET_BUS_NUMBER, &bus);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row9b_get_bus", ifn, true,
				      (bus >= 0) ? 1 : 0, b, a, &r, true);
	}

	/* Row 10: Unprotected SG_SCSI_RESET_NOTHING -> 0 */
	for (int iface = 0; iface < 2; iface++) {
		int v = SG_SCSI_RESET_NOTHING;
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[iface], SG_SCSI_RESET, &v);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row10_reset_nothing",
				      iface_name((enum scsi_iface)iface), true, -1, b, a, &r, true);
	}

	/* Row 12: Unprotected CDROM_SEND_PACKET INQUIRY & WRITE_10 on /dev/sdX */
	{
		struct cdrom_generic_command cgc;
		memset(&cgc, 0, sizeof(cgc));
		memcpy(cgc.cmd, inq, 6);
		memset(rbuf, 0, 36);
		cgc.buffer = rbuf;
		cgc.buflen = 36;
		cgc.data_direction = CGC_DATA_READ;
		cgc.timeout = 500;
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_SD], CDROM_SEND_PACKET, &cgc);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row12_cdrom_pkt_inq_sd", "sd", true,
				      verify_inquiry_payload(rbuf, 36), b, a, &r, true);

		memset(&cgc, 0, sizeof(cgc));
		memcpy(cgc.cmd, write10, 10);
		fill_pattern(wbuf, lbs, 0xD4);
		cgc.buffer = wbuf;
		cgc.buflen = lbs;
		cgc.data_direction = CGC_DATA_WRITE;
		cgc.timeout = 500;
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[IFACE_SD], CDROM_SEND_PACKET, &cgc);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_accepted("unprot_row12_cdrom_pkt_w10_sd", "sd", true, -1, b, a, &r, true);
		verify_lba0_readback(fds[IFACE_SD], lbs, wbuf, "unprot_row12_readback_0xD4");
	}

	/* §7.2(5) Unprotected NULL vs PROT_NONE baseline matrix */
	run_null_protnone_suite(fds, false);

	/* Final step in unprotected phase: write canonical LBA 0 known pattern (0xE7)
	 * so protected readback controls & before/after checks have a deterministic pattern. */
	fill_pattern(wbuf, lbs, 0xE7);
	b = read_denied_count();
	exec_sg_io_v3(fds[IFACE_SD], write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, &r);
	a = read_denied_count();
	check_policy_accepted("unprot_seed_lba0_0xE7", "sd", true, -1, b, a, &r, true);
	verify_lba0_readback(fds[IFACE_SD], lbs, wbuf, "unprot_verify_lba0_0xE7");

	free(wbuf);
	free(rbuf);
	for (int i = 0; i < 3; i++)
		close(fds[i]);
}

static void run_scsi_disk_prot(const char *sd_path, const char *sg_path,
			       const char *bsg_path, uint32_t lbs)
{
	int fds[3];
	unsigned char *lba0_pat = calloc(1, lbs);
	unsigned char *wbuf = calloc(1, lbs);
	unsigned char *rbuf = calloc(1, lbs > 256 ? lbs : 256);
	unsigned char write10[10] = { 0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	unsigned char inq[6]      = { 0x12, 0, 0, 0, 36, 0 };
	unsigned char fmt[6]      = { 0x04, 0, 0, 0, 0, 0 };
	struct scsi_exec_res r;
	uint64_t b, a;

	fds[IFACE_SD]  = open(sd_path,  O_RDWR | O_NONBLOCK);
	if (fds[IFACE_SD] < 0 && errno == EROFS)
		fds[IFACE_SD] = open(sd_path, O_RDONLY | O_NONBLOCK);
	fds[IFACE_SG]  = open(sg_path,  O_RDWR | O_NONBLOCK);
	fds[IFACE_BSG] = open(bsg_path, O_RDWR | O_NONBLOCK);
	if (fds[0] < 0 || fds[1] < 0 || fds[2] < 0 || !lba0_pat || !wbuf || !rbuf) {
		perror("open/calloc prot");
		exit(2);
	}

	fill_pattern(lba0_pat, lbs, 0xE7);
	fill_pattern(wbuf, lbs, 0x11);

	printf("=== SCSI Disk PROTECTED Enforcement Suite (lbs=%u, abi=%d) ===\n",
	       lbs, TEST_ABI_BITS);

	/* 1. Full §7.2 Table-Driven 14-Opcode Allowlist Suite */
	run_allowlist_suite(fds, lbs, lba0_pat);

	/* 2. §7.3 Rows 1-3: SG_IO / BSG / sg write() v3 & v2 WRITE_10 denied, INQUIRY allowed */
	printf("\n--- §7.3 Rows 1-3: Protected SG_IO / BSG / sg write() v3 & v2 ---\n");
	b = read_denied_count();
	exec_sg_io_v3(fds[IFACE_SG], write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, &r);
	a = read_denied_count();
	check_policy_denied("prot_row1_sg_write10", "sg", b, a, &r, true);

	b = read_denied_count();
	exec_bsg_v4(fds[IFACE_BSG], write10, 10, wbuf, lbs, NULL, 0, &r);
	a = read_denied_count();
	check_policy_denied("prot_row2_bsg_write10", "bsg", b, a, &r, true);

	b = read_denied_count();
	exec_sg_write_v3(fds[IFACE_SG], write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, &r);
	a = read_denied_count();
	check_policy_denied("prot_row3_sgw3_write10", "sg_w3", b, a, &r, true);

	memset(rbuf, 0, 36);
	b = read_denied_count();
	exec_sg_write_v3(fds[IFACE_SG], inq, 6, SG_DXFER_FROM_DEV, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_accepted("prot_row3_sgw3_inq", "sg_w3", true,
			      verify_inquiry_payload(rbuf, 36), b, a, &r, true);

	b = read_denied_count();
	exec_sg_write_v2(fds[IFACE_SG], write10, 10, 0, wbuf, lbs, NULL, 0, &r);
	a = read_denied_count();
	check_policy_denied("prot_row3_sgw2_write10", "sg_w2", b, a, &r, true);

	memset(rbuf, 0, 36);
	b = read_denied_count();
	exec_sg_write_v2(fds[IFACE_SG], inq, 6, 0, NULL, 0, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_accepted("prot_row3_sgw2_inq", "sg_w2", true,
			      verify_inquiry_payload(rbuf, 36), b, a, &r, true);

	/* 3. §7.3 Row 4: Excluded / Destructive CDBs (15 CDBs x 3 ifaces) */
	printf("\n--- §7.3 Row 4: Excluded / Destructive CDBs (all 3 interfaces) ---\n");
	struct {
		const char *name;
		unsigned char cdb[16];
		uint8_t len;
		int dir;
		uint32_t xfer; /* 0 -> none, 1 -> lbs, >1 -> exact */
	} excl[] = {
		{ "WRITE_16",           { 0x8a, 0, 0,0,0,0,0,0,0,0, 0,0,0,1, 0, 0 }, 16, SG_DXFER_TO_DEV,   1 },
		{ "WRITE_SAME_10",      { 0x41, 0, 0,0,0,0, 0, 0,1, 0 },             10, SG_DXFER_TO_DEV,   1 },
		{ "UNMAP",              { 0x42, 0, 0,0,0,0, 0, 0,24, 0 },            10, SG_DXFER_TO_DEV,  24 },
		{ "FORMAT_UNIT",        { 0x04, 0, 0,0,0,0 },                         6, SG_DXFER_NONE,     0 },
		{ "SYNCHRONIZE_CACHE",  { 0x35, 0, 0,0,0,0, 0, 0,0, 0 },             10, SG_DXFER_NONE,     0 },
		{ "VERIFY_10_BYTCHK0",  { 0x2f, 0x00, 0,0,0,0, 0, 0,1, 0 },          10, SG_DXFER_NONE,     0 },
		{ "VERIFY_10_BYTCHK1",  { 0x2f, 0x02, 0,0,0,0, 0, 0,1, 0 },          10, SG_DXFER_TO_DEV,   1 },
		{ "VERIFY_16_BYTCHK0",  { 0x8f, 0x00, 0,0,0,0,0,0,0,0, 0,0,0,1,0,0}, 16, SG_DXFER_NONE,     0 },
		{ "VERIFY_16_BYTCHK1",  { 0x8f, 0x02, 0,0,0,0,0,0,0,0, 0,0,0,1,0,0}, 16, SG_DXFER_TO_DEV,   1 },
		{ "READ_BUFFER",        { 0x3c, 0, 0,0,0,0, 0,0,64, 0 },             10, SG_DXFER_FROM_DEV,64 },
		{ "RECEIVE_DIAGNOSTIC", { 0x1c, 0, 0, 0, 64, 0 },                     6, SG_DXFER_FROM_DEV,64 },
		{ "READ_DEFECT_DATA",   { 0x37, 0, 0x10, 0,0,0,0, 0,64, 0 },         10, SG_DXFER_FROM_DEV,64 },
		{ "READ_TOC",           { 0x43, 0, 0,0,0,0, 0, 0,12, 0 },            10, SG_DXFER_FROM_DEV,12 },
		{ "ATA_12",             { 0xa1, 0x08, 0x0e, 0,1,0,0,0,0,0xec, 0,0 }, 12, SG_DXFER_FROM_DEV,512 },
		{ "ATA_16",             { 0x85, 0x08, 0x0e, 0,0,0,1,0,0,0,0,0,0,0,0xec,0 }, 16, SG_DXFER_FROM_DEV, 512 },
		{ "VARIABLE_LENGTH_CMD",{ 0x7f, 0, 0,0,0,0,0, 8, 0,0x09, 0,0,0,0,0,0},16, SG_DXFER_FROM_DEV,64 }
	};
	for (size_t i = 0; i < sizeof(excl) / sizeof(excl[0]); i++) {
		uint32_t xfer = (excl[i].xfer == 1) ? lbs : excl[i].xfer;
		void *ptr = (excl[i].dir == SG_DXFER_TO_DEV) ? (void *)wbuf :
			    (excl[i].dir == SG_DXFER_FROM_DEV ? (void *)rbuf : NULL);
		for (int iface = 0; iface < 3; iface++) {
			char tid[96];
			snprintf(tid, sizeof(tid), "prot_row4_%s", excl[i].name);
			b = read_denied_count();
			exec_scsi_iface((enum scsi_iface)iface, fds[iface],
					excl[i].cdb, excl[i].len,
					excl[i].dir, ptr, xfer, &r);
			a = read_denied_count();
			check_policy_denied(tid, iface_name((enum scsi_iface)iface),
					    b, a, &r, false);
		}
	}
	printf("SUMMARY [§7.3 Row 4 excluded CDBs] count=%zu x 3 = %zu checked\n",
	       sizeof(excl) / sizeof(excl[0]), 3 * (sizeof(excl) / sizeof(excl[0])));

	/* 4. §7.3 Rows 5-6: Unsafe directions & BSG BIDI */
	printf("\n--- §7.3 Rows 5-6: Unsafe Directions & BSG BIDI ---\n");
	for (int iface = 0; iface < 2; iface++) {
		const char *ifn = iface_name((enum scsi_iface)iface);
		b = read_denied_count();
		exec_sg_io_v3(fds[iface], inq, 6, SG_DXFER_TO_FROM_DEV, rbuf, 36, &r);
		a = read_denied_count();
		check_policy_denied("prot_row5_to_from_dev", ifn, b, a, &r, true);

		b = read_denied_count();
		exec_sg_io_v3(fds[iface], inq, 6, SG_DXFER_UNKNOWN, rbuf, 36, &r);
		a = read_denied_count();
		check_policy_denied("prot_row5_unknown_dir", ifn, b, a, &r, true);

		b = read_denied_count();
		exec_sg_io_v3(fds[iface], inq, 6, 99, rbuf, 36, &r);
		a = read_denied_count();
		check_policy_denied("prot_row5_invalid_dir99", ifn, b, a, &r, true);

		b = read_denied_count();
		exec_sg_io_v3(fds[iface], inq, 6, SG_DXFER_NONE, rbuf, 64, &r);
		a = read_denied_count();
		check_policy_denied("prot_row5_none_len64", ifn, b, a, &r, true);
	}
	b = read_denied_count();
	exec_bsg_v4(fds[IFACE_BSG], inq, 6, wbuf, 64, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_denied("prot_row6_bsg_bidi_inq", "bsg", b, a, &r, true);

	/* 5. §7.3 Row 7: O_RDONLY attribution (a) with CAP_SYS_RAWIO, (b) without CAP_SYS_RAWIO */
	printf("\n--- §7.3 Row 7: O_RDONLY Attribution (with & without CAP_SYS_RAWIO) ---\n");
	const char *paths[3] = { sd_path, sg_path, bsg_path };
	for (int iface = 0; iface < 3; iface++) {
		int rofd = open(paths[iface], O_RDONLY | O_NONBLOCK);
		if (rofd < 0) { perror("open O_RDONLY prot"); exit(2); }
		b = read_denied_count();
		exec_scsi_iface((enum scsi_iface)iface, rofd, write10, 10,
				SG_DXFER_TO_DEV, wbuf, lbs, &r);
		a = read_denied_count();
		check_policy_denied("prot_row7a_ro_rawio_w10", iface_name((enum scsi_iface)iface),
				    b, a, &r, true);

		b = read_denied_count();
		exec_scsi_iface((enum scsi_iface)iface, rofd, fmt, 6,
				SG_DXFER_NONE, NULL, 0, &r);
		a = read_denied_count();
		check_policy_denied("prot_row7a_ro_rawio_fmt", iface_name((enum scsi_iface)iface),
				    b, a, &r, true);
		close(rofd);

		run_child_no_rawio_check((enum scsi_iface)iface, paths[iface],
					 "prot_row7b_ro_norawio_w10",
					 write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, true);
		run_child_no_rawio_check((enum scsi_iface)iface, paths[iface],
					 "prot_row7b_ro_norawio_fmt",
					 fmt, 6, SG_DXFER_NONE, NULL, 0, true);
	}

	/* 6. §7.3 Row 8: Legacy SCSI_IOCTL_SEND_COMMAND */
	printf("\n--- §7.3 Row 8: Legacy SCSI_IOCTL_SEND_COMMAND ---\n");
	{
		unsigned char *cmdbuf = calloc(1, 8 + 10 + lbs);
		uint32_t *hdr = (uint32_t *)cmdbuf;
		for (int iface = 0; iface < 3; iface++) {
			const char *ifn = iface_name((enum scsi_iface)iface);
			memset(cmdbuf, 0, 8 + 10 + lbs);
			hdr[0] = 0; hdr[1] = 36;
			memcpy(cmdbuf + 8, inq, 6);
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(fds[iface], SCSI_IOCTL_SEND_COMMAND, cmdbuf);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			if (iface == IFACE_BSG)
				check_policy_bypassed("prot_row8_sendcmd_inq", ifn, EINVAL, b, a, &r, true);
			else
				check_policy_denied("prot_row8_sendcmd_inq", ifn, b, a, &r, true);

			memset(cmdbuf, 0, 8 + 10 + lbs);
			hdr[0] = lbs; hdr[1] = 0;
			memcpy(cmdbuf + 8, write10, 10);
			memcpy(cmdbuf + 18, wbuf, lbs);
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(fds[iface], SCSI_IOCTL_SEND_COMMAND, cmdbuf);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			if (iface == IFACE_BSG)
				check_policy_bypassed("prot_row8_sendcmd_w10", ifn, EINVAL, b, a, &r, true);
			else
				check_policy_denied("prot_row8_sendcmd_w10", ifn, b, a, &r, true);
		}
		free(cmdbuf);
	}

	/* 7. §7.3 Row 9a & 9b: Mutating scsi_ioctl() denied & preserved direct scsi_ioctl() controls */
	printf("\n--- §7.3 Rows 9a-9b: Legacy Mutating Denied & Direct scsi_ioctl() Preserved ---\n");
	{
		struct { const char *name; unsigned long cmd; } mut[] = {
			{ "START_UNIT",        SCSI_IOCTL_START_UNIT },
			{ "STOP_UNIT",         SCSI_IOCTL_STOP_UNIT },
			{ "DOORLOCK",          SCSI_IOCTL_DOORLOCK },
			{ "DOORUNLOCK",        SCSI_IOCTL_DOORUNLOCK },
			{ "BENCHMARK_COMMAND", SCSI_IOCTL_BENCHMARK_COMMAND },
			{ "SYNC",              SCSI_IOCTL_SYNC }
		};
		for (int iface = 0; iface < 2; iface++) {
			const char *ifn = iface_name((enum scsi_iface)iface);
			for (size_t i = 0; i < sizeof(mut) / sizeof(mut[0]); i++) {
				char tid[96];
				snprintf(tid, sizeof(tid), "prot_row9a_%s", mut[i].name);
				memset(&r, 0, sizeof(r));
				b = read_denied_count();
				errno = 0;
				r.rc = ioctl(fds[iface], mut[i].cmd, 0);
				r.err = r.rc < 0 ? errno : 0;
				a = read_denied_count();
				check_policy_denied(tid, ifn, b, a, &r, true);
			}

			/* Row 9b: PROBE_HOST, TEST_UNIT_READY, GET_IDLUN, GET_BUS_NUMBER */
			char pbuf[256];
			uint32_t idlun[2] = { 0, 0 };
			int bus = -1;

			memset(pbuf, 0, sizeof(pbuf));
			*(int *)pbuf = (int)sizeof(pbuf);
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(fds[iface], SCSI_IOCTL_PROBE_HOST, pbuf);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_accepted("prot_row9b_probe_host", ifn, true,
					      (r.rc > 0 && strnlen(pbuf, sizeof(pbuf)) > 0) ? 1 : 0,
					      b, a, &r, true);

			{
				/* 0x0002 collides with VFS FIGETBSZ in fs/ioctl.c::do_vfs_ioctl();
				 * verify VFS interception honestly (never attributed as TARGET_GOOD
				 * or direct scsi_ioctl() TUR; real TUR 0x00 is verified via SG_IO). */
				int vfs_bsz = -1;
				memset(&r, 0, sizeof(r));
				b = read_denied_count();
				errno = 0;
				r.rc = ioctl(fds[iface], SCSI_IOCTL_TEST_UNIT_READY, &vfs_bsz);
				r.err = r.rc < 0 ? errno : 0;
				a = read_denied_count();
				check_vfs_figetbsz_collision("prot_row9b_0x0002_vfs_figetbsz_collision",
							     ifn, vfs_bsz, b, a, &r, true);
			}

			/* 0x5382 is shared by SCSI_IOCTL_GET_IDLUN and CDROMAUDIOBUFSIZ;
			 * scsi_ioctl() handles it via case SCSI_IOCTL_GET_IDLUN (read-only metadata). */
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(fds[iface], SCSI_IOCTL_GET_IDLUN, idlun);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_accepted("prot_row9b_get_idlun", ifn, true, -1, b, a, &r, true);

			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(fds[iface], SCSI_IOCTL_GET_BUS_NUMBER, &bus);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_accepted("prot_row9b_get_bus", ifn, true,
					      (bus >= 0) ? 1 : 0, b, a, &r, true);
		}
	}

	/* 8. §7.3 Rows 10 & 11(a): SG_SCSI_RESET full 11-value matrix + non-interference */
	printf("\n--- §7.3 Rows 10-11(a): SG_SCSI_RESET 11-Value Matrix & Non-Interference ---\n");
	{
		struct { const char *name; int val; bool allow; } resets[] = {
			{ "NOTHING",            SG_SCSI_RESET_NOTHING,                             true },
			{ "DEVICE",             SG_SCSI_RESET_DEVICE,                              false },
			{ "BUS",                SG_SCSI_RESET_BUS,                                 false },
			{ "HOST",               SG_SCSI_RESET_HOST,                                false },
			{ "TARGET",             SG_SCSI_RESET_TARGET,                              false },
			{ "NOTHING_NOESC",      SG_SCSI_RESET_NOTHING | SG_SCSI_RESET_NO_ESCALATE, false },
			{ "DEVICE_NOESC",       SG_SCSI_RESET_DEVICE  | SG_SCSI_RESET_NO_ESCALATE, false },
			{ "BUS_NOESC",          SG_SCSI_RESET_BUS     | SG_SCSI_RESET_NO_ESCALATE, false },
			{ "HOST_NOESC",         SG_SCSI_RESET_HOST    | SG_SCSI_RESET_NO_ESCALATE, false },
			{ "TARGET_NOESC",       SG_SCSI_RESET_TARGET  | SG_SCSI_RESET_NO_ESCALATE, false },
			{ "INVALID_0x7f",       0x7f,                                              false }
		};
		for (int iface = 0; iface < 2; iface++) {
			const char *ifn = iface_name((enum scsi_iface)iface);
			for (size_t i = 0; i < sizeof(resets) / sizeof(resets[0]); i++) {
				int v = resets[i].val;
				char tid[96];
				snprintf(tid, sizeof(tid), "prot_row10_reset_%s", resets[i].name);
				memset(&r, 0, sizeof(r));
				b = read_denied_count();
				errno = 0;
				r.rc = ioctl(fds[iface], SG_SCSI_RESET, &v);
				r.err = r.rc < 0 ? errno : 0;
				a = read_denied_count();
				if (resets[i].allow)
					check_policy_accepted(tid, ifn, true, -1, b, a, &r, true);
				else
					check_policy_denied(tid, ifn, b, a, &r, true);
			}
			/* Row 11(a): Non-interference — immediate INQUIRY & READ_10 return TARGET_GOOD (no UA) */
			memset(rbuf, 0, 36);
			b = read_denied_count();
			exec_sg_io_v3(fds[iface], inq, 6, SG_DXFER_FROM_DEV, rbuf, 36, &r);
			a = read_denied_count();
			check_policy_accepted("prot_row11a_postreset_inq", ifn, true,
					      verify_inquiry_payload(rbuf, 36), b, a, &r, true);

			unsigned char r10[10] = { 0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
			memset(rbuf, 0, lbs);
			b = read_denied_count();
			exec_sg_io_v3(fds[iface], r10, 10, SG_DXFER_FROM_DEV, rbuf, lbs, &r);
			a = read_denied_count();
			check_policy_accepted("prot_row11a_postreset_r10", ifn, true,
					      verify_lba0_bytes(rbuf, lbs, lba0_pat), b, a, &r, true);
		}
	}

	/* 9. §7.3 Row 12: CDROM_SEND_PACKET denied on /dev/sdX & /dev/sgX */
	printf("\n--- §7.3 Row 12: CDROM_SEND_PACKET Denied on /dev/sdX & /dev/sgX ---\n");
	for (int iface = 0; iface < 2; iface++) {
		const char *ifn = iface_name((enum scsi_iface)iface);
		struct cdrom_generic_command cgc;

		/* WRITE_10 */
		memset(&cgc, 0, sizeof(cgc));
		memcpy(cgc.cmd, write10, 10);
		cgc.buffer = wbuf;
		cgc.buflen = lbs;
		cgc.data_direction = CGC_DATA_WRITE;
		cgc.timeout = 500;
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[iface], CDROM_SEND_PACKET, &cgc);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_denied("prot_row12_cdrom_pkt_w10", ifn, b, a, &r, true);

		/* FORMAT_UNIT */
		memset(&cgc, 0, sizeof(cgc));
		memcpy(cgc.cmd, fmt, 6);
		cgc.data_direction = CGC_DATA_NONE;
		cgc.timeout = 500;
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[iface], CDROM_SEND_PACKET, &cgc);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_denied("prot_row12_cdrom_pkt_fmt", ifn, b, a, &r, true);

		/* INQUIRY */
		memset(&cgc, 0, sizeof(cgc));
		memcpy(cgc.cmd, inq, 6);
		cgc.buffer = rbuf;
		cgc.buflen = 36;
		cgc.data_direction = CGC_DATA_READ;
		cgc.timeout = 500;
		memset(&r, 0, sizeof(r));
		b = read_denied_count();
		errno = 0;
		r.rc = ioctl(fds[iface], CDROM_SEND_PACKET, &cgc);
		r.err = r.rc < 0 ? errno : 0;
		a = read_denied_count();
		check_policy_denied("prot_row12_cdrom_pkt_inq", ifn, b, a, &r, true);
	}

	/* Verify LBA 0 is STILL completely intact after the entire protected barrage */
	verify_lba0_readback(fds[IFACE_SD], lbs, lba0_pat, "prot_final_lba0_unchanged_0xE7");

	free(lba0_pat);
	free(wbuf);
	free(rbuf);
	for (int i = 0; i < 3; i++)
		close(fds[i]);
}

/* =========================================================================
 * §7.3 Row 14 (Pre-opened O_RDWR fds), Row 11(b) (Unpriv reset), Row 15 (Unbind)
 * ========================================================================= */

static void run_preopen_test(const char *sd_path, const char *sg_path,
			     const char *bsg_path, uint32_t lbs)
{
	int fds[3];
	unsigned char *wbuf = calloc(1, lbs);
	unsigned char *pat = calloc(1, lbs);
	unsigned char write10[10] = { 0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	struct scsi_exec_res r;
	uint64_t b, a;

	fds[IFACE_SD]  = open(sd_path,  O_RDWR | O_NONBLOCK);
	fds[IFACE_SG]  = open(sg_path,  O_RDWR | O_NONBLOCK);
	fds[IFACE_BSG] = open(bsg_path, O_RDWR | O_NONBLOCK);
	if (fds[0] < 0 || fds[1] < 0 || fds[2] < 0 || !wbuf || !pat) {
		perror("open/calloc preopen");
		exit(2);
	}

	printf("=== §7.3 Row 14: Pre-Opened O_RDWR FDs Across Latch Transition ===\n");
	fill_pattern(pat, lbs, 0xB8);
	b = read_denied_count();
	exec_sg_io_v3(fds[IFACE_SD], write10, 10, SG_DXFER_TO_DEV, pat, lbs, &r);
	a = read_denied_count();
	check_policy_accepted("row14_prelatch_sd_w10", "sd", true, -1, b, a, &r, true);
	verify_lba0_readback(fds[IFACE_SD], lbs, pat, "row14_prelatch_readback");

	if (latch_sysfs_protected() != 0) {
		perror("latch_sysfs_protected");
		exit(2);
	}
	printf("==> Latched %s=1 while keeping all 3 O_RDWR fds open\n", g_sysfs_prot_path);

	fill_pattern(wbuf, lbs, 0x22);
	for (int iface = 0; iface < 3; iface++) {
		b = read_denied_count();
		exec_scsi_iface((enum scsi_iface)iface, fds[iface], write10, 10,
				SG_DXFER_TO_DEV, wbuf, lbs, &r);
		a = read_denied_count();
		check_policy_denied("row14_postlatch_preopen_w10",
				    iface_name((enum scsi_iface)iface), b, a, &r, true);
	}
	verify_lba0_readback(fds[IFACE_SD], lbs, pat, "row14_postlatch_lba0_intact");

	/* Restore canonical 0xE7? No, device is now locked; caller can proceed with
	 * fresh or keep running tests — caller uses separate phase/re-check! */
	free(wbuf);
	free(pat);
	for (int i = 0; i < 3; i++)
		close(fds[i]);
}

static void run_unpriv_reset_test(const char *sd_path, const char *sg_path)
{
	/* Run inside forked child with setuid(65534) (nobody) so CAP_SYS_ADMIN/RAWIO dropped */
	const char *paths[2] = { sd_path, sg_path };
	const char *names[2] = { "sd", "sg" };
	const int vals[2] = { SG_SCSI_RESET_NOTHING, SG_SCSI_RESET_DEVICE };

	printf("=== §7.3 Row 11(b): Unprivileged (nobody) SG_SCSI_RESET Check ===\n");
	for (int iface = 0; iface < 2; iface++) {
		int fd = open(paths[iface], O_RDONLY | O_NONBLOCK);
		if (fd < 0) {
			perror("open unpriv-reset");
			exit(2);
		}
		for (int k = 0; k < 2; k++) {
			int pfd[2];
			struct scsi_exec_res r;
			uint64_t b, a;
			char tid[64];

			if (pipe(pfd) < 0) { perror("pipe"); exit(2); }
			b = read_denied_count();
			pid_t pid = fork();
			if (pid == 0) {
				struct scsi_exec_res cr;
				int v = vals[k];
				close(pfd[0]);
				if (setgid(65534) != 0 || setuid(65534) != 0)
					_exit(99);
				memset(&cr, 0, sizeof(cr));
				errno = 0;
				cr.rc = ioctl(fd, SG_SCSI_RESET, &v);
				cr.err = cr.rc < 0 ? errno : 0;
				if (write(pfd[1], &cr, sizeof(cr)) != sizeof(cr))
					_exit(98);
				close(pfd[1]);
				close(fd);
				_exit(0);
			}
			close(pfd[1]);
			memset(&r, 0, sizeof(r));
			if (read(pfd[0], &r, sizeof(r)) != sizeof(r))
				exit(2);
			close(pfd[0]);
			int st = 0;
			waitpid(pid, &st, 0);
			a = read_denied_count();
			if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
				exit(2);

			snprintf(tid, sizeof(tid), "row11b_unpriv_reset_%d", vals[k]);
			check_policy_bypassed(tid, names[iface], EACCES, b, a, &r, true);
		}
		close(fd);
	}
}

static void run_unbind_check(const char *sg_path, const char *bsg_path, uint32_t lbs)
{
	int sg_fd = open(sg_path, O_RDWR | O_NONBLOCK);
	int bsg_fd = open(bsg_path, O_RDWR | O_NONBLOCK);
	unsigned char *wbuf = calloc(1, lbs);
	unsigned char write10[10] = { 0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	struct scsi_exec_res r;

	if (sg_fd < 0 || bsg_fd < 0 || !wbuf) {
		perror("open/calloc unbind-check");
		exit(2);
	}
	fill_pattern(wbuf, lbs, 0x99);

	printf("=== §7.3 Row 15: WRITE_10 via /dev/sgX & /dev/bsg/* While sd Unbound ===\n");
	/* Sysfs /sys/block/<disk> does not exist while sd is unbound; verify -EPERM directly
	 * and caller verifies vestara_denied_count == before_unbind + 2 after rebind. */
	exec_sg_io_v3(sg_fd, write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, &r);
	g_stats.total++;
	if (r.rc == -1 && r.err == EPERM) {
		g_stats.passed++;
		printf("PASS [row15_unbound_sg_w10] abi=%d iface=sg rc=-1 errno=EPERM (denied while sd unbound)\n",
		       TEST_ABI_BITS);
	} else {
		g_stats.policy_fail++;
		fprintf(stderr, "POLICY_FAIL [row15_unbound_sg_w10] rc=%d errno=%d\n", r.rc, r.err);
	}

	exec_bsg_v4(bsg_fd, write10, 10, wbuf, lbs, NULL, 0, &r);
	g_stats.total++;
	if (r.rc == -1 && r.err == EPERM) {
		g_stats.passed++;
		printf("PASS [row15_unbound_bsg_w10] abi=%d iface=bsg rc=-1 errno=EPERM (denied while sd unbound)\n",
		       TEST_ABI_BITS);
	} else {
		g_stats.policy_fail++;
		fprintf(stderr, "POLICY_FAIL [row15_unbound_bsg_w10] rc=%d errno=%d\n", r.rc, r.err);
	}

	free(wbuf);
	close(sg_fd);
	close(bsg_fd);
}

/* =========================================================================
 * §7.3 Row 13b(c): 32-bit Compat SG_IO on /dev/sdX
 * ========================================================================= */

static void run_compat_sd(const char *sd_path, uint32_t lbs, bool prot)
{
	int fd = open(sd_path, prot ? (O_RDONLY | O_NONBLOCK) : (O_RDWR | O_NONBLOCK));
	unsigned char *wbuf = calloc(1, lbs);
	unsigned char rbuf[64];
	unsigned char inq[6] = { 0x12, 0, 0, 0, 36, 0 };
	unsigned char write10[10] = { 0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	struct scsi_exec_res r;
	uint64_t b, a;

	if (fd < 0 || !wbuf) {
		perror("open/calloc compat-sd");
		exit(2);
	}

	printf("=== §7.3 Row 13b(c): Compat SG_IO on /dev/sdX (abi=%d, %s) ===\n",
	       TEST_ABI_BITS, prot ? "PROTECTED" : "UNPROTECTED");

	memset(rbuf, 0, sizeof(rbuf));
	b = read_denied_count();
	exec_sg_io_v3(fd, inq, 6, SG_DXFER_FROM_DEV, rbuf, 36, &r);
	a = read_denied_count();
	check_policy_accepted(prot ? "row13bc_compat_sd_prot_inq" : "row13bc_compat_sd_unprot_inq",
			      "sd", true, verify_inquiry_payload(rbuf, 36), b, a, &r, true);

	fill_pattern(wbuf, lbs, 0x4F);
	b = read_denied_count();
	exec_sg_io_v3(fd, write10, 10, SG_DXFER_TO_DEV, wbuf, lbs, &r);
	a = read_denied_count();
	if (prot) {
		check_policy_denied("row13bc_compat_sd_prot_w10", "sd", b, a, &r, true);
	} else {
		check_policy_accepted("row13bc_compat_sd_unprot_w10", "sd", true, -1, b, a, &r, true);
		verify_lba0_readback(fd, lbs, wbuf, "row13bc_compat_sd_unprot_readback");
	}

	free(wbuf);
	close(fd);
}

/* =========================================================================
 * §7.3 Rows 12, 13a, 13b: Complete Native 64-bit & 32-bit Compat Optical Suite
 * (All 21/21 Category A-D Denials + All 19/19 Category E Positive Controls)
 * ========================================================================= */

#define NUM_CAT_E 19

struct cat_e_record {
	int rc;
	int err;
	uint32_t payload_len;
	unsigned char payload[256]; /* first up to 256 bytes of returned struct/buffer */
};

static int run_cat_e_ioctl(int fd, int idx, const char **name_out,
			   struct cat_e_record *rec)
{
	memset(rec, 0, sizeof(*rec));
	errno = 0;

	switch (idx) {
	case 0: {
		*name_out = "CDROM_GET_CAPABILITY";
		rec->rc = ioctl(fd, CDROM_GET_CAPABILITY, 0);
		rec->err = rec->rc < 0 ? errno : 0;
		break;
	}
	case 1: {
		*name_out = "CDROM_DRIVE_STATUS";
		rec->rc = ioctl(fd, CDROM_DRIVE_STATUS, (unsigned long)CDSL_CURRENT);
		rec->err = rec->rc < 0 ? errno : 0;
		break;
	}
	case 2: {
		*name_out = "CDROM_DISC_STATUS";
		rec->rc = ioctl(fd, CDROM_DISC_STATUS, 0);
		rec->err = rec->rc < 0 ? errno : 0;
		break;
	}
	case 3: {
		*name_out = "CDROM_MEDIA_CHANGED";
		rec->rc = ioctl(fd, CDROM_MEDIA_CHANGED, (unsigned long)CDSL_CURRENT);
		rec->err = rec->rc < 0 ? errno : 0;
		break;
	}
	case 4: {
		struct cdrom_timed_media_change_info tmci;
		memset(&tmci, 0, sizeof(tmci));
		*name_out = "CDROM_TIMED_MEDIA_CHANGE";
		rec->rc = ioctl(fd, CDROM_TIMED_MEDIA_CHANGE, &tmci);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(tmci);
			memcpy(rec->payload, &tmci, sizeof(tmci));
		}
		break;
	}
	case 5: {
		*name_out = "CDROM_CHANGER_NSLOTS";
		rec->rc = ioctl(fd, CDROM_CHANGER_NSLOTS, 0);
		rec->err = rec->rc < 0 ? errno : 0;
		break;
	}
	case 6: {
		struct cdrom_multisession ms;
		memset(&ms, 0, sizeof(ms));
		ms.addr_format = CDROM_LBA;
		*name_out = "CDROMMULTISESSION";
		rec->rc = ioctl(fd, CDROMMULTISESSION, &ms);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(ms);
			memcpy(rec->payload, &ms, sizeof(ms));
		}
		break;
	}
	case 7: {
		struct cdrom_mcn mcn;
		memset(&mcn, 0, sizeof(mcn));
		*name_out = "CDROM_GET_MCN";
		rec->rc = ioctl(fd, CDROM_GET_MCN, &mcn);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(mcn);
			memcpy(rec->payload, &mcn, sizeof(mcn));
		}
		break;
	}
	case 8: {
		/* Use uint64_t so 64-bit kernel put_user(long) is memory-safe in -m32 */
		uint64_t next_lba = 0;
		*name_out = "CDROM_NEXT_WRITABLE";
		rec->rc = ioctl(fd, CDROM_NEXT_WRITABLE, &next_lba);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(next_lba);
			memcpy(rec->payload, &next_lba, sizeof(next_lba));
		}
		break;
	}
	case 9: {
		uint64_t last_lba = 0;
		*name_out = "CDROM_LAST_WRITTEN";
		rec->rc = ioctl(fd, CDROM_LAST_WRITTEN, &last_lba);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(last_lba);
			memcpy(rec->payload, &last_lba, sizeof(last_lba));
		}
		break;
	}
	case 10: {
		struct cdrom_tochdr th;
		memset(&th, 0, sizeof(th));
		*name_out = "CDROMREADTOCHDR";
		rec->rc = ioctl(fd, CDROMREADTOCHDR, &th);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(th);
			memcpy(rec->payload, &th, sizeof(th));
		}
		break;
	}
	case 11: {
		struct cdrom_tocentry te;
		memset(&te, 0, sizeof(te));
		te.cdte_track = CDROM_LEADOUT;
		te.cdte_format = CDROM_LBA;
		*name_out = "CDROMREADTOCENTRY";
		rec->rc = ioctl(fd, CDROMREADTOCENTRY, &te);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(te);
			memcpy(rec->payload, &te, sizeof(te));
		}
		break;
	}
	case 12: {
		struct cdrom_subchnl sc;
		memset(&sc, 0, sizeof(sc));
		sc.cdsc_format = CDROM_LBA;
		*name_out = "CDROMSUBCHNL";
		rec->rc = ioctl(fd, CDROMSUBCHNL, &sc);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(sc);
			memcpy(rec->payload, &sc, sizeof(sc));
		}
		break;
	}
	case 13: {
		struct cdrom_volctrl vc;
		memset(&vc, 0, sizeof(vc));
		*name_out = "CDROMVOLREAD";
		rec->rc = ioctl(fd, CDROMVOLREAD, &vc);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = (uint32_t)sizeof(vc);
			memcpy(rec->payload, &vc, sizeof(vc));
		}
		break;
	}
	case 14: {
		union { struct cdrom_msf msf; unsigned char buf[2352]; } u;
		memset(&u, 0, sizeof(u));
		u.msf.cdmsf_min0 = 0; u.msf.cdmsf_sec0 = 2; u.msf.cdmsf_frame0 = 0;
		*name_out = "CDROMREADRAW";
		rec->rc = ioctl(fd, CDROMREADRAW, &u);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = 256;
			memcpy(rec->payload, u.buf, 256);
		}
		break;
	}
	case 15: {
		union { struct cdrom_msf msf; unsigned char buf[2048]; } u;
		memset(&u, 0, sizeof(u));
		u.msf.cdmsf_min0 = 0; u.msf.cdmsf_sec0 = 2; u.msf.cdmsf_frame0 = 0;
		*name_out = "CDROMREADMODE1";
		rec->rc = ioctl(fd, CDROMREADMODE1, &u);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = 256;
			memcpy(rec->payload, u.buf, 256);
		}
		break;
	}
	case 16: {
		union { struct cdrom_msf msf; unsigned char buf[2336]; } u;
		memset(&u, 0, sizeof(u));
		u.msf.cdmsf_min0 = 0; u.msf.cdmsf_sec0 = 2; u.msf.cdmsf_frame0 = 0;
		*name_out = "CDROMREADMODE2";
		rec->rc = ioctl(fd, CDROMREADMODE2, &u);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = 256;
			memcpy(rec->payload, u.buf, 256);
		}
		break;
	}
	case 17: {
		unsigned char audio[2352];
		struct cdrom_read_audio ra;
		memset(audio, 0, sizeof(audio));
		memset(&ra, 0, sizeof(ra));
		ra.addr.lba = 0;
		ra.addr_format = CDROM_LBA;
		ra.nframes = 1;
		ra.buf = audio;
		*name_out = "CDROMREADAUDIO";
		rec->rc = ioctl(fd, CDROMREADAUDIO, &ra);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			rec->payload_len = 256;
			memcpy(rec->payload, audio, 256);
		}
		break;
	}
	case 18: {
		dvd_struct ds;
		memset(&ds, 0, sizeof(ds));
		ds.type = DVD_STRUCT_PHYSICAL;
		*name_out = "DVD_READ_STRUCT";
		rec->rc = ioctl(fd, DVD_READ_STRUCT, &ds);
		rec->err = rec->rc < 0 ? errno : 0;
		if (rec->rc >= 0) {
			size_t n = sizeof(ds) < 256 ? sizeof(ds) : 256;
			rec->payload_len = (uint32_t)n;
			memcpy(rec->payload, &ds, n);
		}
		break;
	}
	default:
		return -1;
	}
	return 0;
}

static void run_cat_ad_20_ioctl(int fd, int idx, const char **name_out,
				struct scsi_exec_res *r)
{
	memset(r, 0, sizeof(*r));
	errno = 0;
	switch (idx) {
	case 0: {
		dvd_struct ds; memset(&ds, 0, sizeof(ds)); ds.type = DVD_STRUCT_PHYSICAL;
		*name_out = "DVD_WRITE_STRUCT"; r->rc = ioctl(fd, DVD_WRITE_STRUCT, &ds); break;
	}
	case 1: {
		dvd_authinfo ai; memset(&ai, 0, sizeof(ai)); ai.type = DVD_LU_SEND_AGID;
		*name_out = "DVD_AUTH"; r->rc = ioctl(fd, DVD_AUTH, &ai); break;
	}
	case 2: {
		struct cdrom_volctrl vc = { 0xff, 0xff, 0xff, 0xff };
		*name_out = "CDROMVOLCTRL"; r->rc = ioctl(fd, CDROMVOLCTRL, &vc); break;
	}
	case 3:  *name_out = "CDROMRESET";          r->rc = ioctl(fd, CDROMRESET, 0); break;
	case 4:  *name_out = "CDROMEJECT";          r->rc = ioctl(fd, CDROMEJECT, 0); break;
	case 5:  *name_out = "CDROMCLOSETRAY";      r->rc = ioctl(fd, CDROMCLOSETRAY, 0); break;
	case 6:  *name_out = "CDROMSTART";          r->rc = ioctl(fd, CDROMSTART, 0); break;
	case 7:  *name_out = "CDROMSTOP";           r->rc = ioctl(fd, CDROMSTOP, 0); break;
	case 8:  *name_out = "CDROMEJECT_SW";       r->rc = ioctl(fd, CDROMEJECT_SW, (unsigned long)0); break;
	case 9:  *name_out = "CDROM_LOCKDOOR";      r->rc = ioctl(fd, CDROM_LOCKDOOR, (unsigned long)0); break;
	case 10: *name_out = "CDROM_SELECT_SPEED";  r->rc = ioctl(fd, CDROM_SELECT_SPEED, (unsigned long)0); break;
	case 11: *name_out = "CDROM_SELECT_DISC";   r->rc = ioctl(fd, CDROM_SELECT_DISC, (unsigned long)0); break;
	case 12: *name_out = "CDROM_SET_OPTIONS";   r->rc = ioctl(fd, CDROM_SET_OPTIONS, (unsigned long)0); break;
	case 13: *name_out = "CDROM_CLEAR_OPTIONS"; r->rc = ioctl(fd, CDROM_CLEAR_OPTIONS, (unsigned long)0); break;
	case 14: *name_out = "CDROM_DEBUG";         r->rc = ioctl(fd, CDROM_DEBUG, (unsigned long)0); break;
	case 15: {
		struct cdrom_msf msf = { 0, 2, 0, 0, 2, 1 };
		*name_out = "CDROMPLAYMSF"; r->rc = ioctl(fd, CDROMPLAYMSF, &msf); break;
	}
	case 16: {
		struct cdrom_blk blk = { 0, 1 };
		*name_out = "CDROMPLAYBLK"; r->rc = ioctl(fd, CDROMPLAYBLK, &blk); break;
	}
	case 17: {
		struct cdrom_ti ti = { 1, 0, 1, 0 };
		*name_out = "CDROMPLAYTRKIND"; r->rc = ioctl(fd, CDROMPLAYTRKIND, &ti); break;
	}
	case 18: *name_out = "CDROMPAUSE";          r->rc = ioctl(fd, CDROMPAUSE, 0); break;
	case 19: *name_out = "CDROMRESUME";         r->rc = ioctl(fd, CDROMRESUME, 0); break;
	default: break;
	}
	r->err = r->rc < 0 ? errno : 0;
}

static void run_optical_suite(const char *sr_path, const char *sg_path,
			      bool prot, const char *baseline_path)
{
	int sr_fd = open(sr_path, O_RDONLY | O_NONBLOCK);
	int sg_fd = open(sg_path, O_RDWR | O_NONBLOCK);
	unsigned char inq[6]      = { 0x12, 0, 0, 0, 36, 0 };
	unsigned char tur[6]      = { 0x00, 0, 0, 0, 0, 0 };
	unsigned char write10[10] = { 0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	unsigned char fmt[6]      = { 0x04, 0, 0, 0, 0, 0 };
	unsigned char wbuf[2048];
	unsigned char rbuf[256];
	struct scsi_exec_res r;
	uint64_t b, a;
	struct cat_e_record base[NUM_CAT_E];

	if (sr_fd < 0 || sg_fd < 0) {
		perror("open optical sr/sg");
		exit(2);
	}
	memset(wbuf, 0xCC, sizeof(wbuf));
	memset(base, 0, sizeof(base));

	printf("=== Optical /dev/srX Suite (abi=%d, %s) ===\n",
	       TEST_ABI_BITS, prot ? "PROTECTED" : "UNPROTECTED");

	if (!prot) {
		/* 1. Unprotected baseline log for the 20 remaining Category A-D ioctls and
		 *    CDROM_SEND_PACKET WRITE_10 FIRST, then restore tray & settle media-changed
		 *    before recording steady-state Category E baselines (prevents CDROMRESET/
		 *    CDROMEJECT or WRITE_10 from shifting timestamps or LBA 0 contents between
		 *    unprotected baseline and protected phases). */
		for (int i = 0; i < 20; i++) {
			const char *nm = NULL;
			b = read_denied_count();
			run_cat_ad_20_ioctl(sr_fd, i, &nm, &r);
			a = read_denied_count();
			g_stats.total++;
			if (a != b) {
				g_stats.isolation_fail++;
				log_record(true, "ISOLATION_FAIL", nm, "sr", "UNPROT_AD_DELTA",
					   "TARGET_RECORDED", "PAYLOAD_N/A", b, a, &r);
			} else {
				g_stats.passed++;
				log_record(false, "PASS", nm, "sr", "UNPROT_AD_BASE",
					   r.rc >= 0 ? "TARGET_GOOD" : "TARGET_UNSUPPORTED",
					   "PAYLOAD_N/A", b, a, &r);
			}
		}
		{
			struct cdrom_generic_command cgc;
			memset(&cgc, 0, sizeof(cgc));
			memcpy(cgc.cmd, write10, 10);
			cgc.buffer = wbuf;
			cgc.buflen = sizeof(wbuf);
			cgc.data_direction = CGC_DATA_WRITE;
			cgc.timeout = 500;
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(sr_fd, CDROM_SEND_PACKET, &cgc);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			g_stats.total++;
			if (a != b) {
				g_stats.isolation_fail++;
				log_record(true, "ISOLATION_FAIL", "opt_unprot_cdrom_pkt_w10", "sr",
					   "UNPROT_DELTA", "TARGET_RECORDED", "PAYLOAD_N/A", b, a, &r);
			} else {
				g_stats.passed++;
				log_record(true, "PASS", "opt_unprot_cdrom_pkt_w10", "sr",
					   "UNPROT_TARGET_REACHED",
					   r.rc == 0 ? "TARGET_GOOD" : "TARGET_UNSUPPORTED",
					   "PAYLOAD_N/A", b, a, &r);
			}
		}
		(void)ioctl(sr_fd, CDROMCLOSETRAY, 0);
		(void)ioctl(sr_fd, CDROMSTART, 0);
		(void)ioctl(sr_fd, CDROM_MEDIA_CHANGED, (unsigned long)CDSL_CURRENT);
		{
			struct cdrom_timed_media_change_info warm;
			memset(&warm, 0, sizeof(warm));
			(void)ioctl(sr_fd, CDROM_TIMED_MEDIA_CHANGE, &warm);
		}

		/* 2. Record all 19/19 Category E unprotected baselines in steady state */
		for (int i = 0; i < NUM_CAT_E; i++) {
			const char *nm = NULL;
			b = read_denied_count();
			run_cat_e_ioctl(sr_fd, i, &nm, &base[i]);
			a = read_denied_count();
			memset(&r, 0, sizeof(r));
			r.rc = base[i].rc;
			r.err = base[i].err;
			g_stats.total++;
			if (a != b) {
				g_stats.isolation_fail++;
				log_record(true, "ISOLATION_FAIL", nm, "sr", "UNPROT_DELTA",
					   "TARGET_BASE", "PAYLOAD_N/A", b, a, &r);
			} else {
				/* Status ioctls 0..5 must return rc >= 0 on scsi_debug ptype=5 */
				if (i <= 5 && base[i].rc < 0) {
					g_stats.target_compat_fail++;
					log_record(true, "TARGET_COMPAT_FAIL", nm, "sr",
						   "UNPROT_BASE_STATUS_FAIL", "TARGET_ERROR",
						   "PAYLOAD_N/A", b, a, &r);
				} else {
					g_stats.passed++;
					log_record(true, "PASS", nm, "sr", "UNPROT_BASE",
						   base[i].rc >= 0 ? "TARGET_GOOD" : "TARGET_UNSUPPORTED",
						   base[i].rc >= 0 ? "PAYLOAD_SAVED" : "PAYLOAD_N/A",
						   b, a, &r);
				}
			}
		}
		FILE *bfp = fopen(baseline_path, "wb");
		if (!bfp || fwrite(base, sizeof(base), 1, bfp) != 1) {
			perror("write baseline");
			exit(2);
		}
		fclose(bfp);

		/* 3. Unprotected SG_IO INQUIRY & TUR and CDROM_SEND_PACKET INQUIRY on /dev/srX */
		memset(rbuf, 0, 36);
		b = read_denied_count();
		exec_sg_io_v3(sr_fd, inq, 6, SG_DXFER_FROM_DEV, rbuf, 36, &r);
		a = read_denied_count();
		check_policy_accepted("opt_unprot_sgio_inq", "sr", true,
				      verify_inquiry_payload(rbuf, 36), b, a, &r, true);

		b = read_denied_count();
		exec_sg_io_v3(sr_fd, tur, 6, SG_DXFER_NONE, NULL, 0, &r);
		a = read_denied_count();
		check_policy_accepted("opt_unprot_sgio_tur", "sr", true, -1, b, a, &r, true);

		{
			struct cdrom_generic_command cgc;
			memset(&cgc, 0, sizeof(cgc));
			memcpy(cgc.cmd, inq, 6);
			memset(rbuf, 0, 36);
			cgc.buffer = rbuf;
			cgc.buflen = 36;
			cgc.data_direction = CGC_DATA_READ;
			cgc.timeout = 500;
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(sr_fd, CDROM_SEND_PACKET, &cgc);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_accepted("opt_unprot_cdrom_pkt_inq", "sr", true,
					      verify_inquiry_payload(rbuf, 36), b, a, &r, true);
		}
		printf("SUMMARY [Optical UNPROTECTED baseline abi=%d] 19 Cat-E + 20 Cat-AD + SG_IO + CDROM_SEND_PACKET recorded\n",
		       TEST_ABI_BITS);
	} else {
		/* PROTECTED optical verification */
		FILE *bfp = fopen(baseline_path, "rb");
		if (!bfp || fread(base, sizeof(base), 1, bfp) != 1) {
			perror("read baseline");
			exit(2);
		}
		fclose(bfp);

		/* (a1) Row 12 / 13b(a): CDROM_SEND_PACKET (WRITE_10, FORMAT_UNIT, INQUIRY) DENIED on /dev/srX & /dev/sgX */
		const int ofds[2] = { sr_fd, sg_fd };
		const char *onames[2] = { "sr", "sg" };
		for (int k = 0; k < 2; k++) {
			struct cdrom_generic_command cgc;

			memset(&cgc, 0, sizeof(cgc));
			memcpy(cgc.cmd, write10, 10);
			cgc.buffer = wbuf;
			cgc.buflen = sizeof(wbuf);
			cgc.data_direction = CGC_DATA_WRITE;
			cgc.timeout = 500;
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(ofds[k], CDROM_SEND_PACKET, &cgc);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_denied("opt_prot_cdrom_pkt_w10", onames[k], b, a, &r, true);

			memset(&cgc, 0, sizeof(cgc));
			memcpy(cgc.cmd, fmt, 6);
			cgc.data_direction = CGC_DATA_NONE;
			cgc.timeout = 500;
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(ofds[k], CDROM_SEND_PACKET, &cgc);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_denied("opt_prot_cdrom_pkt_fmt", onames[k], b, a, &r, true);

			memset(&cgc, 0, sizeof(cgc));
			memcpy(cgc.cmd, inq, 6);
			cgc.buffer = rbuf;
			cgc.buflen = 36;
			cgc.data_direction = CGC_DATA_READ;
			cgc.timeout = 500;
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(ofds[k], CDROM_SEND_PACKET, &cgc);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_denied("opt_prot_cdrom_pkt_inq", onames[k], b, a, &r, true);
		}

		/* (a2) All 20 remaining Category A-D ioctls on /dev/srX -> POLICY_DENIED (21/21 total) */
		printf("\n--- Optical Protected: All 20 Remaining Category A-D Denials on /dev/srX (abi=%d) ---\n",
		       TEST_ABI_BITS);
		for (int i = 0; i < 20; i++) {
			const char *nm = NULL;
			char tid[96];
			b = read_denied_count();
			run_cat_ad_20_ioctl(sr_fd, i, &nm, &r);
			a = read_denied_count();
			snprintf(tid, sizeof(tid), "opt_prot_catAD_%s", nm);
			check_policy_denied(tid, "sr", b, a, &r, true);
		}

		/* (b) Companion /dev/sgX: CDROMEJECT/CLOSETRAY -> DENIED (+1); Cat-E & non-scsi_ioctl Cat A-D -> -EINVAL (+0) */
		printf("\n--- Optical Protected: Companion /dev/sgX Enforcement & Non-Preservation (abi=%d) ---\n",
		       TEST_ABI_BITS);
		{
			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(sg_fd, CDROMEJECT, 0);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_denied("opt_prot_sg_CDROMEJECT", "sg", b, a, &r, true);

			memset(&r, 0, sizeof(r));
			b = read_denied_count();
			errno = 0;
			r.rc = ioctl(sg_fd, CDROMCLOSETRAY, 0);
			r.err = r.rc < 0 ? errno : 0;
			a = read_denied_count();
			check_policy_denied("opt_prot_sg_CDROMCLOSETRAY", "sg", b, a, &r, true);

			/* Non-preserved Category E & non-scsi_ioctl optical ioctls on /dev/sgX:
			 * On scsi_debug, hostt->ioctl is non-NULL (64-bit hits fail-closed guard -> -EPERM, +1)
			 * while hostt->compat_ioctl is NULL (32-bit returns upstream -EINVAL, +0). */
			const struct { const char *nm; unsigned long cmd; } sg_nonpres[] = {
				{ "CDROM_GET_CAPABILITY", CDROM_GET_CAPABILITY },
				{ "CDROM_DRIVE_STATUS",   CDROM_DRIVE_STATUS },
				{ "CDROMREADRAW",         CDROMREADRAW },
				{ "CDROMRESET",           CDROMRESET },
				{ "DVD_AUTH",             DVD_AUTH }
			};
			for (size_t i = 0; i < sizeof(sg_nonpres) / sizeof(sg_nonpres[0]); i++) {
				char tid[96];
				unsigned char dummy[256];
				memset(dummy, 0, sizeof(dummy));
				snprintf(tid, sizeof(tid), "opt_prot_sg_nonpres_%s", sg_nonpres[i].nm);
				memset(&r, 0, sizeof(r));
				b = read_denied_count();
				errno = 0;
				r.rc = ioctl(sg_fd, sg_nonpres[i].cmd, dummy);
				r.err = r.rc < 0 ? errno : 0;
				a = read_denied_count();
				if (TEST_ABI_BITS == 64)
					check_policy_denied(tid, "sg", b, a, &r, true);
				else
					check_policy_bypassed(tid, "sg", EINVAL, b, a, &r, true);
			}
		}

		/* (c) All 19/19 Category E optical ioctls PRESERVED on /dev/srX (delta==0, exact (rc, errno, payload) parity)
		 *     uniformly across both native 64-bit and 32-bit compat ABIs (zero special-casing). */
		printf("\n--- Optical Protected: All 19/19 Category E Positive Controls on /dev/srX (abi=%d) ---\n",
		       TEST_ABI_BITS);
		for (int i = 0; i < NUM_CAT_E; i++) {
			const char *nm = NULL;
			struct cat_e_record cur;
			char tid[96], tbuf[64];

			b = read_denied_count();
			run_cat_e_ioctl(sr_fd, i, &nm, &cur);
			a = read_denied_count();

			snprintf(tid, sizeof(tid), "opt_prot_catE_%s", nm);
			memset(&r, 0, sizeof(r));
			r.rc = cur.rc;
			r.err = cur.err;
			g_stats.total++;

			if (a != b) {
				g_stats.isolation_fail++;
				log_record(true, "ISOLATION_FAIL", tid, "sr", "CATE_BAD_DELTA",
					   "TARGET_NA", "PAYLOAD_N/A", b, a, &r);
				continue;
			}
			if (cur.rc == -1 && cur.err == EPERM && base[i].err != EPERM) {
				g_stats.policy_fail++;
				log_record(true, "POLICY_FAIL", tid, "sr", "UNEXPECTED_EPERM",
					   "TARGET_NA", "PAYLOAD_N/A", b, a, &r);
				continue;
			}
			if (cur.rc != base[i].rc || cur.err != base[i].err) {
				g_stats.target_compat_fail++;
				snprintf(tbuf, sizeof(tbuf), "BASE_MISMATCH(base=%d/%d,cur=%d/%d)",
					 base[i].rc, base[i].err, cur.rc, cur.err);
				log_record(true, "TARGET_COMPAT_FAIL", tid, "sr", "POLICY_ACCEPTED",
					   tbuf, "PAYLOAD_N/A", b, a, &r);
				continue;
			}
			if (cur.rc >= 0 && cur.payload_len > 0) {
				bool payload_match = (cur.payload_len == base[i].payload_len) &&
						     (memcmp(cur.payload, base[i].payload,
							     cur.payload_len) == 0);
				if (!payload_match) {
					g_stats.payload_fail++;
					log_record(true, "PAYLOAD_FAIL", tid, "sr", "POLICY_ACCEPTED",
						   "TARGET_GOOD", "PAYLOAD_FAIL", b, a, &r);
					continue;
				}
				g_stats.passed++;
				log_record(true, "PASS", tid, "sr", "POLICY_ACCEPTED",
					   "TARGET_GOOD", "PAYLOAD_OK", b, a, &r);
			} else {
				g_stats.passed++;
				snprintf(tbuf, sizeof(tbuf),
					 cur.rc >= 0 ? "TARGET_GOOD" : "TARGET_UNSUPPORTED(errno=%d)",
					 cur.err);
				log_record(true, "PASS", tid, "sr", "POLICY_ACCEPTED",
					   tbuf, cur.rc >= 0 ? "PAYLOAD_OK" : "PAYLOAD_N/A",
					   b, a, &r);
			}
		}

		/* (d) Protected SG_IO on /dev/srX: INQUIRY & TUR allowed, WRITE_10 denied */
		printf("\n--- Optical Protected: SG_IO INQUIRY/TUR Allowed & WRITE_10 Denied on /dev/srX (abi=%d) ---\n",
		       TEST_ABI_BITS);
		memset(rbuf, 0, 36);
		b = read_denied_count();
		exec_sg_io_v3(sr_fd, inq, 6, SG_DXFER_FROM_DEV, rbuf, 36, &r);
		a = read_denied_count();
		check_policy_accepted("opt_prot_sgio_inq", "sr", true,
				      verify_inquiry_payload(rbuf, 36), b, a, &r, true);

		b = read_denied_count();
		exec_sg_io_v3(sr_fd, tur, 6, SG_DXFER_NONE, NULL, 0, &r);
		a = read_denied_count();
		check_policy_accepted("opt_prot_sgio_tur", "sr", true, -1, b, a, &r, true);

		b = read_denied_count();
		exec_sg_io_v3(sr_fd, write10, 10, SG_DXFER_TO_DEV, wbuf, sizeof(wbuf), &r);
		a = read_denied_count();
		check_policy_denied("opt_prot_sgio_w10", "sr", b, a, &r, true);
	}

	close(sr_fd);
	close(sg_fd);
}

/* =========================================================================
 * Preserved Legacy Single-Argument Block Tester (/dev/loop0 & /dev/loop0p1)
 * ========================================================================= */

static int legacy_test_sg_io_cdb(int fd, const char *dev, const char *label,
				 unsigned char *cdb, unsigned char cdb_len,
				 int dxfer_dir, void *buf, unsigned int buf_len)
{
	struct sg_io_hdr hdr;
	unsigned char sense[32];

	memset(&hdr, 0, sizeof(hdr));
	memset(sense, 0, sizeof(sense));
	hdr.interface_id = 'S';
	hdr.dxfer_direction = dxfer_dir;
	hdr.cmd_len = cdb_len;
	hdr.mx_sb_len = sizeof(sense);
	hdr.dxfer_len = buf_len;
	hdr.dxferp = buf;
	hdr.cmdp = cdb;
	hdr.sbp = sense;
	hdr.timeout = 5000;

	errno = 0;
	if (ioctl(fd, SG_IO, &hdr) == 0) {
		fprintf(stderr, "FAIL: SG_IO (%s) succeeded on %s!\n", label, dev);
		return 1;
	}
	printf("PASS: SG_IO (%s) rejected on %s (errno=%d: %s)\n",
	       label, dev, errno, strerror(errno));
	return 0;
}

static int run_legacy_block_mode(const char *dev)
{
	int fd, rw_fd;
	int zero = 0;
	int ro_state = -1;
	uint64_t range[2] = { 0, 4096 };
	struct blkpg_ioctl_arg blkpg_arg;
	struct blkpg_partition blkpg_part;
	unsigned char write10_cdb[10] = { 0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	unsigned char format_cdb[6] = { 0x04, 0, 0, 0, 0, 0 };
	unsigned char synccache_cdb[10] = { 0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
	unsigned char dummy_buf[512];
	unsigned int legacy_scsi_buf[8] = { 0, 0, 0x2a000000, 0 };
	void *mapped;
	int failures = 0;

	fd = open(dev, O_RDONLY | O_NONBLOCK);
	if (fd < 0) {
		perror("open(O_RDONLY)");
		return 2;
	}

	errno = 0;
	if (ioctl(fd, BLKROSET, &zero) == 0) {
		fprintf(stderr, "FAIL: BLKROSET(0) succeeded on %s!\n", dev);
		failures++;
	} else {
		printf("PASS: BLKROSET(0) rejected on %s (errno=%d: %s)\n",
		       dev, errno, strerror(errno));
	}

	if (ioctl(fd, BLKROGET, &ro_state) != 0 || ro_state != 1) {
		fprintf(stderr, "FAIL: BLKROGET on %s returned %d (expected 1)\n",
			dev, ro_state);
		failures++;
	} else {
		printf("PASS: BLKROGET on %s still reports ro=1\n", dev);
	}

	errno = 0;
	if (ioctl(fd, BLKDISCARD, range) == 0) {
		fprintf(stderr, "FAIL: BLKDISCARD succeeded on %s!\n", dev);
		failures++;
	} else {
		printf("PASS: BLKDISCARD rejected on %s (errno=%d: %s)\n",
		       dev, errno, strerror(errno));
	}

	errno = 0;
	if (ioctl(fd, BLKSECDISCARD, range) == 0) {
		fprintf(stderr, "FAIL: BLKSECDISCARD succeeded on %s!\n", dev);
		failures++;
	} else {
		printf("PASS: BLKSECDISCARD rejected on %s (errno=%d: %s)\n",
		       dev, errno, strerror(errno));
	}

	errno = 0;
	if (ioctl(fd, BLKZEROOUT, range) == 0) {
		fprintf(stderr, "FAIL: BLKZEROOUT succeeded on %s!\n", dev);
		failures++;
	} else {
		printf("PASS: BLKZEROOUT rejected on %s (errno=%d: %s)\n",
		       dev, errno, strerror(errno));
	}

	memset(&blkpg_part, 0, sizeof(blkpg_part));
	memset(&blkpg_arg, 0, sizeof(blkpg_arg));
	blkpg_arg.op = BLKPG_DEL_PARTITION;
	blkpg_arg.datalen = sizeof(blkpg_part);
	blkpg_arg.data = &blkpg_part;
	errno = 0;
	if (ioctl(fd, BLKPG, &blkpg_arg) == 0) {
		fprintf(stderr, "FAIL: BLKPG succeeded on %s!\n", dev);
		failures++;
	} else {
		printf("PASS: BLKPG rejected on %s (errno=%d: %s)\n",
		       dev, errno, strerror(errno));
	}

	memset(dummy_buf, 0xAA, sizeof(dummy_buf));
	failures += legacy_test_sg_io_cdb(fd, dev, "WRITE_10 0x2a",
					  write10_cdb, sizeof(write10_cdb),
					  SG_DXFER_TO_DEV, dummy_buf, sizeof(dummy_buf));
	failures += legacy_test_sg_io_cdb(fd, dev, "FORMAT_UNIT 0x04",
					  format_cdb, sizeof(format_cdb),
					  SG_DXFER_NONE, NULL, 0);
	failures += legacy_test_sg_io_cdb(fd, dev, "SYNCHRONIZE_CACHE 0x35",
					  synccache_cdb, sizeof(synccache_cdb),
					  SG_DXFER_NONE, NULL, 0);

	errno = 0;
	if (ioctl(fd, SCSI_IOCTL_SEND_COMMAND, legacy_scsi_buf) == 0) {
		fprintf(stderr, "FAIL: SCSI_IOCTL_SEND_COMMAND succeeded on %s!\n", dev);
		failures++;
	} else {
		printf("PASS: SCSI_IOCTL_SEND_COMMAND rejected on %s (errno=%d: %s)\n",
		       dev, errno, strerror(errno));
	}

	errno = 0;
	rw_fd = open(dev, O_RDWR | O_DIRECT);
	if (rw_fd >= 0) {
		void *aligned_buf = NULL;
		if (posix_memalign(&aligned_buf, 4096, 4096) != 0) {
			perror("posix_memalign");
			close(rw_fd);
			close(fd);
			return 2;
		}
		memset(aligned_buf, 0x55, 4096);
		errno = 0;
		if (pwrite(rw_fd, aligned_buf, 4096, 0) >= 0) {
			fprintf(stderr, "FAIL: O_DIRECT pwrite(4096) succeeded on %s!\n", dev);
			failures++;
		} else {
			printf("PASS: O_DIRECT pwrite(4096) rejected on %s (errno=%d: %s)\n",
			       dev, errno, strerror(errno));
		}
		free(aligned_buf);
		close(rw_fd);
	} else {
		printf("PASS: open(O_RDWR | O_DIRECT) rejected on %s (errno=%d: %s)\n",
		       dev, errno, strerror(errno));
	}

	errno = 0;
	mapped = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (mapped != MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap(PROT_WRITE, MAP_SHARED) succeeded on %s!\n", dev);
		munmap(mapped, 4096);
		failures++;
	} else {
		printf("PASS: mmap(PROT_WRITE, MAP_SHARED) rejected on %s (errno=%d: %s)\n",
		       dev, errno, strerror(errno));
	}

	close(fd);
	return failures == 0 ? 0 : 1;
}

/* =========================================================================
 * Main Entry Point
 * ========================================================================= */

static int finish_and_report(const char *label)
{
	unsigned long total_fails = g_stats.policy_fail + g_stats.isolation_fail +
				    g_stats.target_compat_fail + g_stats.payload_fail;
	printf("\n====================================================================\n");
	printf("RESULTS [%s] abi=%d-bit sizeof(void*)=%zu\n",
	       label, TEST_ABI_BITS, sizeof(void *));
	printf("  total=%lu passed=%lu | POLICY_FAIL=%lu ISOLATION_FAIL=%lu "
	       "TARGET_COMPAT_FAIL=%lu PAYLOAD_FAIL=%lu\n",
	       g_stats.total, g_stats.passed,
	       g_stats.policy_fail, g_stats.isolation_fail,
	       g_stats.target_compat_fail, g_stats.payload_fail);
	printf("  optional_commands: TARGET_GOOD=%lu TARGET_CHECK=%lu\n",
	       g_stats.optional_good, g_stats.optional_check_cond);
	printf("====================================================================\n");
	if (g_logfp)
		fclose(g_logfp);
	return total_fails == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"Usage:\n"
			"  %s </dev/blockdev>\n"
			"  %s --scsi-disk <sd> <sg> <bsg> <sysfs_disk> <lbs> <phase> [logfile]\n"
			"  %s --optical <sr> <sg> <sysfs_disk> <phase> <baseline_file> [logfile]\n",
			argv[0], argv[0], argv[0]);
		return 2;
	}

	if (strcmp(argv[1], "--scsi-disk") == 0) {
		if (argc < 8) {
			fprintf(stderr, "Missing arguments for --scsi-disk\n");
			return 2;
		}
		const char *sd_path   = argv[2];
		const char *sg_path   = argv[3];
		const char *bsg_path  = argv[4];
		const char *sysfs_dsk = argv[5];
		uint32_t lbs          = (uint32_t)strtoul(argv[6], NULL, 10);
		const char *phase     = argv[7];
		if (argc >= 9 && argv[8][0]) {
			g_logfp = fopen(argv[8], "a");
			if (!g_logfp) {
				perror("fopen logfile");
				return 2;
			}
		}
		snprintf(g_sysfs_counter_path, sizeof(g_sysfs_counter_path),
			 "/sys/block/%s/vestara_denied_count", sysfs_dsk);
		snprintf(g_sysfs_prot_path, sizeof(g_sysfs_prot_path),
			 "/sys/block/%s/vestara_protected", sysfs_dsk);

		if (strcmp(phase, "unprot") == 0) {
			run_scsi_disk_unprot(sd_path, sg_path, bsg_path, lbs);
		} else if (strcmp(phase, "prot") == 0) {
			run_scsi_disk_prot(sd_path, sg_path, bsg_path, lbs);
		} else if (strcmp(phase, "preopen") == 0) {
			run_preopen_test(sd_path, sg_path, bsg_path, lbs);
		} else if (strcmp(phase, "unpriv-reset") == 0) {
			run_unpriv_reset_test(sd_path, sg_path);
		} else if (strcmp(phase, "unbind-check") == 0) {
			g_sysfs_counter_path[0] = '\0';
			run_unbind_check(sg_path, bsg_path, lbs);
		} else if (strcmp(phase, "compat-sd-unprot") == 0) {
			run_compat_sd(sd_path, lbs, false);
		} else if (strcmp(phase, "compat-sd-prot") == 0) {
			run_compat_sd(sd_path, lbs, true);
		} else {
			fprintf(stderr, "Unknown --scsi-disk phase: %s\n", phase);
			return 2;
		}
		return finish_and_report(phase);
	}

	if (strcmp(argv[1], "--optical") == 0) {
		if (argc < 7) {
			fprintf(stderr, "Missing arguments for --optical\n");
			return 2;
		}
		const char *sr_path   = argv[2];
		const char *sg_path   = argv[3];
		const char *sysfs_dsk = argv[4];
		const char *phase     = argv[5];
		const char *basefile  = argv[6];
		if (argc >= 8 && argv[7][0]) {
			g_logfp = fopen(argv[7], "a");
			if (!g_logfp) {
				perror("fopen logfile");
				return 2;
			}
		}
		snprintf(g_sysfs_counter_path, sizeof(g_sysfs_counter_path),
			 "/sys/block/%s/vestara_denied_count", sysfs_dsk);
		snprintf(g_sysfs_prot_path, sizeof(g_sysfs_prot_path),
			 "/sys/block/%s/vestara_protected", sysfs_dsk);

		if (strcmp(phase, "unprot") == 0)
			run_optical_suite(sr_path, sg_path, false, basefile);
		else if (strcmp(phase, "prot") == 0)
			run_optical_suite(sr_path, sg_path, true, basefile);
		else {
			fprintf(stderr, "Unknown --optical phase: %s\n", phase);
			return 2;
		}
		return finish_and_report(phase);
	}

	return run_legacy_block_mode(argv[1]);
}
