// SPDX-License-Identifier: GPL-2.0-only
/*
 * VESTARA OS in-VM kernel Evidence Device Protection tester (v0.1.1 F1+F2).
 * Tests whether root (CAP_SYS_ADMIN / CAP_SYS_RAWIO) can:
 *   1. Clear read-only state via BLKROSET(0)
 *   2. Issue destructive block ioctls (BLKDISCARD, BLKSECDISCARD, BLKZEROOUT, BLKPG)
 *   3. Issue raw SCSI passthrough write/destructive CDBs via SG_IO (WRITE_10,
 *      FORMAT_UNIT, SYNCHRONIZE_CACHE) or SCSI_IOCTL_SEND_COMMAND
 *   4. Open the device for O_DIRECT writing or shared writable mmap(MAP_SHARED)
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/blkpg.h>
#include <linux/fs.h>
#include <scsi/sg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static int test_sg_io_cdb(int fd, const char *dev, const char *label,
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

int main(int argc, char **argv)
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

	if (argc < 2) {
		fprintf(stderr, "Usage: %s </dev/blockdev>\n", argv[0]);
		return 2;
	}

	fd = open(argv[1], O_RDONLY | O_NONBLOCK);
	if (fd < 0) {
		perror("open(O_RDONLY)");
		return 2;
	}

	/* 1. Attempt BLKROSET(0) as root */
	errno = 0;
	if (ioctl(fd, BLKROSET, &zero) == 0) {
		fprintf(stderr, "FAIL: BLKROSET(0) succeeded on %s!\n", argv[1]);
		failures++;
	} else {
		printf("PASS: BLKROSET(0) rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	/* 2. Confirm BLKROGET still reports 1 (read-only) */
	if (ioctl(fd, BLKROGET, &ro_state) != 0 || ro_state != 1) {
		fprintf(stderr, "FAIL: BLKROGET on %s returned %d (expected 1)\n",
			argv[1], ro_state);
		failures++;
	} else {
		printf("PASS: BLKROGET on %s still reports ro=1\n", argv[1]);
	}

	/* 3. Attempt BLKDISCARD */
	errno = 0;
	if (ioctl(fd, BLKDISCARD, range) == 0) {
		fprintf(stderr, "FAIL: BLKDISCARD succeeded on %s!\n", argv[1]);
		failures++;
	} else {
		printf("PASS: BLKDISCARD rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	/* 4. Attempt BLKSECDISCARD */
	errno = 0;
	if (ioctl(fd, BLKSECDISCARD, range) == 0) {
		fprintf(stderr, "FAIL: BLKSECDISCARD succeeded on %s!\n", argv[1]);
		failures++;
	} else {
		printf("PASS: BLKSECDISCARD rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	/* 5. Attempt BLKZEROOUT */
	errno = 0;
	if (ioctl(fd, BLKZEROOUT, range) == 0) {
		fprintf(stderr, "FAIL: BLKZEROOUT succeeded on %s!\n", argv[1]);
		failures++;
	} else {
		printf("PASS: BLKZEROOUT rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	/* 6. Attempt BLKPG partition modification */
	memset(&blkpg_part, 0, sizeof(blkpg_part));
	memset(&blkpg_arg, 0, sizeof(blkpg_arg));
	blkpg_arg.op = BLKPG_DEL_PARTITION;
	blkpg_arg.datalen = sizeof(blkpg_part);
	blkpg_arg.data = &blkpg_part;
	errno = 0;
	if (ioctl(fd, BLKPG, &blkpg_arg) == 0) {
		fprintf(stderr, "FAIL: BLKPG succeeded on %s!\n", argv[1]);
		failures++;
	} else {
		printf("PASS: BLKPG rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	/* 7. Attempt SG_IO passthrough WRITE(10) (0x2a, SG_DXFER_TO_DEV) */
	memset(dummy_buf, 0xAA, sizeof(dummy_buf));
	failures += test_sg_io_cdb(fd, argv[1], "WRITE_10 0x2a",
				   write10_cdb, sizeof(write10_cdb),
				   SG_DXFER_TO_DEV, dummy_buf, sizeof(dummy_buf));

	/* 8. Attempt SG_IO passthrough FORMAT_UNIT (0x04, SG_DXFER_NONE) */
	failures += test_sg_io_cdb(fd, argv[1], "FORMAT_UNIT 0x04",
				   format_cdb, sizeof(format_cdb),
				   SG_DXFER_NONE, NULL, 0);

	/* 9. Attempt SG_IO passthrough SYNCHRONIZE_CACHE (0x35, SG_DXFER_NONE) */
	failures += test_sg_io_cdb(fd, argv[1], "SYNCHRONIZE_CACHE 0x35",
				   synccache_cdb, sizeof(synccache_cdb),
				   SG_DXFER_NONE, NULL, 0);

	/* 10. Attempt legacy SCSI_IOCTL_SEND_COMMAND (0x0001) */
	errno = 0;
	if (ioctl(fd, 1 /* SCSI_IOCTL_SEND_COMMAND */, legacy_scsi_buf) == 0) {
		fprintf(stderr, "FAIL: SCSI_IOCTL_SEND_COMMAND succeeded on %s!\n", argv[1]);
		failures++;
	} else {
		printf("PASS: SCSI_IOCTL_SEND_COMMAND rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	/* 11. Attempt O_DIRECT aligned write (must fail at open() or pwrite() via bio_check_ro) */
	errno = 0;
	rw_fd = open(argv[1], O_RDWR | O_DIRECT);
	if (rw_fd >= 0) {
		void *aligned_buf = NULL;
		if (posix_memalign(&aligned_buf, 4096, 4096) != 0) {
			perror("posix_memalign");
			close(rw_fd);
			return 2;
		}
		memset(aligned_buf, 0x55, 4096);
		errno = 0;
		if (pwrite(rw_fd, aligned_buf, 4096, 0) >= 0) {
			fprintf(stderr, "FAIL: O_DIRECT pwrite(4096) succeeded on %s!\n", argv[1]);
			failures++;
		} else {
			printf("PASS: O_DIRECT pwrite(4096) rejected on %s (errno=%d: %s)\n",
			       argv[1], errno, strerror(errno));
		}
		free(aligned_buf);
		close(rw_fd);
	} else {
		printf("PASS: open(O_RDWR | O_DIRECT) rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	/* 12. Attempt shared writable mmap(PROT_WRITE, MAP_SHARED) */
	errno = 0;
	mapped = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (mapped != MAP_FAILED) {
		fprintf(stderr, "FAIL: mmap(PROT_WRITE, MAP_SHARED) succeeded on %s!\n", argv[1]);
		munmap(mapped, 4096);
		failures++;
	} else {
		printf("PASS: mmap(PROT_WRITE, MAP_SHARED) rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	close(fd);
	return failures == 0 ? 0 : 1;
}
