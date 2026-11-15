// SPDX-License-Identifier: GPL-2.0-only
/*
 * VESTARA OS in-VM kernel Evidence Device Protection tester.
 * Tests whether root (CAP_SYS_ADMIN) can clear read-only state via BLKROSET(0)
 * or issue destructive block ioctls (BLKDISCARD, BLKZEROOUT) on a protected
 * block device.
 */

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	int fd;
	int zero = 0;
	int ro_state = -1;
	uint64_t range[2] = { 0, 4096 };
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

	/* 4. Attempt BLKZEROOUT */
	errno = 0;
	if (ioctl(fd, BLKZEROOUT, range) == 0) {
		fprintf(stderr, "FAIL: BLKZEROOUT succeeded on %s!\n", argv[1]);
		failures++;
	} else {
		printf("PASS: BLKZEROOUT rejected on %s (errno=%d: %s)\n",
		       argv[1], errno, strerror(errno));
	}

	close(fd);
	return failures == 0 ? 0 : 1;
}
