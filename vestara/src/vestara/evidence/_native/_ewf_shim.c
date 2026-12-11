/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Hardened C11 libewf writer/reader shim for VESTARA OS v0.2.0 (Phase 4a).
 *
 * Written directly against Debian 13 libewf-dev 20140816-1+b1 headers:
 *   - /usr/include/libewf.h
 *   - /usr/include/libewf/definitions.h
 *   - /usr/include/libewf/types.h
 *
 * ABI contract:
 *   - Compiled with -fvisibility=hidden; exports strictly 7 symbols:
 *       1. vestara_ewf_get_version
 *       2. vestara_ewf_writer_create
 *       3. vestara_ewf_writer_write_chunk
 *       4. vestara_ewf_writer_add_acquiry_error
 *       5. vestara_ewf_writer_finalize_and_close
 *       6. vestara_ewf_writer_abort_and_free
 *       7. vestara_ewf_reader_stream_logical
 *   - Direct DT_NEEDED allowlist: libewf.so.2 and libc.so.6 only.
 *   - libewf_handle_close() returns 0 on success (unlike initialize/open/free/set/get
 *     which return 1 on success and -1 on error).
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libewf.h>

#define VESTARA_EWF_EXPORT __attribute__((visibility("default")))

#define VESTARA_EWF_MIN_SEGMENT_BYTES ((uint64_t)1048576ULL)
#define VESTARA_EWF_MIN_READ_CHUNK ((size_t)512U)
#define VESTARA_EWF_MAX_READ_CHUNK ((size_t)(64U * 1024U * 1024U))
#define VESTARA_EWF_REQUIRED_SECTORS_PER_CHUNK ((uint32_t)64U)
#define VESTARA_EWF_MD5_BYTES ((size_t)16U)
#define VESTARA_EWF_SHA1_BYTES ((size_t)20U)

/* Typed ABI-compatible reader return codes for vestara_ewf_reader_stream_logical().
 * Zero means success. Negative values separate operational/OS/library failures from
 * independently proven clean-read stream-length mismatches (-11). Opaque libewf
 * failures with errno == 0 return -8 (operational, never inferred as tampering). */
#define VESTARA_EWF_RC_OK (0)
#define VESTARA_EWF_RC_ERR_GENERIC (-1)
#define VESTARA_EWF_RC_ERR_INVALID_ARG (-2)
#define VESTARA_EWF_RC_ERR_OOM (-3)
#define VESTARA_EWF_RC_ERR_PARSER_INIT (-4)
#define VESTARA_EWF_RC_ERR_IO_OR_OS (-5)
#define VESTARA_EWF_RC_ERR_CALLBACK (-6)
#define VESTARA_EWF_RC_ERR_CAPACITY (-7)
#define VESTARA_EWF_RC_ERR_LIBEWF_UNCLASSIFIED (-8)
#define VESTARA_EWF_RC_ERR_INTERNAL_BOOKKEEPING (-9)
#define VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH (-11)

typedef struct vestara_ewf_writer vestara_ewf_writer_t;

struct vestara_ewf_writer {
    libewf_handle_t *handle;
    uint64_t media_size;
    uint64_t bytes_written;
    uint64_t total_sectors;
    uint64_t last_error_end_sector;
    uint32_t bytes_per_sector;
    uint32_t sectors_per_chunk;
    uint32_t max_error_ranges;
    uint32_t error_ranges_added;
    bool has_last_error;
    bool handle_open;
    bool poisoned;
};

typedef struct vestara_ewf_writer_config {
    const char *base_path;
    uint64_t media_size;
    uint64_t max_segment_bytes;
    uint32_t bytes_per_sector;
    uint32_t sectors_per_chunk;
    int32_t compression_level;
    uint32_t compression_flags;
    uint32_t ewf_format;
    uint32_t media_type;
    uint32_t media_flags;
    uint32_t max_error_ranges;
    const char *case_number;
    const char *description;
    const char *examiner_name;
    const char *evidence_number;
    const char *notes;
    const char *acquiry_date;
    const char *system_date;
    const char *acquiry_operating_system;
    const char *acquiry_software_version;
    const char *model;
    const char *serial_number;
} vestara_ewf_writer_config_t;

typedef struct vestara_ewf_finalize_info {
    uint64_t bytes_written;
    uint64_t effective_max_segment_bytes;
    uint32_t error_ranges_written;
    uint32_t reserved0;
} vestara_ewf_finalize_info_t;

typedef struct vestara_ewf_error_range {
    uint64_t start_sector;
    uint64_t sector_count;
} vestara_ewf_error_range_t;

typedef struct vestara_ewf_read_metadata {
    uint64_t media_size;
    uint64_t total_bytes_read;
    uint64_t max_segment_bytes;
    uint32_t bytes_per_sector;
    uint32_t sectors_per_chunk;
    uint32_t ewf_format;
    uint32_t has_md5;
    uint32_t has_sha1;
    uint32_t error_range_count;
    uint32_t error_ranges_copied;
    int32_t compression_level;
    uint32_t compression_flags;
    uint32_t reserved0;
    uint8_t md5_raw[16];
    uint8_t sha1_raw[20];
    char case_number[256];
    char description[256];
    char examiner_name[256];
    char evidence_number[256];
    char notes[512];
    char acquiry_date[64];
    char system_date[64];
    char acquiry_operating_system[128];
    char acquiry_software_version[128];
    char model[128];
    char serial_number[128];
} vestara_ewf_read_metadata_t;

typedef int (*vestara_ewf_chunk_cb)(const uint8_t *data, size_t len, void *user_ctx);

/* ------------------------------------------------------------------------- */
/* Static internal helpers (never exported)                                  */
/* ------------------------------------------------------------------------- */

__attribute__((format(printf, 3, 4)))
static void set_err(char *err_buf, size_t err_buf_size, const char *fmt, ...) {
    if (err_buf == NULL || err_buf_size == 0U) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(err_buf, err_buf_size, fmt, args);
    va_end(args);
    err_buf[err_buf_size - 1U] = '\0';
}

static void set_libewf_err(
    char *err_buf,
    size_t err_buf_size,
    const char *context,
    libewf_error_t **ewf_err
) {
    char detail[512];
    detail[0] = '\0';
    if (ewf_err != NULL && *ewf_err != NULL) {
        int printed = libewf_error_sprint(*ewf_err, detail, sizeof(detail));
        if (printed < 0) {
            detail[0] = '\0';
        } else {
            detail[sizeof(detail) - 1U] = '\0';
            /* Flatten embedded newlines so single-line error reporting stays clean. */
            for (size_t i = 0U; detail[i] != '\0'; ++i) {
                if (detail[i] == '\n' || detail[i] == '\r') {
                    detail[i] = ' ';
                }
            }
        }
        libewf_error_free(ewf_err);
    }
    if (detail[0] != '\0') {
        set_err(err_buf, err_buf_size, "%s: %s", context, detail);
    } else {
        set_err(err_buf, err_buf_size, "%s", context);
    }
}

static char *dup_cstr(const char *src) {
    if (src == NULL) {
        return NULL;
    }
    size_t n = strlen(src);
    char *copy = (char *)malloc(n + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, src, n + 1U);
    return copy;
}

static int cmp_cstr_ptr(const void *a, const void *b) {
    const char *sa = *(const char * const *)a;
    const char *sb = *(const char * const *)b;
    return strcmp(sa, sb);
}

static int set_optional_header(
    libewf_handle_t *handle,
    const char *identifier,
    const char *value,
    char *err_buf,
    size_t err_buf_size
) {
    if (value == NULL || value[0] == '\0') {
        return 0;
    }
    libewf_error_t *ewf_err = NULL;
    int rc = libewf_handle_set_utf8_header_value(
        handle,
        (const uint8_t *)identifier,
        strlen(identifier),
        (const uint8_t *)value,
        strlen(value),
        &ewf_err
    );
    if (rc != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_utf8_header_value failed", &ewf_err);
        return -1;
    }
    return 0;
}

static int classify_libewf_errno(int saved_errno) {
    if (saved_errno == ENOMEM) {
        return VESTARA_EWF_RC_ERR_OOM;
    }
    if (saved_errno != 0) {
        return VESTARA_EWF_RC_ERR_IO_OR_OS;
    }
    return VESTARA_EWF_RC_ERR_LIBEWF_UNCLASSIFIED;
}

typedef ssize_t (*vestara_read_chunk_fn)(
    void *reader_ctx,
    uint8_t *buf,
    size_t buf_size,
    char *err_buf,
    size_t err_buf_size,
    int *out_saved_errno
);

typedef struct vestara_libewf_read_ctx {
    libewf_handle_t *handle;
} vestara_libewf_read_ctx_t;

static ssize_t libewf_read_chunk_adapter(
    void *reader_ctx,
    uint8_t *buf,
    size_t buf_size,
    char *err_buf,
    size_t err_buf_size,
    int *out_saved_errno
) {
    vestara_libewf_read_ctx_t *ctx = (vestara_libewf_read_ctx_t *)reader_ctx;
    libewf_error_t *ewf_err = NULL;
    errno = 0;
    ssize_t n = libewf_handle_read_buffer(ctx->handle, buf, buf_size, &ewf_err);
    if (n < 0) {
        int saved_errno = errno;
        if (out_saved_errno != NULL) {
            *out_saved_errno = saved_errno;
        }
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_read_buffer failed", &ewf_err);
        return -1;
    }
    return n;
}

/* Stream chunks until clean EOF (n == 0) or an operational read/bookkeeping error.
 * Returns VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH (-11) ONLY after every read
 * succeeds and clean EOF is reached with total_read != media_size. If total_read
 * exceeds media_size mid-stream, excess bytes are not forwarded to chunk_cb while
 * the loop keeps draining to establish clean EOF vs. subsequent operational error. */
static int stream_logical_read_loop(
    vestara_read_chunk_fn read_fn,
    void *reader_ctx,
    uint8_t *read_buf,
    size_t read_chunk_bytes,
    uint64_t media_size,
    vestara_ewf_chunk_cb chunk_cb,
    void *user_ctx,
    uint64_t *out_total_read,
    char *err_buf,
    size_t err_buf_size
) {
    uint64_t total_read = 0ULL;
    bool exceeded_media_size = false;

    while (true) {
        int saved_errno = 0;
        ssize_t n = read_fn(
            reader_ctx,
            read_buf,
            read_chunk_bytes,
            err_buf,
            err_buf_size,
            &saved_errno
        );
        if (n < 0) {
            return classify_libewf_errno(saved_errno);
        }
        if (n == 0) {
            break;
        }
        size_t chunk_len = (size_t)n;
        if ((uint64_t)chunk_len > (UINT64_MAX - total_read)) {
            set_err(err_buf, err_buf_size, "read byte counter overflow");
            return VESTARA_EWF_RC_ERR_INTERNAL_BOOKKEEPING;
        }
        total_read += (uint64_t)chunk_len;
        if (total_read > media_size) {
            exceeded_media_size = true;
            continue;
        }
        if (!exceeded_media_size && chunk_cb != NULL) {
            int cb_rc = chunk_cb(read_buf, chunk_len, user_ctx);
            if (cb_rc != 0) {
                set_err(err_buf, err_buf_size, "reader chunk callback aborted with code %d", cb_rc);
                return VESTARA_EWF_RC_ERR_CALLBACK;
            }
        }
    }

    if (total_read != media_size) {
        if (total_read > media_size) {
            set_err(
                err_buf,
                err_buf_size,
                "read stream (%" PRIu64 ") exceeded declared media_size (%" PRIu64 ") at clean EOF",
                total_read,
                media_size
            );
        } else {
            set_err(
                err_buf,
                err_buf_size,
                "logical bytes read (%" PRIu64 ") != declared media_size (%" PRIu64 "): incomplete or truncated E01 segment set",
                total_read,
                media_size
            );
        }
        return VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH;
    }

    if (out_total_read != NULL) {
        *out_total_read = total_read;
    }
    return VESTARA_EWF_RC_OK;
}

static int get_optional_header(
    libewf_handle_t *handle,
    const char *identifier,
    char *out_buf,
    size_t out_buf_size,
    char *err_buf,
    size_t err_buf_size
) {
    if (out_buf == NULL || out_buf_size == 0U) {
        return VESTARA_EWF_RC_OK;
    }
    out_buf[0] = '\0';
    libewf_error_t *ewf_err = NULL;
    errno = 0;
    int rc = libewf_handle_get_utf8_header_value(
        handle,
        (const uint8_t *)identifier,
        strlen(identifier),
        (uint8_t *)out_buf,
        out_buf_size,
        &ewf_err
    );
    if (rc == 1) {
        out_buf[out_buf_size - 1U] = '\0';
        return VESTARA_EWF_RC_OK;
    }
    if (rc == 0) {
        out_buf[0] = '\0';
        return VESTARA_EWF_RC_OK;
    }
    /* If the stored value is longer than our fixed buffer, libewf returns -1;
     * propagate cleanly rather than silently truncating forensic headers. */
    int saved_errno = errno;
    set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_utf8_header_value failed", &ewf_err);
    return classify_libewf_errno(saved_errno);
}

static bool validate_writer_config(
    const vestara_ewf_writer_config_t *cfg,
    char *err_buf,
    size_t err_buf_size
) {
    if (cfg == NULL) {
        set_err(err_buf, err_buf_size, "writer config must not be NULL");
        return false;
    }
    if (cfg->base_path == NULL || cfg->base_path[0] == '\0') {
        set_err(err_buf, err_buf_size, "base_path must be non-empty");
        return false;
    }
    if (cfg->bytes_per_sector != 512U && cfg->bytes_per_sector != 4096U) {
        set_err(
            err_buf,
            err_buf_size,
            "bytes_per_sector must be 512 or 4096 (got %" PRIu32 ")",
            cfg->bytes_per_sector
        );
        return false;
    }
    if (cfg->sectors_per_chunk != VESTARA_EWF_REQUIRED_SECTORS_PER_CHUNK) {
        set_err(
            err_buf,
            err_buf_size,
            "sectors_per_chunk must be %" PRIu32 " (got %" PRIu32 ")",
            VESTARA_EWF_REQUIRED_SECTORS_PER_CHUNK,
            cfg->sectors_per_chunk
        );
        return false;
    }
    if (cfg->media_size == 0ULL) {
        set_err(err_buf, err_buf_size, "media_size must be > 0");
        return false;
    }
    if ((cfg->media_size % (uint64_t)cfg->bytes_per_sector) != 0ULL) {
        set_err(
            err_buf,
            err_buf_size,
            "media_size (%" PRIu64 ") must be an exact multiple of bytes_per_sector (%" PRIu32 ")",
            cfg->media_size,
            cfg->bytes_per_sector
        );
        return false;
    }
    if (cfg->max_segment_bytes < VESTARA_EWF_MIN_SEGMENT_BYTES) {
        set_err(
            err_buf,
            err_buf_size,
            "max_segment_bytes (%" PRIu64 ") must be >= %" PRIu64,
            cfg->max_segment_bytes,
            VESTARA_EWF_MIN_SEGMENT_BYTES
        );
        return false;
    }
    if (
        cfg->compression_level != (int32_t)LIBEWF_COMPRESSION_NONE &&
        cfg->compression_level != (int32_t)LIBEWF_COMPRESSION_FAST &&
        cfg->compression_level != (int32_t)LIBEWF_COMPRESSION_BEST
    ) {
        set_err(
            err_buf,
            err_buf_size,
            "compression_level must be 0 (none), 1 (fast), or 2 (best) (got %" PRId32 ")",
            cfg->compression_level
        );
        return false;
    }
    if (
        cfg->compression_flags != 0U &&
        cfg->compression_flags != (uint32_t)LIBEWF_COMPRESS_FLAG_USE_EMPTY_BLOCK_COMPRESSION
    ) {
        set_err(
            err_buf,
            err_buf_size,
            "compression_flags must be 0 or 1 (got %" PRIu32 ")",
            cfg->compression_flags
        );
        return false;
    }
    if (cfg->ewf_format != (uint32_t)LIBEWF_FORMAT_ENCASE6) {
        set_err(
            err_buf,
            err_buf_size,
            "ewf_format must be LIBEWF_FORMAT_ENCASE6 (0x06) (got 0x%" PRIx32 ")",
            cfg->ewf_format
        );
        return false;
    }
    if (
        cfg->media_type != (uint32_t)LIBEWF_MEDIA_TYPE_REMOVABLE &&
        cfg->media_type != (uint32_t)LIBEWF_MEDIA_TYPE_FIXED &&
        cfg->media_type != (uint32_t)LIBEWF_MEDIA_TYPE_OPTICAL &&
        cfg->media_type != (uint32_t)LIBEWF_MEDIA_TYPE_MEMORY
    ) {
        set_err(
            err_buf,
            err_buf_size,
            "unsupported media_type (got 0x%" PRIx32 ")",
            cfg->media_type
        );
        return false;
    }
    if (
        cfg->media_flags != 0U &&
        cfg->media_flags != (uint32_t)LIBEWF_MEDIA_FLAG_PHYSICAL
    ) {
        set_err(
            err_buf,
            err_buf_size,
            "media_flags must be 0 or LIBEWF_MEDIA_FLAG_PHYSICAL (0x02) (got 0x%" PRIx32 ")",
            cfg->media_flags
        );
        return false;
    }
    return true;
}

static void destroy_writer_best_effort(vestara_ewf_writer_t *w) {
    if (w == NULL) {
        return;
    }
    if (w->handle != NULL) {
        if (w->handle_open) {
            (void)libewf_handle_close(w->handle, NULL);
            w->handle_open = false;
        }
        (void)libewf_handle_free(&w->handle, NULL);
    }
    free(w);
}

/* ------------------------------------------------------------------------- */
/* Exported 7-symbol ABI                                                     */
/* ------------------------------------------------------------------------- */

VESTARA_EWF_EXPORT const char *vestara_ewf_get_version(void) {
    return libewf_get_version();
}

VESTARA_EWF_EXPORT int vestara_ewf_writer_create(
    const vestara_ewf_writer_config_t *cfg,
    vestara_ewf_writer_t **out_writer,
    char *err_buf,
    size_t err_buf_size
) {
    if (out_writer == NULL) {
        set_err(err_buf, err_buf_size, "out_writer must not be NULL");
        return -1;
    }
    *out_writer = NULL;

    if (!validate_writer_config(cfg, err_buf, err_buf_size)) {
        return -1;
    }

    vestara_ewf_writer_t *w = (vestara_ewf_writer_t *)calloc(1U, sizeof(*w));
    if (w == NULL) {
        set_err(err_buf, err_buf_size, "out of memory allocating writer state");
        return -1;
    }
    w->media_size = cfg->media_size;
    w->bytes_per_sector = cfg->bytes_per_sector;
    w->sectors_per_chunk = cfg->sectors_per_chunk;
    w->total_sectors = cfg->media_size / (uint64_t)cfg->bytes_per_sector;
    w->max_error_ranges = cfg->max_error_ranges;

    libewf_error_t *ewf_err = NULL;
    if (libewf_handle_initialize(&w->handle, &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_initialize failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }

    char *base_copy = dup_cstr(cfg->base_path);
    if (base_copy == NULL) {
        set_err(err_buf, err_buf_size, "out of memory copying base_path");
        destroy_writer_best_effort(w);
        return -1;
    }
    char *filenames[1];
    filenames[0] = base_copy;

    int open_rc = libewf_handle_open(w->handle, filenames, 1, LIBEWF_OPEN_WRITE, &ewf_err);
    free(base_copy);
    if (open_rc != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_open(WRITE) failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }
    w->handle_open = true;

    if (libewf_handle_set_format(w->handle, (uint8_t)cfg->ewf_format, &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_format failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }
    if (libewf_handle_set_media_size(w->handle, (size64_t)cfg->media_size, &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_media_size failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }
    if (libewf_handle_set_bytes_per_sector(w->handle, cfg->bytes_per_sector, &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_bytes_per_sector failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }
    if (libewf_handle_set_sectors_per_chunk(w->handle, cfg->sectors_per_chunk, &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_sectors_per_chunk failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }
    if (
        libewf_handle_set_maximum_segment_size(
            w->handle,
            (size64_t)cfg->max_segment_bytes,
            &ewf_err
        ) != 1
    ) {
        set_libewf_err(
            err_buf,
            err_buf_size,
            "libewf_handle_set_maximum_segment_size failed",
            &ewf_err
        );
        destroy_writer_best_effort(w);
        return -1;
    }
    if (
        libewf_handle_set_compression_values(
            w->handle,
            (int8_t)cfg->compression_level,
            (uint8_t)cfg->compression_flags,
            &ewf_err
        ) != 1
    ) {
        set_libewf_err(
            err_buf,
            err_buf_size,
            "libewf_handle_set_compression_values failed",
            &ewf_err
        );
        destroy_writer_best_effort(w);
        return -1;
    }
    if (libewf_handle_set_media_type(w->handle, (uint8_t)cfg->media_type, &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_media_type failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }
    if (libewf_handle_set_media_flags(w->handle, (uint8_t)cfg->media_flags, &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_media_flags failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }

    if (
        set_optional_header(w->handle, "case_number", cfg->case_number, err_buf, err_buf_size) != 0 ||
        set_optional_header(w->handle, "description", cfg->description, err_buf, err_buf_size) != 0 ||
        set_optional_header(w->handle, "examiner_name", cfg->examiner_name, err_buf, err_buf_size) != 0 ||
        set_optional_header(w->handle, "evidence_number", cfg->evidence_number, err_buf, err_buf_size) != 0 ||
        set_optional_header(w->handle, "notes", cfg->notes, err_buf, err_buf_size) != 0 ||
        set_optional_header(w->handle, "acquiry_date", cfg->acquiry_date, err_buf, err_buf_size) != 0 ||
        set_optional_header(w->handle, "system_date", cfg->system_date, err_buf, err_buf_size) != 0 ||
        set_optional_header(
            w->handle,
            "acquiry_operating_system",
            cfg->acquiry_operating_system,
            err_buf,
            err_buf_size
        ) != 0 ||
        set_optional_header(
            w->handle,
            "acquiry_software_version",
            cfg->acquiry_software_version,
            err_buf,
            err_buf_size
        ) != 0 ||
        set_optional_header(w->handle, "model", cfg->model, err_buf, err_buf_size) != 0 ||
        set_optional_header(w->handle, "serial_number", cfg->serial_number, err_buf, err_buf_size) != 0
    ) {
        destroy_writer_best_effort(w);
        return -1;
    }

    *out_writer = w;
    return 0;
}

VESTARA_EWF_EXPORT int vestara_ewf_writer_write_chunk(
    vestara_ewf_writer_t *w,
    const uint8_t *data,
    size_t len,
    char *err_buf,
    size_t err_buf_size
) {
    if (w == NULL || w->handle == NULL || !w->handle_open) {
        set_err(err_buf, err_buf_size, "writer handle is closed or NULL");
        return -1;
    }
    if (w->poisoned) {
        set_err(err_buf, err_buf_size, "writer handle is poisoned after a prior write failure");
        return -1;
    }
    if (data == NULL || len == 0U) {
        w->poisoned = true;
        set_err(err_buf, err_buf_size, "write buffer must be non-NULL and non-empty");
        return -1;
    }
    if (len > (size_t)SSIZE_MAX) {
        w->poisoned = true;
        set_err(err_buf, err_buf_size, "write length exceeds SSIZE_MAX");
        return -1;
    }
    uint64_t remaining = w->media_size - w->bytes_written;
    if ((uint64_t)len > remaining) {
        w->poisoned = true;
        set_err(
            err_buf,
            err_buf_size,
            "write of %zu bytes exceeds remaining media_size (%" PRIu64 " remaining of %" PRIu64 ")",
            len,
            remaining,
            w->media_size
        );
        return -1;
    }

    size_t offset = 0U;
    while (offset < len) {
        libewf_error_t *ewf_err = NULL;
        ssize_t n = libewf_handle_write_buffer(
            w->handle,
            data + offset,
            len - offset,
            &ewf_err
        );
        if (n < 0) {
            w->poisoned = true;
            set_libewf_err(err_buf, err_buf_size, "libewf_handle_write_buffer failed", &ewf_err);
            return -1;
        }
        if (n == 0) {
            w->poisoned = true;
            set_err(
                err_buf,
                err_buf_size,
                "libewf_handle_write_buffer returned 0 before completing chunk (%zu/%zu bytes)",
                offset,
                len
            );
            return -1;
        }
        size_t chunk_written = (size_t)n;
        if (chunk_written > (len - offset)) {
            w->poisoned = true;
            set_err(err_buf, err_buf_size, "libewf_handle_write_buffer returned out-of-range count");
            return -1;
        }
        offset += chunk_written;
        w->bytes_written += (uint64_t)chunk_written;
    }
    return 0;
}

VESTARA_EWF_EXPORT int vestara_ewf_writer_add_acquiry_error(
    vestara_ewf_writer_t *w,
    uint64_t start_sector,
    uint64_t sector_count,
    char *err_buf,
    size_t err_buf_size
) {
    if (w == NULL || w->handle == NULL || !w->handle_open) {
        set_err(err_buf, err_buf_size, "writer handle is closed or NULL");
        return -1;
    }
    if (w->poisoned) {
        set_err(err_buf, err_buf_size, "writer handle is poisoned after a prior write failure");
        return -1;
    }
    if (w->error_ranges_added >= w->max_error_ranges) {
        set_err(
            err_buf,
            err_buf_size,
            "acquiry error range count exceeds max_error_ranges cap (%" PRIu32 ")",
            w->max_error_ranges
        );
        return -1;
    }
    if (sector_count == 0ULL) {
        set_err(err_buf, err_buf_size, "sector_count must be >= 1");
        return -1;
    }
    /* EWF1 error2 stores both first_sector and number_of_sectors as uint32_t,
     * and the final affected sector index must fit within UINT32_MAX. */
    if (
        start_sector > (uint64_t)UINT32_MAX ||
        sector_count > (uint64_t)UINT32_MAX ||
        sector_count > (((uint64_t)UINT32_MAX - start_sector) + 1ULL)
    ) {
        set_err(
            err_buf,
            err_buf_size,
            "acquiry error range [start=%" PRIu64 ", count=%" PRIu64 "] overflows EWF1 uint32 error2 limit",
            start_sector,
            sector_count
        );
        return -1;
    }
    if (start_sector >= w->total_sectors || sector_count > (w->total_sectors - start_sector)) {
        set_err(
            err_buf,
            err_buf_size,
            "acquiry error range [start=%" PRIu64 ", count=%" PRIu64 "] exceeds total_sectors (%" PRIu64 ")",
            start_sector,
            sector_count,
            w->total_sectors
        );
        return -1;
    }
    if (w->has_last_error && start_sector < w->last_error_end_sector) {
        set_err(
            err_buf,
            err_buf_size,
            "acquiry error range start_sector (%" PRIu64 ") overlaps or precedes previous end (%" PRIu64 ")",
            start_sector,
            w->last_error_end_sector
        );
        return -1;
    }

    libewf_error_t *ewf_err = NULL;
    if (libewf_handle_append_acquiry_error(w->handle, start_sector, sector_count, &ewf_err) != 1) {
        set_libewf_err(
            err_buf,
            err_buf_size,
            "libewf_handle_append_acquiry_error failed",
            &ewf_err
        );
        return -1;
    }

    w->error_ranges_added += 1U;
    w->last_error_end_sector = start_sector + sector_count;
    w->has_last_error = true;
    return 0;
}

VESTARA_EWF_EXPORT int vestara_ewf_writer_finalize_and_close(
    vestara_ewf_writer_t **writer_ptr,
    const uint8_t *md5_raw,
    size_t md5_len,
    const uint8_t *sha1_raw,
    size_t sha1_len,
    vestara_ewf_finalize_info_t *out_info,
    char *err_buf,
    size_t err_buf_size
) {
    if (writer_ptr == NULL || *writer_ptr == NULL) {
        set_err(err_buf, err_buf_size, "writer handle is already closed or NULL");
        return -1;
    }

    /* Take unconditional ownership so handle is always freed and NULLed. */
    vestara_ewf_writer_t *w = *writer_ptr;
    *writer_ptr = NULL;

    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }

    if (w->handle == NULL || !w->handle_open) {
        set_err(err_buf, err_buf_size, "writer handle is not open");
        destroy_writer_best_effort(w);
        return -1;
    }
    if (w->poisoned) {
        set_err(err_buf, err_buf_size, "writer handle is poisoned after a prior write failure");
        destroy_writer_best_effort(w);
        return -1;
    }
    if (md5_raw == NULL || md5_len != VESTARA_EWF_MD5_BYTES) {
        set_err(err_buf, err_buf_size, "md5_raw must be exactly 16 bytes");
        destroy_writer_best_effort(w);
        return -1;
    }
    if (sha1_raw == NULL || sha1_len != VESTARA_EWF_SHA1_BYTES) {
        set_err(err_buf, err_buf_size, "sha1_raw must be exactly 20 bytes");
        destroy_writer_best_effort(w);
        return -1;
    }
    if (w->bytes_written != w->media_size) {
        set_err(
            err_buf,
            err_buf_size,
            "truncated write: bytes_written (%" PRIu64 ") != configured media_size (%" PRIu64 ")",
            w->bytes_written,
            w->media_size
        );
        destroy_writer_best_effort(w);
        return -1;
    }

    uint8_t md5_mut[VESTARA_EWF_MD5_BYTES];
    uint8_t sha1_mut[VESTARA_EWF_SHA1_BYTES];
    memcpy(md5_mut, md5_raw, VESTARA_EWF_MD5_BYTES);
    memcpy(sha1_mut, sha1_raw, VESTARA_EWF_SHA1_BYTES);

    libewf_error_t *ewf_err = NULL;
    if (libewf_handle_set_md5_hash(w->handle, md5_mut, sizeof(md5_mut), &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_md5_hash failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }
    if (libewf_handle_set_sha1_hash(w->handle, sha1_mut, sizeof(sha1_mut), &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_set_sha1_hash failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }

    ssize_t fin_rc = libewf_handle_write_finalize(w->handle, &ewf_err);
    if (fin_rc < 0) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_write_finalize failed", &ewf_err);
        destroy_writer_best_effort(w);
        return -1;
    }

    size64_t effective_max_seg = 0U;
    if (libewf_handle_get_maximum_segment_size(w->handle, &effective_max_seg, &ewf_err) != 1) {
        set_libewf_err(
            err_buf,
            err_buf_size,
            "libewf_handle_get_maximum_segment_size failed",
            &ewf_err
        );
        destroy_writer_best_effort(w);
        return -1;
    }

    /* libewf_handle_close() returns 0 on success and -1 on error. */
    int close_rc = libewf_handle_close(w->handle, &ewf_err);
    w->handle_open = false;
    if (close_rc != 0) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_close failed", &ewf_err);
        (void)libewf_handle_free(&w->handle, NULL);
        free(w);
        return -1;
    }

    if (libewf_handle_free(&w->handle, &ewf_err) != 1) {
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_free failed", &ewf_err);
        free(w);
        return -1;
    }

    if (out_info != NULL) {
        out_info->bytes_written = w->bytes_written;
        out_info->effective_max_segment_bytes = (uint64_t)effective_max_seg;
        out_info->error_ranges_written = w->error_ranges_added;
        out_info->reserved0 = 0U;
    }

    free(w);
    return 0;
}

VESTARA_EWF_EXPORT void vestara_ewf_writer_abort_and_free(
    vestara_ewf_writer_t **writer_ptr
) {
    if (writer_ptr == NULL || *writer_ptr == NULL) {
        return;
    }
    vestara_ewf_writer_t *w = *writer_ptr;
    *writer_ptr = NULL;
    destroy_writer_best_effort(w);
}

VESTARA_EWF_EXPORT int vestara_ewf_reader_stream_logical(
    const char * const *segment_paths,
    size_t segment_count,
    size_t read_chunk_bytes,
    vestara_ewf_chunk_cb chunk_cb,
    void *user_ctx,
    vestara_ewf_read_metadata_t *out_meta,
    vestara_ewf_error_range_t *out_error_ranges,
    size_t max_error_ranges_out,
    char *err_buf,
    size_t err_buf_size
) {
    if (out_meta == NULL) {
        set_err(err_buf, err_buf_size, "out_meta must not be NULL");
        return VESTARA_EWF_RC_ERR_INVALID_ARG;
    }
    memset(out_meta, 0, sizeof(*out_meta));

    if (segment_paths == NULL || segment_count == 0U || segment_count > (size_t)INT_MAX) {
        set_err(err_buf, err_buf_size, "segment_paths must contain at least 1 segment");
        return VESTARA_EWF_RC_ERR_INVALID_ARG;
    }
    if (read_chunk_bytes < VESTARA_EWF_MIN_READ_CHUNK || read_chunk_bytes > VESTARA_EWF_MAX_READ_CHUNK) {
        set_err(
            err_buf,
            err_buf_size,
            "read_chunk_bytes (%zu) out of allowed bounds [%zu, %zu]",
            read_chunk_bytes,
            VESTARA_EWF_MIN_READ_CHUNK,
            VESTARA_EWF_MAX_READ_CHUNK
        );
        return VESTARA_EWF_RC_ERR_INVALID_ARG;
    }

    /* Validate all segment paths are non-empty and deduplicate in O(n log n). */
    const char **sorted_paths = (const char **)malloc(segment_count * sizeof(*sorted_paths));
    char **mutable_paths = (char **)calloc(segment_count, sizeof(*mutable_paths));
    if (sorted_paths == NULL || mutable_paths == NULL) {
        free(sorted_paths);
        free(mutable_paths);
        set_err(err_buf, err_buf_size, "out of memory allocating segment path list");
        return VESTARA_EWF_RC_ERR_OOM;
    }

    int rc = VESTARA_EWF_RC_ERR_GENERIC;
    libewf_handle_t *handle = NULL;
    bool handle_open = false;
    uint8_t *read_buf = NULL;
    libewf_error_t *ewf_err = NULL;

    for (size_t i = 0U; i < segment_count; ++i) {
        if (segment_paths[i] == NULL || segment_paths[i][0] == '\0') {
            set_err(err_buf, err_buf_size, "segment_paths[%zu] is NULL or empty", i);
            rc = VESTARA_EWF_RC_ERR_INVALID_ARG;
            goto cleanup;
        }
        sorted_paths[i] = segment_paths[i];
        mutable_paths[i] = dup_cstr(segment_paths[i]);
        if (mutable_paths[i] == NULL) {
            set_err(err_buf, err_buf_size, "out of memory copying segment path");
            rc = VESTARA_EWF_RC_ERR_OOM;
            goto cleanup;
        }
    }

    qsort(sorted_paths, segment_count, sizeof(*sorted_paths), cmp_cstr_ptr);
    for (size_t i = 1U; i < segment_count; ++i) {
        if (strcmp(sorted_paths[i - 1U], sorted_paths[i]) == 0) {
            set_err(err_buf, err_buf_size, "duplicate segment path supplied: %s", sorted_paths[i]);
            rc = VESTARA_EWF_RC_ERR_INVALID_ARG;
            goto cleanup;
        }
    }

    errno = 0;
    if (libewf_handle_initialize(&handle, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_initialize failed", &ewf_err);
        rc = (saved_errno == ENOMEM) ? VESTARA_EWF_RC_ERR_OOM : VESTARA_EWF_RC_ERR_PARSER_INIT;
        goto cleanup;
    }
    errno = 0;
    if (
        libewf_handle_open(
            handle,
            mutable_paths,
            (int)segment_count,
            LIBEWF_OPEN_READ,
            &ewf_err
        ) != 1
    ) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_open(READ) failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }
    handle_open = true;

    size64_t media_size = 0U;
    size64_t max_seg = 0U;
    uint32_t bps = 0U;
    uint32_t spc = 0U;
    uint8_t fmt = 0U;
    int8_t comp_level = 0;
    uint8_t comp_flags = 0U;

    errno = 0;
    if (libewf_handle_get_media_size(handle, &media_size, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_media_size failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }
    errno = 0;
    if (libewf_handle_get_bytes_per_sector(handle, &bps, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_bytes_per_sector failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }
    errno = 0;
    if (libewf_handle_get_sectors_per_chunk(handle, &spc, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_sectors_per_chunk failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }
    errno = 0;
    if (libewf_handle_get_maximum_segment_size(handle, &max_seg, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_maximum_segment_size failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }
    errno = 0;
    if (libewf_handle_get_format(handle, &fmt, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_format failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }
    errno = 0;
    if (libewf_handle_get_compression_values(handle, &comp_level, &comp_flags, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_compression_values failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }

    out_meta->media_size = (uint64_t)media_size;
    out_meta->max_segment_bytes = (uint64_t)max_seg;
    out_meta->bytes_per_sector = bps;
    out_meta->sectors_per_chunk = spc;
    out_meta->ewf_format = (uint32_t)fmt;
    out_meta->compression_level = (int32_t)comp_level;
    out_meta->compression_flags = (uint32_t)comp_flags;

    errno = 0;
    int md5_rc = libewf_handle_get_md5_hash(handle, out_meta->md5_raw, sizeof(out_meta->md5_raw), &ewf_err);
    if (md5_rc == 1) {
        out_meta->has_md5 = 1U;
    } else if (md5_rc == 0) {
        out_meta->has_md5 = 0U;
        memset(out_meta->md5_raw, 0, sizeof(out_meta->md5_raw));
    } else {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_md5_hash failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }

    errno = 0;
    int sha1_rc = libewf_handle_get_sha1_hash(handle, out_meta->sha1_raw, sizeof(out_meta->sha1_raw), &ewf_err);
    if (sha1_rc == 1) {
        out_meta->has_sha1 = 1U;
    } else if (sha1_rc == 0) {
        out_meta->has_sha1 = 0U;
        memset(out_meta->sha1_raw, 0, sizeof(out_meta->sha1_raw));
    } else {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_get_sha1_hash failed", &ewf_err);
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }

    struct {
        const char *name;
        char *buf;
        size_t size;
    } optional_headers[] = {
        { "case_number", out_meta->case_number, sizeof(out_meta->case_number) },
        { "description", out_meta->description, sizeof(out_meta->description) },
        { "examiner_name", out_meta->examiner_name, sizeof(out_meta->examiner_name) },
        { "evidence_number", out_meta->evidence_number, sizeof(out_meta->evidence_number) },
        { "notes", out_meta->notes, sizeof(out_meta->notes) },
        { "acquiry_date", out_meta->acquiry_date, sizeof(out_meta->acquiry_date) },
        { "system_date", out_meta->system_date, sizeof(out_meta->system_date) },
        { "acquiry_operating_system", out_meta->acquiry_operating_system, sizeof(out_meta->acquiry_operating_system) },
        { "acquiry_software_version", out_meta->acquiry_software_version, sizeof(out_meta->acquiry_software_version) },
        { "model", out_meta->model, sizeof(out_meta->model) },
        { "serial_number", out_meta->serial_number, sizeof(out_meta->serial_number) },
    };
    for (size_t i = 0U; i < (sizeof(optional_headers) / sizeof(optional_headers[0])); ++i) {
        int hdr_rc = get_optional_header(
            handle,
            optional_headers[i].name,
            optional_headers[i].buf,
            optional_headers[i].size,
            err_buf,
            err_buf_size
        );
        if (hdr_rc != VESTARA_EWF_RC_OK) {
            rc = hdr_rc;
            goto cleanup;
        }
    }

    uint32_t num_errors = 0U;
    errno = 0;
    if (libewf_handle_get_number_of_acquiry_errors(handle, &num_errors, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(
            err_buf,
            err_buf_size,
            "libewf_handle_get_number_of_acquiry_errors failed",
            &ewf_err
        );
        rc = classify_libewf_errno(saved_errno);
        goto cleanup;
    }
    out_meta->error_range_count = num_errors;

    if (num_errors > 0U) {
        if (out_error_ranges == NULL) {
            set_err(err_buf, err_buf_size, "out_error_ranges must not be NULL when acquiry errors exist");
            rc = VESTARA_EWF_RC_ERR_INVALID_ARG;
            goto cleanup;
        }
        if ((size_t)num_errors > max_error_ranges_out) {
            set_err(
                err_buf,
                err_buf_size,
                "E01 contains %" PRIu32 " acquiry error ranges exceeding caller buffer capacity (%zu)",
                num_errors,
                max_error_ranges_out
            );
            rc = VESTARA_EWF_RC_ERR_CAPACITY;
            goto cleanup;
        }
        for (uint32_t i = 0U; i < num_errors; ++i) {
            uint64_t start_sec = 0ULL;
            uint64_t count_sec = 0ULL;
            errno = 0;
            if (libewf_handle_get_acquiry_error(handle, i, &start_sec, &count_sec, &ewf_err) != 1) {
                int saved_errno = errno;
                set_libewf_err(
                    err_buf,
                    err_buf_size,
                    "libewf_handle_get_acquiry_error failed",
                    &ewf_err
                );
                rc = classify_libewf_errno(saved_errno);
                goto cleanup;
            }
            out_error_ranges[i].start_sector = start_sec;
            out_error_ranges[i].sector_count = count_sec;
        }
        out_meta->error_ranges_copied = num_errors;
    }

    read_buf = (uint8_t *)malloc(read_chunk_bytes);
    if (read_buf == NULL) {
        set_err(err_buf, err_buf_size, "out of memory allocating read buffer");
        rc = VESTARA_EWF_RC_ERR_OOM;
        goto cleanup;
    }

    uint64_t total_read = 0ULL;
    vestara_libewf_read_ctx_t read_ctx = { .handle = handle };
    int loop_rc = stream_logical_read_loop(
        libewf_read_chunk_adapter,
        &read_ctx,
        read_buf,
        read_chunk_bytes,
        (uint64_t)media_size,
        chunk_cb,
        user_ctx,
        &total_read,
        err_buf,
        err_buf_size
    );
    if (loop_rc != VESTARA_EWF_RC_OK) {
        rc = loop_rc;
        goto cleanup;
    }
    out_meta->total_bytes_read = total_read;

    /* libewf_handle_close() returns 0 on success and -1 on error. */
    errno = 0;
    int close_rc = libewf_handle_close(handle, &ewf_err);
    handle_open = false;
    if (close_rc != 0) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_close(READ) failed", &ewf_err);
        rc = (saved_errno == ENOMEM) ? VESTARA_EWF_RC_ERR_OOM : VESTARA_EWF_RC_ERR_IO_OR_OS;
        goto cleanup;
    }
    errno = 0;
    if (libewf_handle_free(&handle, &ewf_err) != 1) {
        int saved_errno = errno;
        set_libewf_err(err_buf, err_buf_size, "libewf_handle_free(READ) failed", &ewf_err);
        rc = (saved_errno == ENOMEM) ? VESTARA_EWF_RC_ERR_OOM : VESTARA_EWF_RC_ERR_IO_OR_OS;
        goto cleanup;
    }

    rc = VESTARA_EWF_RC_OK;

cleanup:
    /* Preserve original failure rc unconditionally; cleanup errors must never overwrite rc. */
    if (read_buf != NULL) {
        free(read_buf);
    }
    if (handle != NULL) {
        if (handle_open) {
            (void)libewf_handle_close(handle, NULL);
        }
        (void)libewf_handle_free(&handle, NULL);
    }
    if (mutable_paths != NULL) {
        for (size_t i = 0U; i < segment_count; ++i) {
            free(mutable_paths[i]);
        }
        free(mutable_paths);
    }
    free(sorted_paths);
    return rc;
}
