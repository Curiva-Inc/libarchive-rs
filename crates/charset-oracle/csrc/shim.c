/* Thin C shim over the pinned libarchive archive_string.c (compiled unmodified
 * from the read-only oracle checkout). Test-side only. */
#include "archive_platform.h"
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <errno.h>
#include "archive_private.h"
#include "archive_string.h"

static char shim_last_error[512];

void archive_set_error(struct archive *a, int err, const char *fmt, ...)
{
	va_list ap;
	(void)a; (void)err;
	va_start(ap, fmt);
	vsnprintf(shim_last_error, sizeof(shim_last_error), fmt, ap);
	va_end(ap);
}

void __archive_errx(int retvalue, const char *msg)
{
	fprintf(stderr, "shim: __archive_errx(%d): %s\n", retvalue, msg);
	abort();
}

const char *shim_error(void) { return shim_last_error; }

struct archive *shim_new(const char *current_code)
{
	struct archive *a = calloc(1, sizeof(*a));
	if (a != NULL && current_code != NULL)
		a->current_code = strdup(current_code);
	shim_last_error[0] = 0;
	return a;
}

void shim_free(struct archive *a)
{
	archive_string_conversion_free(a);
	free(a);
}

struct archive_string_conv *shim_conv_from(struct archive *a, const char *cs, int best_effort)
{
	shim_last_error[0] = 0;
	return archive_string_conversion_from_charset(a, cs, best_effort);
}

struct archive_string_conv *shim_conv_to(struct archive *a, const char *cs, int best_effort)
{
	shim_last_error[0] = 0;
	return archive_string_conversion_to_charset(a, cs, best_effort);
}

void shim_set_opt(struct archive_string_conv *sc, int opt)
{
	archive_string_conversion_set_opt(sc, opt);
}

/* archive_strncat_l into a fresh string. Returns the C return value; *out is
 * malloc'ed and NUL-terminated (caller frees with shim_buf_free). */
int shim_strncat_l(struct archive_string_conv *sc, const void *p, size_t n,
    unsigned char **out, size_t *outlen)
{
	struct archive_string as;
	int r;
	memset(&as, 0, sizeof(as));
	/* The C code underflows `avail` (and then lets iconv write past the end of
	 * the buffer) when a '?' substitution lands exactly on a full buffer, e.g.
	 * for UTF-32 targets. Give the output generous room up front so the oracle
	 * stays defined; conversion results do not depend on the buffer size. */
	if (archive_string_ensure(&as, n * 16 + 64) == NULL)
		return -1;
	r = archive_strncat_l(&as, p, n, sc);
	*outlen = as.length;
	*out = malloc(as.length + 2);
	if (as.length > 0)
		memcpy(*out, as.s, as.length);
	(*out)[as.length] = 0;
	(*out)[as.length + 1] = 0;
	archive_string_free(&as);
	return r;
}

void shim_buf_free(void *p) { free(p); }
