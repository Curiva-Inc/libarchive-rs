/* Test-side glue: C entry points used by the Rust differential tests. */
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>
#include <wchar.h>

#include "archive_platform.h"
#include "archive_ppmd7_private.h"
#include "archive_ppmd8_private.h"
#include "archive_cmdline_private.h"
#include "archive_rb.h"
#include "archive_endian.h"
#include "archive_crc32.h"
#include "archive_string.h"

/* archive_cmdline.c needs two archive_string.c functions; archive_string.c
 * itself drags in the whole conversion layer, so provide them here. */
struct archive_string *
archive_strappend_char(struct archive_string *as, char c)
{
	if (as->length + 2 > as->buffer_length) {
		size_t n = as->buffer_length ? as->buffer_length * 2 : 32;
		as->s = realloc(as->s, n);
		as->buffer_length = n;
	}
	as->s[as->length++] = c;
	as->s[as->length] = 0;
	return as;
}

void
archive_string_free(struct archive_string *as)
{
	free(as->s);
	as->s = NULL; as->length = 0; as->buffer_length = 0;
}

/* ---- environment ---- */
void shim_set_tz(const char *tz)
{
	if (tz == NULL)
		unsetenv("TZ");
	else
		setenv("TZ", tz, 1);
	tzset();
}

time_t shim_mktime_utcfields(int y, int mo, int d, int h, int mi, int s, int *isdst)
{
	struct tm t;
	memset(&t, 0, sizeof(t));
	t.tm_year = y; t.tm_mon = mo; t.tm_mday = d;
	t.tm_hour = h; t.tm_min = mi; t.tm_sec = s;
	t.tm_isdst = -1;
	time_t r = mktime(&t);
	*isdst = t.tm_isdst;
	return r;
}

/* ---- trap SIGFPE/SIGSEGV/SIGALRM so corrupt-stream tests survive C crashes ---- */
static __thread sigjmp_buf trap_env;
static __thread volatile int trap_armed;
static void trap_handler(int sig)
{
	if (trap_armed)
		siglongjmp(trap_env, sig);
	signal(sig, SIG_DFL);
	raise(sig);
}
static void trap_install(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = trap_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_NODEFER;
	sigaction(SIGFPE, &sa, NULL);
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGALRM, &sa, NULL);
}

/* ---- getdate ---- */
time_t archive_parse_date(time_t now, const char *p);
/* Returns 0 and stores the result, or -SIG if the C code crashed (it
 * dereferences NULL from localtime_r for out-of-range years). */
int shim_get_date(int64_t now, const char *s, int64_t *out)
{
	int sig;
	trap_install();
	trap_armed = 1;
	if ((sig = sigsetjmp(trap_env, 1)) != 0) {
		trap_armed = 0;
		return -sig;
	}
	*out = archive_parse_date(now, s);
	trap_armed = 0;
	return 0;
}

/* ---- byte streams ---- */
typedef struct { IByteIn in; const uint8_t *buf; size_t len, pos; } MemIn;
typedef struct { IByteOut out; uint8_t *buf; size_t cap, len; } MemOut;
static Byte mem_read(void *p)
{
	MemIn *m = (MemIn *)p;
	return m->pos < m->len ? m->buf[m->pos++] : 0;
}
static void mem_write(void *p, Byte b)
{
	MemOut *m = (MemOut *)p;
	if (m->len < m->cap)
		m->buf[m->len] = b;
	m->len++;
}

/* ---- PPMd7 ---- */
/* Returns 0 on success, 1 if allocation failed. */
int shim_ppmd7_encode(const uint8_t *in, size_t n, uint32_t mem, unsigned order, int end_mark,
    uint8_t *out, size_t outcap, size_t *outlen)
{
	const IPpmd7 *f = &__archive_ppmd7_functions;
	CPpmd7 p;
	CPpmd7z_RangeEnc rc;
	MemOut mo;
	size_t i;
	mo.out.a = NULL; mo.out.Write = mem_write; mo.buf = out; mo.cap = outcap; mo.len = 0;
	memset(&p, 0, sizeof(p));
	f->Ppmd7_Construct(&p);
	if (!f->Ppmd7_Alloc(&p, mem))
		return 1;
	f->Ppmd7_Init(&p, order);
	rc.Stream = &mo.out;
	f->Ppmd7z_RangeEnc_Init(&rc);
	for (i = 0; i < n; i++)
		f->Ppmd7_EncodeSymbol(&p, &rc, in[i]);
	if (end_mark)
		f->Ppmd7_EncodeSymbol(&p, &rc, -1);
	f->Ppmd7z_RangeEnc_FlushData(&rc);
	f->Ppmd7_Free(&p);
	*outlen = mo.len;
	return 0;
}

/* mode: 0 = 7z, 1 = RAR.  Returns 0 ok, 1 alloc failure, -SIG on a trap.
 * *init_ok = result of the range decoder init; symbols (or -1/-2) go to out. */
int shim_ppmd7_decode(int rar, const uint8_t *in, size_t inlen, uint32_t mem, unsigned order,
    int32_t *out, size_t maxsyms, size_t *nsyms, int *init_ok, int *finished_ok)
{
	const IPpmd7 *f = &__archive_ppmd7_functions;
	CPpmd7 p;
	CPpmd7z_RangeDec rc;
	MemIn mi;
	size_t n = 0;
	int sig;
	mi.in.a = NULL; mi.in.Read = mem_read; mi.buf = in; mi.len = inlen; mi.pos = 0;
	memset(&p, 0, sizeof(p));
	memset(&rc, 0, sizeof(rc));
	f->Ppmd7_Construct(&p);
	if (!f->Ppmd7_Alloc(&p, mem))
		return 1;
	f->Ppmd7_Init(&p, order);
	rc.Stream = &mi.in;
	if (rar) {
		f->PpmdRAR_RangeDec_CreateVTable(&rc);
		*init_ok = f->PpmdRAR_RangeDec_Init(&rc);
	} else {
		f->Ppmd7z_RangeDec_CreateVTable(&rc);
		*init_ok = f->Ppmd7z_RangeDec_Init(&rc);
	}
	*nsyms = 0;
	*finished_ok = 0;
	trap_install();
	trap_armed = 1;
	if ((sig = sigsetjmp(trap_env, 1)) != 0) {
		trap_armed = 0;
		alarm(0);
		*nsyms = n;
		f->Ppmd7_Free(&p);
		return -sig;
	}
	alarm(5);
	if (*init_ok) {
		while (n < maxsyms) {
			int s = f->Ppmd7_DecodeSymbol(&p, &rc.p);
			out[n++] = s;
			*nsyms = n;
			if (s < 0)
				break;
		}
	}
	alarm(0);
	trap_armed = 0;
	*nsyms = n;
	*finished_ok = Ppmd7z_RangeDec_IsFinishedOK(&rc);
	f->Ppmd7_Free(&p);
	return 0;
}

/* ---- PPMd8 ---- */
int shim_ppmd8_decode(const uint8_t *in, size_t inlen, uint32_t mem, unsigned order, unsigned restore,
    int32_t *out, size_t maxsyms, size_t *nsyms, int *init_ok, int *finished_ok)
{
	const IPpmd8 *f = &__archive_ppmd8_functions;
	CPpmd8 p;
	MemIn mi;
	size_t n = 0;
	int sig;
	mi.in.a = NULL; mi.in.Read = mem_read; mi.buf = in; mi.len = inlen; mi.pos = 0;
	memset(&p, 0, sizeof(p));
	f->Ppmd8_Construct(&p);
	if (!f->Ppmd8_Alloc(&p, mem))
		return 1;
	f->Ppmd8_Init(&p, order, restore);
	p.Stream.In = &mi.in;
	*init_ok = f->Ppmd8_RangeDec_Init(&p);
	*nsyms = 0;
	*finished_ok = 0;
	trap_install();
	trap_armed = 1;
	if ((sig = sigsetjmp(trap_env, 1)) != 0) {
		trap_armed = 0;
		alarm(0);
		*nsyms = n;
		f->Ppmd8_Free(&p);
		return -sig;
	}
	alarm(5);
	if (*init_ok) {
		while (n < maxsyms) {
			int s = f->Ppmd8_DecodeSymbol(&p);
			out[n++] = s;
			*nsyms = n;
			if (s < 0)
				break;
		}
	}
	alarm(0);
	trap_armed = 0;
	*nsyms = n;
	*finished_ok = Ppmd8_RangeDec_IsFinishedOK(&p);
	f->Ppmd8_Free(&p);
	return 0;
}

/* ---- cmdline ---- */
/* Writes path, then each argv entry, NUL-separated into buf.  Returns the
 * archive status through *rc and the number of strings written (path
 * included) as the return value. */
int shim_cmdline(const char *cmd, int *rc, char *buf, size_t cap)
{
	struct archive_cmdline *d = __archive_cmdline_allocate();
	size_t used = 0;
	int count = 0, i;
	*rc = __archive_cmdline_parse(d, cmd);
	if (d->path != NULL) {
		size_t l = strlen(d->path) + 1;
		if (used + l <= cap) { memcpy(buf + used, d->path, l); used += l; }
		count++;
	}
	for (i = 0; i < d->argc; i++) {
		size_t l = strlen(d->argv[i]) + 1;
		if (used + l <= cap) { memcpy(buf + used, d->argv[i], l); used += l; }
		count++;
	}
	__archive_cmdline_free(d);
	return count;
}

/* ---- rb tree ---- */
struct shim_node { struct archive_rb_node rb; int key; };
static signed int shim_cmp_nodes(const struct archive_rb_node *a, const struct archive_rb_node *b)
{
	int x = ((const struct shim_node *)a)->key, y = ((const struct shim_node *)b)->key;
	return x < y ? 1 : (x > y ? -1 : 0);
}
static signed int shim_cmp_key(const struct archive_rb_node *a, const void *k)
{
	int x = ((const struct shim_node *)a)->key, y = *(const int *)k;
	return x < y ? 1 : (x > y ? -1 : 0);
}
static const struct archive_rb_tree_ops shim_ops = { shim_cmp_nodes, shim_cmp_key };
static struct archive_rb_tree shim_tree;

void shim_rb_init(void) { __archive_rb_tree_init(&shim_tree, &shim_ops); }
int shim_rb_insert(int key)
{
	struct shim_node *n = calloc(1, sizeof(*n));
	n->key = key;
	if (!__archive_rb_tree_insert_node(&shim_tree, &n->rb)) {
		free(n);
		return 0;
	}
	return 1;
}
int shim_rb_remove(int key)
{
	struct archive_rb_node *n = __archive_rb_tree_find_node(&shim_tree, &key);
	if (!n)
		return 0;
	__archive_rb_tree_remove_node(&shim_tree, n);
	free(n);
	return 1;
}
/* mode 0 = find, 1 = geq, 2 = leq.  Returns 1 and the key if found. */
int shim_rb_find(int mode, int key, int *out)
{
	struct archive_rb_node *n;
	if (mode == 0) n = __archive_rb_tree_find_node(&shim_tree, &key);
	else if (mode == 1) n = __archive_rb_tree_find_node_geq(&shim_tree, &key);
	else n = __archive_rb_tree_find_node_leq(&shim_tree, &key);
	if (!n) return 0;
	*out = ((struct shim_node *)n)->key;
	return 1;
}
/* In-order keys (reverse if rev). Returns the count. */
int shim_rb_keys(int rev, int *out, int cap)
{
	struct archive_rb_node *n;
	int c = 0;
	if (!rev) {
		ARCHIVE_RB_TREE_FOREACH(n, &shim_tree) { if (c < cap) out[c] = ((struct shim_node *)n)->key; c++; }
	} else {
		ARCHIVE_RB_TREE_FOREACH_REVERSE(n, &shim_tree) { if (c < cap) out[c] = ((struct shim_node *)n)->key; c++; }
	}
	return c;
}
/* Neighbour of key in direction dir (0 = prev, 1 = next). */
int shim_rb_neighbour(int key, int dir, int *out)
{
	struct archive_rb_node *n = __archive_rb_tree_find_node(&shim_tree, &key);
	if (!n) return 0;
	n = __archive_rb_tree_iterate(&shim_tree, n, dir);
	if (!n) return 0;
	*out = ((struct shim_node *)n)->key;
	return 1;
}
/* Pre-order dump of the tree shape: depth, red flag, key. */
static int dump_rec(struct archive_rb_node *n, int depth, int *out, int cap, int c)
{
	if (!n) return c;
	if (c + 3 <= cap) {
		out[c] = depth;
		out[c + 1] = (int)((n->rb_info & 1) != 0);
		out[c + 2] = ((struct shim_node *)n)->key;
	}
	c += 3;
	c = dump_rec(n->rb_nodes[0], depth + 1, out, cap, c);
	c = dump_rec(n->rb_nodes[1], depth + 1, out, cap, c);
	return c;
}
int shim_rb_dump(int *out, int cap) { return dump_rec(shim_tree.rbt_root, 0, out, cap, 0); }
void shim_rb_clear(void)
{
	struct archive_rb_node *n, *t;
	ARCHIVE_RB_TREE_FOREACH_SAFE(n, &shim_tree, t) {
		__archive_rb_tree_remove_node(&shim_tree, n);
		free(n);
	}
}

/* ---- endian / crc32 (static inline in the headers) ---- */
uint16_t shim_be16dec(const uint8_t *p) { return archive_be16dec(p); }
uint32_t shim_be32dec(const uint8_t *p) { return archive_be32dec(p); }
uint64_t shim_be64dec(const uint8_t *p) { return archive_be64dec(p); }
uint16_t shim_le16dec(const uint8_t *p) { return archive_le16dec(p); }
uint32_t shim_le32dec(const uint8_t *p) { return archive_le32dec(p); }
uint64_t shim_le64dec(const uint8_t *p) { return archive_le64dec(p); }
void shim_be16enc(uint8_t *p, uint16_t v) { archive_be16enc(p, v); }
void shim_be32enc(uint8_t *p, uint32_t v) { archive_be32enc(p, v); }
void shim_be64enc(uint8_t *p, uint64_t v) { archive_be64enc(p, v); }
void shim_le16enc(uint8_t *p, uint16_t v) { archive_le16enc(p, v); }
void shim_le32enc(uint8_t *p, uint32_t v) { archive_le32enc(p, v); }
void shim_le64enc(uint8_t *p, uint64_t v) { archive_le64enc(p, v); }
unsigned long shim_intree_crc32(unsigned long crc, const void *p, size_t len) { return crc32(crc, p, len); }

/* ---- libc time reference ---- */
/* f: sec, min, hour, mday, mon, year, wday, yday, isdst (in/out), gmtoff (out). */
int shim_mktime_full(int *f, int64_t *gmtoff, int64_t *result)
{
	struct tm t;
	memset(&t, 0, sizeof(t));
	t.tm_sec = f[0]; t.tm_min = f[1]; t.tm_hour = f[2];
	t.tm_mday = f[3]; t.tm_mon = f[4]; t.tm_year = f[5];
	t.tm_isdst = f[8];
	*result = (int64_t)mktime(&t);
	f[0] = t.tm_sec; f[1] = t.tm_min; f[2] = t.tm_hour;
	f[3] = t.tm_mday; f[4] = t.tm_mon; f[5] = t.tm_year;
	f[6] = t.tm_wday; f[7] = t.tm_yday; f[8] = t.tm_isdst;
	*gmtoff = t.tm_gmtoff;
	return 1;
}

int shim_localtime(int64_t tt, int *f, int64_t *gmtoff)
{
	struct tm t;
	time_t x = (time_t)tt;
	memset(&t, 0, sizeof(t));
	if (localtime_r(&x, &t) == NULL)
		return 0;
	f[0] = t.tm_sec; f[1] = t.tm_min; f[2] = t.tm_hour;
	f[3] = t.tm_mday; f[4] = t.tm_mon; f[5] = t.tm_year;
	f[6] = t.tm_wday; f[7] = t.tm_yday; f[8] = t.tm_isdst;
	*gmtoff = t.tm_gmtoff;
	return 1;
}

int shim_gmtime(int64_t tt, int *f)
{
	struct tm t;
	time_t x = (time_t)tt;
	memset(&t, 0, sizeof(t));
	if (gmtime_r(&x, &t) == NULL)
		return 0;
	f[0] = t.tm_sec; f[1] = t.tm_min; f[2] = t.tm_hour;
	f[3] = t.tm_mday; f[4] = t.tm_mon; f[5] = t.tm_year;
	f[6] = t.tm_wday; f[7] = t.tm_yday; f[8] = t.tm_isdst;
	return 1;
}
