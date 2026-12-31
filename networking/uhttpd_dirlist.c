/*
 * Copyright (c) 2007 Denys Vlasenko <vda.linux@googlemail.com>
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */

/* Directory listing generator for uhttpd. Not compiled separately:
 * uhttpd.c #includes this file.
 *
 * print_dirlist_and_exit() runs in a forked child of a worker
 * (see dirlist_start() there), with the output pipe as stdout:
 * a "mini-CGI", whose output the parent relays to the client exactly
 * like a CGI's stdout.
 *
 * This is a slightly modified httpd_indexcgi.c (a standalone CGI
 * version of the same listing):
 * - main() became print_dirlist_and_exit(dirfd, url): the directory
 *   fd and the canonicalized URL come straight from the parent,
 *   no REQUEST_URI parsing, no chdir dance;
 * - entries are stat'ed with fstatat(dirfd,...), not stat();
 * - the empty "additional headers" became "Content-Type:";
 * - libbb's full_write() is used.
 */

/* In order to avoid using malloc, we have to avoid opendir()
 * which in most implementations allocates its return value.
 * Thus, have to use Linux's getdents syscall directly.
 * It has an added benefit of a more efficient storage of filenames
 * (no pointers needed).
 */
struct linux_dirent64 {
	uint64_t       d_ino;
	uint64_t       d_off;
	unsigned short d_reclen;
	unsigned char  d_type;
	char           d_name[];
};

/* Appearance of the table is controlled by style sheet *ONLY*,
 * formatting code uses <TAG class=CLASS> to apply style
 * to elements. Edit stylesheet to your liking and recompile. */

#define STYLE_STR \
"<style>"                                              \
"table {"                                              \
  "width:100%;"                                        \
  "background-color:#fff5ee;"                          \
  "border-width:1px;" /* 1px 1px 1px 1px; */           \
  "border-spacing:2px;"                                \
  "border-style:solid;" /* solid solid solid solid; */ \
  "border-color:black;" /* black black black black; */ \
  "border-collapse:collapse"                           \
"}"                                                    \
"th {"                                                 \
  "border-width:1px;" /* 1px 1px 1px 1px; */           \
  "padding:1px;" /* 1px 1px 1px 1px; */                \
  "border-style:solid;" /* solid solid solid solid; */ \
  "border-color:black" /* black black black black; */  \
"}"                                                    \
"td {"                                                 \
             /* top right bottom left */               \
  "border-width:0 1px 0 1px;"                          \
  "padding:1px;" /* 1px 1px 1px 1px; */                \
  "border-style:solid;" /* solid solid solid solid; */ \
  "border-color:black;" /* black black black black; */ \
  "white-space:nowrap"                                 \
"}"                                                    \
"tr:nth-child(odd) { background-color:#ffffff }"       \
"tr.hdr { background-color:#eee5de }"                  \
"tr.foot { background-color:#eee5de }"                 \
"th.cnt { text-align:left }"                           \
"th.sz { text-align:right }"                           \
"th.dt { text-align:right }"                           \
"td.sz { text-align:right }"                           \
"td.dt { text-align:right }"                           \
"col.nm { width:98% }"                                 \
"col.sz { width:1% }"                                  \
"col.dt { width:1% }"                                  \
"</style>"                                             \

typedef struct linux_dirent64 dir_list_t;
/* reuse these fields for storing other values: */
#define D_MODE  d_reclen
#define D_SIZE  d_off
#define D_MTIME d_ino

static int compare_dl(dir_list_t **aa, dir_list_t **bb)
{
	dir_list_t *a = *aa;
	dir_list_t *b = *bb;

	/* ".." is 'less than' any other dir entry */
	if (strcmp(a->d_name, "..") == 0) {
		return -1;
	}
	if (strcmp(b->d_name, "..") == 0) {
		return 1;
	}
	if (S_ISDIR(a->D_MODE) != S_ISDIR(b->D_MODE)) {
		/* 1 if b is a dir (and thus a is 'after' b, a > b),
		 * else -1 (a < b) */
		return (S_ISDIR(b->D_MODE) != 0) ? 1 : -1;
	}
	return strcmp(a->d_name, b->d_name);
}

/* NB: formatters do not store terminating NUL! */

static char *fmt_str(char *dst, const char *src)
{
	unsigned len = strlen(src);
	dst = mempcpy(dst, src, len);
	return dst;
}

static char *fmt_url(char *dst, const char *name)
{
	while (*name) {
		unsigned c = (unsigned char)*name++;
		if ((c - '0') > 9 /* not a digit */
		 && ((c|0x20) - 'a') > ('z' - 'a') /* not A-Z or a-z */
		 && !strchr("._-+@", c)
		) {
			*dst++ = '%';
			*dst++ = "0123456789ABCDEF"[c >> 4];
			c = "0123456789ABCDEF"[c & 0xf];
		}
		*dst++ = c;
	}
	return dst;
}

static char *fmt_html(char *dst, const char *name)
{
	while (*name) {
		char c = *name++;
		if (c == '<')
			dst = fmt_str(dst, "&lt;");
		else if (c == '>')
			dst = fmt_str(dst, "&gt;");
		else if (c == '&') {
			dst = fmt_str(dst, "&amp;");
		} else {
			*dst++ = c;
			continue;
		}
	}
	return dst;
}

/* HEADROOM bytes are available after dst after this call */
static char *fmt_ull(char *dst, unsigned long long n)
{
	char buf[sizeof(n)*3 + 2];
	char *p;

	p = buf + sizeof(buf) - 1;
	*p = '\0';
	do {
		*--p = (n % 10) + '0';
		n /= 10;
	} while (n);
	dst = fmt_str(dst,  p);
	return dst;
}

static char *fmt_02u(char *dst, unsigned n)
{
	/* n %= 100; - not needed, callers don't pass big n */
	dst[0] = (n / 10) + '0';
	dst[1] = (n % 10) + '0';
	dst += 2;
	return dst;
}

static char *fmt_04u(char *dst, unsigned n)
{
	/* n %= 10000; - not needed, callers don't pass big n */
	dst = fmt_02u(dst, n / 100);
	dst = fmt_02u(dst, n % 100);
	return dst;
}

enum {
	/* Must be >= 64k (all Linux arches have pages <= 64k) */
	BUFFER_SIZE = 8 * 1024*1024,
//one dirent is typically <= 100 bytes, 1M is enough for ~10k files
//FIXME: change code to *iterate* getdents64 if need to support giant file lists
};

/* Runs in a forked child of a worker, never returns */
static void NORETURN print_dirlist_and_exit(int dirfd, const char *location)
{
	char *buffer, *dst;
	dir_list_t **dir_list;
	dir_list_t *cdir;
	int dir_list_count;
	unsigned count_dirs;
	unsigned count_files;
	unsigned long long size_total;
	long nread, byte_pos;

	/* Allocate 3 BUFFER_SIZE regions, with holes between them:
	 * 1: *dir_list_t[] array
	 * 2: sequence of dir_list_t's as read by getdents (not an array - variable length items)
	 * 3: output char buffer
	 * Importantly, the mmap size is large, but mmap is NOT physically preallocated.
	 * This way, we'll use only three pages of data if there are not that many files
	 * (the rest of mapped regions will be left unmapped, since it is not accessed).
	 */
	buffer = mmap(NULL, 5*BUFFER_SIZE, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	if (buffer == MAP_FAILED)
		_exit(1);

	dir_list = (void*)buffer;
	munmap(buffer + BUFFER_SIZE, BUFFER_SIZE);

	buffer += 2*BUFFER_SIZE;
	munmap(buffer + BUFFER_SIZE, BUFFER_SIZE);

	nread = syscall(SYS_getdents64, dirfd, buffer, BUFFER_SIZE);
	if (nread <= 0)
		_exit(1);
//FIXME: we simply won't see any files which did not fit into BUFFER_SIZE

	dir_list_count = 0;
	byte_pos = 0;
	while (byte_pos < nread) {
		struct linux_dirent64 *dp;
		struct stat sb;

		dp = (struct linux_dirent64 *) (buffer + byte_pos);
		byte_pos += dp->d_reclen; /* NB: using this before overwriting it with mode! */

		if (dp->d_name[0] == '.' && !dp->d_name[1])
			continue;
		if (fstatat(dirfd, dp->d_name, &sb, 0) != 0)
			continue;

		dp->d_off    = sb.st_size;
		dp->d_reclen = sb.st_mode;
		dp->d_ino    = sb.st_mtime;
		dir_list[dir_list_count] = dp;
		dir_list_count++;
	}
	//close(dirfd);
	qsort(dir_list, dir_list_count, sizeof(dir_list[0]), (void*)compare_dl);

	buffer += 2*BUFFER_SIZE;
	dst = buffer;

	dst = fmt_str(dst,
		"Content-Type: text/html\r\n"
		"\r\n" /* Mandatory empty line after headers */
		"<html><head><title>Index of ");
	/* Guard against directories with &, > etc */
	dst = fmt_html(dst, location);
	dst = fmt_str(dst,
		"</title>\n"
		STYLE_STR
		"</head>" "\n"
		"<body>" "\n"
		"<h1>Index of ");
	dst = fmt_html(dst, location);
	dst = fmt_str(dst,
		"</h1>" "\n"
		"<table>" "\n"
		"<col class=nm><col class=sz><col class=dt>" "\n"
		"<tr class=hdr><th class=cnt>Name<th class=sz>Size<th class=dt>Last modified" "\n");

	count_dirs = 0;
	count_files = 0;
	size_total = 0;
	while (--dir_list_count >= 0) {
		struct tm *ptm;
		time_t tt;

		cdir = *dir_list++;
		if (S_ISDIR(cdir->D_MODE)) {
			count_dirs++;
		} else if (S_ISREG(cdir->D_MODE)) {
			count_files++;
			size_total += cdir->D_SIZE;
		} else
			continue;

		dst = fmt_str(dst, "<tr><td class=nm><a href='");
		dst = fmt_url(dst, cdir->d_name); /* %20 etc */
		if (S_ISDIR(cdir->D_MODE))
			*dst++ = '/';
		dst = fmt_str(dst, "'>");
		dst = fmt_html(dst, cdir->d_name); /* &lt; etc */
		if (S_ISDIR(cdir->D_MODE))
			*dst++ = '/';
		dst = fmt_str(dst, "</a><td class=sz>");
		if (S_ISREG(cdir->D_MODE))
			dst = fmt_ull(dst, cdir->D_SIZE);
		dst = fmt_str(dst, "<td class=dt>");
		if (sizeof(cdir->D_MTIME) == sizeof(tt))
			ptm = gmtime((time_t*)&cdir->D_MTIME);
		else {
			tt = cdir->D_MTIME;
			ptm = gmtime(&tt);
		}
		/* No date if gmtime() fails, or the year has more than 4 digits */
		if (ptm && (unsigned)ptm->tm_year + 1900 <= 9999) {
			dst = fmt_04u(dst, 1900 + ptm->tm_year); *dst++ = '-';
			dst = fmt_02u(dst, ptm->tm_mon + 1); *dst++ = '-';
			dst = fmt_02u(dst, ptm->tm_mday); *dst++ = ' ';
			dst = fmt_02u(dst, ptm->tm_hour); *dst++ = ':';
			dst = fmt_02u(dst, ptm->tm_min); *dst++ = ':';
			dst = fmt_02u(dst, ptm->tm_sec);
		}
		*dst++ = '\n';

		/* Flush after every 256 files (typically around 50k of output) */
		if ((dir_list_count & 0xff) == 0) {
			full_write(STDOUT_FILENO, buffer, dst - buffer);
			dst = buffer;
		}
	}

	dst = fmt_str(dst, "<tr class=foot><th class=cnt>Files: ");
	dst = fmt_ull(dst, count_files);
	/* count_dirs - 1: we don't want to count ".." */
	dst = fmt_str(dst, ", directories: ");
	dst = fmt_ull(dst, count_dirs - 1);
	dst = fmt_str(dst, "<th class=sz>");
	dst = fmt_ull(dst, size_total);
	dst = fmt_str(dst, "<th class=dt>\n");
	/* "</table></body></html>" - why bother? */

	full_write(STDOUT_FILENO, buffer, dst - buffer);

	_exit(0);
}
