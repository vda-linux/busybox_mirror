/* vi: set sw=4 ts=4: */
/*
 * uhttpd implementation for busybox
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config UHTTPD
//config:	bool "uhttpd (?? kb)"
//config:	default y
//config:	help
//config:	HTTP server.

//applet:IF_UHTTPD(APPLET(uhttpd, BB_DIR_USR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_UHTTPD) += uhttpd.o

//OpenWRT's options:
//>+  -f              Do not fork to background
//>   -c file         Configuration file, default is '/etc/httpd.conf'
//>+  -p [addr:]port  Bind to specified address and port, multiple allowed
//    -s [addr:]port  Like -p but provide HTTPS on this port
//    -C file         ASN.1 server certificate file
//    -K file         ASN.1 server private key file
//    -P ciphers      Colon separated list of allowed TLS ciphers
//    -q              Redirect all HTTP requests to HTTPS
//>+  -h directory    Specify the document root, default is '.'
//    -E string       Use given virtual URL as 404 error handler
//    -b string       Use given charset for directory listings, default to UTF-8
//+   -I string       Use given filename as index for directories, multiple allowed
//    -S              Do not follow symbolic links outside of the docroot
//    -D              Do not allow directory listings, send 403 instead
//    -R              Enable RFC1918 filter
//    -n count        Maximum allowed number of concurrent script requests
//+   -N count        Maximum allowed number of concurrent connections
//    -l string       URL prefix for Lua handler
//    -L file         Path to Lua handler script, -l and -L may be repeated in pairs
//    -o string       URL prefix for ucode handler
//    -O file         Path to ucode handler script, -o and -O may be repeated in pairs
//    -u string       URL prefix for UBUS via JSON-RPC handler
//    -U file         Override ubus socket path
//    -a              Do not authenticate JSON-RPC requests against UBUS session api
//    -X          Enable CORS HTTP headers on JSON-RPC api
//    -e          Events subscription reconnection time (retry value)
//    -x string       URL prefix for CGI handler, default is '/cgi-bin'
//    -y alias[=path]     URL alias handle
//    -i .ext=path    Use interpreter at path for files with the given extension
//    -t seconds      CGI, Lua and UBUS script timeout in seconds, default is 60
//+   -T seconds      Network timeout in seconds, default is 30
//+   -k seconds      HTTP keepalive timeout
//+   -A seconds      TCP keepalive timeout, default is unset
//>   -d string       URL decode given string
//>   -r string       Specify basic auth realm
//>   -m string       MD5 crypt given string
//
//">": busybox httpd compatible, "+": implemented in our clone

//usage:#define uhttpd_trivial_usage
//usage:       "[-fv[v]] [-p [IP:]PORT]... [-h HOME] [-I INDEX]... [-N MAX] [-T SEC] [-k SEC] [-A SEC]"
//usage:	IF_LONG_OPTS(" [--workers N]")
//usage:#define uhttpd_full_usage "\n\n"
//usage:       "Listen for incoming HTTP requests\n"
//usage:     "\n	-f		Run in foreground"
//usage:     "\n	-v[v]		Verbose"
//usage:     "\n	-p [IP:]PORT	Bind to IP:PORT (default 80)"
//usage:     "\n	-h HOME		Home directory (default .)"
//usage:     "\n	-I INDEX	Index file for directories (default index.html)"
//usage:     "\n	-N MAX		Max connections (default: as many as fd limit allows)"
//usage:     "\n	-T SEC		Network timeout (default 30)"
//usage:     "\n	-k SEC		Timeout between requests (default 20, 0: close after response)"
//usage:     "\n	-A SEC		TCP keepalive probe interval (default: off)"
//usage:	IF_LONG_OPTS(
//usage:     "\n	--workers N	Worker processes (default: number of CPUs)"
//usage:	)

/* Event loop (libbb/ioloop.c).
 * Only "GET/HEAD <url> HTTP/1.x", only static files under HOME.
 * HTTP/1.1 persistent connections and pipelining; HTTP/1.0 always closes.
 * Body is sent with sendfile().
 *
 * Robustness
 *
 * Even though the design is geared towards simplicity, it is meant to
 * survive in a mildly adversarial environment:
 * - no request bodies are read: requests that have one
 *   (Content-Length/Transfer-Encoding) get the response and then the
 *   connection is closed, so the body is never parsed as a request;
 * - URL path is canonicalized ("//", "/./", "/../" resolved, also when
 *   encoded as "%2e"). ".." above the root, encoded "/" and control chars
 *   ("%2F", "%00".."%1F", "%7F") are rejected;
 * - files are opened with O_NONBLOCK (opening a FIFO does not block us),
 *   only regular files are served;
 * - every connection has an idle timeout, aborted with RST on expiry
 *   (unless it is an idle conn);
 * - TCP_USER_TIMEOUT (= -T): the kernel gives up on unacknowledged data
 *   (also of closed, orphan sockets) instead of retrying for ~15 minutes;
 * - TCP_NOTSENT_LOWAT: a slow or non-reading client can't make
 *   the kernel queue megabytes of unsent response data;
 * - connection limit (-N, also running out of fds): instead of refusing
 *   newcomers, evict idle conns, then conns slow at sending headers,
 *   then downloads slower than a minimum rate;
 * - absolute limits (e.g. on total header time) are not needed: an attack
 *   which doesn't exhaust the limit does not prevent serving others;
 * - accept() failing with ENFILE etc does not cause a busy loop.
 *
 * TODO (in rough order): CGI, TLS.
 */
#include "libbb.h"
#include <netinet/tcp.h>
#include <linux/sockios.h> /* SIOCOUTQ */
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <syslog.h>

#define DEBUG 0

#if DEBUG
# define dbg(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg(...) ((void)0)
#endif

enum {
	/* Max size of request line + headers */
	REQ_BUFSIZE = 8 * 1024,
	/* Response headers we generate. Longest: 206 with Content-Type,
	 * Last-Modified, ETag, Content-Range, "Connection: close" (~340 bytes) */
	HDR_BUFSIZE = 384,
	/* "Sun, 06 Nov 1994 08:49:37 GMT" + NUL */
	HTTP_DATE_BUFSIZE = 30,
	/* After accept() failed with ENFILE etc, don't retry for this long */
	ACCEPT_BACKOFF_MS = 100,
	/* Connection limit reached and no victim to evict: retry this often
	 * (a conn still sending headers may become old enough to evict) */
	ACCEPT_FULL_RETRY_MS = 1000,
	/* Conn still sending headers is evictable if it's been doing it this long
	 * (legitimate clients send headers in one go, in ~one round trip) */
	EVICT_HDRS_MIN_AGE_MS = 2 * 1000,
	/* Download is evictable if it is older than this, and its average rate
	 * is below EVICT_MIN_RATE */
	EVICT_SEND_MIN_AGE_SEC = 10,
	EVICT_MIN_RATE = 1024, /* bytes/s */

	DEFAULT_MAX_CONNS_PER_WORKER = 4 * 1024,
	// ^^^ runtime check usually lowers the above to ~330 (if "ulimit -n 1024")
	// try insanity like "uhttpd -fvv -N999999999" or "uhttpd -fvv --workers 99999"
	// to see how these limits prevent disasters:
	SANITY_LIMIT_CONNS   = 0x40000, // 262144
	SANITY_LIMIT_WORKERS = 0x10000, // 65536
};

enum {
	ST_OK,
	ST_PARTIAL_CONTENT,
	ST_MOVED_PERMANENTLY,
	ST_NOT_MODIFIED,
	ST_BAD_REQUEST,
	ST_FORBIDDEN,
	ST_NOT_FOUND,
	ST_RANGE_NOT_SATISFIABLE,
	ST_HDRS_TOO_LARGE,
	ST_NOT_IMPLEMENTED,
	ST_VERSION_NOT_SUPPORTED,
};
static const uint16_t status_code[] ALIGN2 = {
	200,
	206,
	301,
	304,
	400,
	403,
	404,
	416,
	431,
	501,
	505,
};
static const char status_text[] ALIGN1 =
	"OK" "\0"
	"Partial Content" "\0"
	"Moved Permanently" "\0"
	"Not Modified" "\0"
	"Bad Request" "\0"
	"Forbidden" "\0"
	"Not Found" "\0"
	"Range Not Satisfiable" "\0"
	"Request Header Fields Too Large" "\0"
	"Not Implemented" "\0"
	"HTTP Version Not Supported" "\0"
;

struct globals {
	ioloop_state_t io;
	int verbose;            /* must be int (used by getopt32) */
	/* -T: idle timeout, no progress in either direction for this long */
	unsigned timeout_us;
	/* -k: idle conn, waiting for the next request (0: close after response) */
	unsigned idle_us;
	/* -I: index file names to try for directories, in this order */
	llist_t *index_files;
	/* -N: this worker's share of the connection limit */
	unsigned max_conns;
	unsigned nconns;
	smallint accepting_paused; /* full, not polling listening sockets */
	struct accept_conn *accept_conns; /* listening sockets */
} FIX_ALIASING;
#define G (*OFFSET_PTR_TO_GLOBALS)
#define INIT_G() do { \
	SET_OFFSET_PTR_TO_GLOBALS(xzalloc(sizeof(G))); \
} while (0)

#define STRNCASECMP(a, str) strncasecmp((a), (str), sizeof(str)-1)

enum {
	f_opt_foreground,
	h_opt_home_httpd,
	p_opt_port      ,
	v_opt_verbose   ,
	OPT_FOREGROUND  = 1 << f_opt_foreground,
	OPT_HOME_HTTPD  = 1 << h_opt_home_httpd,
	OPT_PORT        = 1 << p_opt_port,
	OPT_VERBOSE     = 1 << v_opt_verbose,
};

/*
 * Client connection
 */
enum {
	CS_READ_REQ,    /* reading request line + headers */
	CS_SEND_HDRS,   /* sending obuf[] */
	CS_SEND_FILE,   /* sendfile() from the file */
};

/* Two flows:
 * REQ:  f12.read_fd = socket (f12.write_fd = -1: requests go to our parser)
 * RESP: f21.write_fd = socket, f21.read_fd = file being sent, or -1
 *       (it's never polled: regular files can't be, it's sendfile()'s source.
 *       Future CGI relay: f12.write_fd = CGI's stdin, f21.read_fd = CGI's stdout)
 * The conn owns the fds: ioloop_flow_drop_read_fd(c, RESP) closes the file,
 * conn_close_fds_remove_and_free() closes everything.
 * One timer (REQ flow's): idle timeout, re-armed on progress in either direction.
 */
enum {
	REQ  = IOLOOP_FLOW12,
	RESP = IOLOOP_FLOW21,
};
typedef struct http_conn {
	STRUCT_CONNECTION
	smallint state;
	smallint persistent;     /* conn continues after this response */
	smallint linger;        /* we stopped reading early: drain input before close */
	smallint evicted;       /* chosen as eviction victim, closes on its timer */
	unsigned request_start_us; /* when the first bytes of current request arrived */
	unsigned response_start_sec; /* (sec: slow downloads can take hours) */
	off_t response_sent;    /* bytes of current response written to socket */
	off_t file_ofs;
	off_t file_end;
	unsigned rdlen;         /* bytes in rdbuf[] */
	unsigned olen, osent;   /* response headers in obuf[] */
	char obuf[HDR_BUFSIZE];
	char rdbuf[REQ_BUFSIZE];
} http_conn_t;

/* Progress was made: restart idle timer */
static void refresh_deadline(http_conn_t *c)
{
	ioloop_set_timer(c, REQ, G.timeout_us);
}

static void resume_accepting(void);

/* Frees c */
static void close_conn(http_conn_t *c, int abort)
{
	if (abort) {
		/* Send RST, discard unsent data. Plain close() would send FIN
		 * and the kernel would keep trying to send buffered data
		 * (orphaned socket), still pinning memory.
		 */
		static const struct linger l = { .l_onoff = 1, .l_linger = 0 };
		setsockopt(c->f12.read_fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
	}
	dbg("close fd:%d abort:%d", c->f12.read_fd, abort);
	conn_close_fds_remove_and_free((connection_t*)c); /* closes socket and file */
	G.nconns--;
	if (G.accepting_paused) /* we were full: not anymore, accept again */
		resume_accepting();
}

static const char *get_mime_type(const char *path)
{
	static const char ext_mime[] ALIGN1 =
		"html" "\0" "text/html" "\0"
		"htm"  "\0" "text/html" "\0"
		"txt"  "\0" "text/plain" "\0"
		"css"  "\0" "text/css" "\0"
		"js"   "\0" "text/javascript" "\0"
		"json" "\0" "application/json" "\0"
		"png"  "\0" "image/png" "\0"
		"gif"  "\0" "image/gif" "\0"
		"jpg"  "\0" "image/jpeg" "\0"
		"jpeg" "\0" "image/jpeg" "\0"
		"svg"  "\0" "image/svg+xml" "\0"
		"ico"  "\0" "image/x-icon" "\0"
		"pdf"  "\0" "application/pdf" "\0"
	;
	const char *ext = strrchr(path, '.');

	if (ext && !strchr(ext, '/')) {
		const char *p = ext_mime;
		ext++;
		while (*p) {
			const char *mime = p + strlen(p) + 1;
			if (strcasecmp(p, ext) == 0)
				return mime;
			p = mime + strlen(mime) + 1;
		}
	}
	/* Unknown: send no Content-Type at all. Browsers then sniff the content
	 * (e.g. firefox plays .mp4), with "application/octet-stream"
	 * they offer to download instead.
	 */
	return NULL;
}

/* Fill obuf[] with response headers, switch to CS_SEND_HDRS:
 * stop reading requests, start sending.
 * If c->f21.read_fd >= 0, body is sent from it after headers.
 * extra_hdr: more header lines (each ending in "\r\n"), or "" (not NULL).
 */
/* The only date format HTTP lets us send (RFC 9110 "IMF-fixdate",
 * inherited from 1982 e-mail): "Sun, 06 Nov 1994 08:49:37 GMT".
 * (Day and month names are English: we set LC_TIME to "C")
 */
static void format_http_date(char *buf, time_t t)
{
	strftime(buf, HTTP_DATE_BUFSIZE, "%a, %d %b %Y %H:%M:%S GMT", gmtime(&t));
}

static void start_response(http_conn_t *c, int status, const char *mime,
		off_t len, const char *extra_hdr)
{
	char date[HTTP_DATE_BUFSIZE];
	char *p;

	format_http_date(date, time(NULL));

	p = c->obuf + sprintf(c->obuf,
			"HTTP/1.1 %u %s\r\n"
			/* Date: response time (caches compute ages from it) */
			"Date: %s\r\n",
			status_code[status], nth_string(status_text, status),
			date
	);
	/* Content-Type: how to interpret the body (omitted if unknown) */
	if (mime)
		p += sprintf(p, "Content-Type: %s\r\n", mime);
	p = stpcpy(p, extra_hdr);
	/* Content-Length: where the body ends (persistent conns need it).
	 * Not for 304: it would have to be the full file's length */
	if (status != ST_NOT_MODIFIED)
		p += sprintf(p, "Content-Length: %"OFF_FMT"d\r\n", len);
	/* "Connection: close": we close after this response */
	p = stpcpy(p, c->persistent ? "\r\n" : "Connection: close\r\n" "\r\n");
	if (G.verbose >= 3)
		bb_error_msg("R:'%s'", c->obuf);
	c->olen = p - c->obuf;
	c->osent = 0;
	c->state = CS_SEND_HDRS;
	c->response_start_sec = monotonic_sec();
	c->response_sent = 0;
	/* (Polling is set by http_write()) */
}

static void send_error(http_conn_t *c, int status)
{
	ioloop_flow_drop_read_fd(c, RESP); /* no file to send (NOP if none) */
	start_response(c, status, /*mime*/ NULL, /*len*/ 0, /*extra_hdr*/ "");
}

//TODO: reject raw (unencoded) control chars (other than CR, LF, TAB)
//anywhere in request line + headers: path_decode_in_place() only checks
//encoded ones. Could be done in the same scan which finds the end of headers.
/* Returns length of request line + headers (incl. the empty line),
 * or 0 if not complete yet. Accepts both CRLF and bare LF.
 */
static unsigned find_end_of_headers(const char *buf, unsigned len)
{
	const char *p = buf;
	const char *end = buf + len;

	while ((p = memchr(p, '\n', end - p)) != NULL) {
		p++;
		if (p < end && *p == '\r')
			p++;
		if (p < end && *p == '\n')
			return p + 1 - buf;
	}
	return 0;
}

/* NUL-terminate the line at *pp (stripping CR), advance *pp to the next one */
static char *get_line(char **pp)
{
	char *s = *pp;
	char *e = strchrnul(s, '\n');

	*pp = *e ? e + 1 : e;
	if (e > s && e[-1] == '\r')
		e--;
	*e = '\0';
	if (G.verbose >= 3)
		bb_error_msg("H:'%s'", s);
	return s;
}

/* Parse a decimal number into *v (if s starts with a digit).
 * Returns pointer past it, or NULL on overflow.
 */
static const char *parse_off(const char *s, off_t *v)
{
	if (isdigit(*s)) {
		char *end;
		unsigned long long u;
		errno = 0;
		u = strtoull(s, &end, 10);
		if (errno || u > OFF_T_MAX)
			return NULL;
		*v = u;
		s = end;
	}
	return s;
}

/* Parse value of "Range:" header. We support only a single range:
 * "bytes=FIRST-LAST", "bytes=FIRST-" (*last = -1), "bytes=-SUFFIX" (*first = -1).
 * Returns 0 if it's not one of these (multiple ranges, bad syntax):
 * then the header is ignored, and the whole file is sent (RFC allows this).
 */
static int parse_range(const char *s, off_t *first, off_t *last)
{
	*first = *last = -1;
	s = skip_whitespace(s);
	if (strncmp(s, "bytes=", 6) != 0)
		return 0;
	s = parse_off(s + 6, first);
	if (!s || *s != '-')
		return 0;
	s = parse_off(s + 1, last);
	if (!s || *skip_whitespace(s) != '\0') /* also rejects "a-b,c-d" */
		return 0;
	if (*last < 0) /* "bytes=-" or "bytes=FIRST-" */
		return (*first >= 0);
	/* "bytes=FIRST-LAST" or "bytes=-SUFFIX" */
	return (*first <= *last);
}

/* Percent-encode decoded URL path (for Location:).
 * Returns end of output, or NULL if it does not fit before end.
 */
static char *encode_path(char *d, char *end, const char *s)
{
	while (*s) {
		unsigned char ch = *s++;
		if (end - d < 3)
			return NULL;
		/* RFC 3986 "pchar" chars and '/' need no encoding */
		if (isalnum(ch) || strchr("/-._~!$&'()*+,;=:@", ch))
			*d++ = ch;
		else
			d += sprintf(d, "%%%02X", ch);
	}
	return d;
}

/* rdbuf[0..reqlen) is a complete request. Parse it, set up the response.
 * Modifies rdbuf[0..reqlen) (caller discards it afterwards).
 */
static void handle_request(http_conn_t *c, unsigned reqlen)
{
	char *p, *line, *url, *ver, *rel;
	const char *mime;
	struct stat st;
	off_t first, last;
	int fd, status;
	smallint have_range = 0;
	smallint head = 0;
	char *if_none_match = NULL;
	char *if_mod_since = NULL;
	char *if_range = NULL;
	char lastmod[HTTP_DATE_BUFSIZE];
	/* "mtime_sec-mtime_nsec-size", each in hex, quoted */
	char etag[sizeof("\"--\"") + 2 * (sizeof(long long) * 2) + sizeof(long) * 2];
	/* Last-Modified + ETag + (Accept-Ranges or Content-Range) headers.
	 * Content-Range: 3 numbers, each has less than 3 digits per byte */
	char xhdr[sizeof("Last-Modified: \r\n" "ETag: \r\n") + sizeof(lastmod) + sizeof(etag)
		+ sizeof("Content-Range: bytes -/\r\n") + 3 * (sizeof(off_t) * 3)];
	/* (Fits into obuf[HDR_BUFSIZE] together with other 301 headers) */
	char location[sizeof("Location: ") + 224];

	c->rdbuf[reqlen - 1] = '\0'; /* was the last '\n' */
	p = c->rdbuf;
	c->persistent = 0;

	/* Request line: "GET <url> HTTP/1.x" */
	line = get_line(&p);
	url = line + 4;
	if (strncmp(line, "GET ", 4) != 0) {
		if (strncmp(line, "HEAD ", 5) != 0) {
			/* Unknown method, may have a body we won't read: will close */
			status = ST_NOT_IMPLEMENTED;
			c->linger = 1;
			goto err;
		}
		/* HEAD: same response headers as GET would have, no body */
		head = 1;
		url++;
	}
	ver = strchr(url, ' ');
	if (!ver)
		goto bad;
	*ver++ = '\0';
	if (strcmp(ver, "HTTP/1.1") == 0)
		c->persistent = 1;
	else if (strcmp(ver, "HTTP/1.0") != 0) {
		status = ST_VERSION_NOT_SUPPORTED;
		goto err;
	}

	/* Headers */
	while (*(line = get_line(&p)) != '\0') {
		if (STRNCASECMP(line, "Connection:") == 0) {
			/* (lists like "Connection: foo, close" aren't recognized) */
			line = skip_whitespace(line + sizeof("Connection:")-1);
			if (strcasecmp(line, "close") == 0)
				c->persistent = 0;
		} else
		if (STRNCASECMP(line, "Content-Length:") == 0
		 || STRNCASECMP(line, "Transfer-Encoding:") == 0
		) {
			/* We don't read bodies: close after responding,
			 * else the body would be parsed as the next request */
			c->persistent = 0;
			c->linger = 1;
		} else
		/* Range: "send only these bytes" (resume, seeking): 206 */
		if (STRNCASECMP(line, "Range:") == 0) {
			have_range = parse_range(line + 6, &first, &last);
		} else
		/* If-Range: "honor Range only if file is still this version" */
		if (STRNCASECMP(line, "If-Range:") == 0) {
			if_range = skip_whitespace(line + sizeof("If-Range:")-1);
		} else
		/* If-None-Match: "my cached copy has this ETag": 304 if current */
		if (STRNCASECMP(line, "If-None-Match:") == 0) {
			if_none_match = skip_whitespace(line + sizeof("If-None-Match:")-1);
		} else
		/* If-Modified-Since: "my copy is from this date": 304 if current */
		if (STRNCASECMP(line, "If-Modified-Since:") == 0) {
			if_mod_since = skip_whitespace(line + sizeof("If-Modified-Since:")-1);
		}
	}
	if (!G.idle_us) /* -k 0 */
		c->persistent = 0;

	/* URL */
	/* Decode and canonicalize ("//", "/./", "/../" resolved).
	 * Bad hex, encoded '/', control chars, ".." above root: 400 */
	p = path_decode_in_place(url);
	if (!p)
		goto bad;
	*p = '\0'; /* drop query string: no use for it yet */
	if (G.verbose)
		bb_error_msg("%s %s", head ? "HEAD" : "GET", url);

	/* Open relative to HOME (our cwd) */
	rel = url;
	while (*rel == '/')
		rel++;
	fd = open(*rel ? rel : ".", O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
	if (fd < 0)
		goto open_err;
	fstat(fd, &st);
	mime = NULL;
	if (S_ISDIR(st.st_mode)) {
		llist_t *l;
		int fd2 = -1;
		if (!last_char_is(url, '/')) {
			/* Redirect to "url/", or relative links in index.html
			 * would resolve against the parent directory.
			 * (Query string, if any, is dropped: we ignore it anyway)
			 */
			close(fd);
			p = encode_path(stpcpy(location, "Location: "),
					location + sizeof(location) - sizeof("/\r\n"),
					url);
			if (!p) { /* absurdly long name: as before 301 existed */
				status = ST_NOT_FOUND;
				goto err;
			}
			strcpy(p, "/\r\n");
			start_response(c, ST_MOVED_PERMANENTLY, NULL, 0, location);
			return;
		}
		/* Try index files in order, use the first regular file found */
		status = ST_NOT_FOUND;
		for (l = G.index_files; l; l = l->link) {
			fd2 = openat(fd, l->data, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
			if (fd2 < 0) {
				if (errno == EACCES) /* 403 if no other one is usable */
					status = ST_FORBIDDEN;
				continue;
			}
			fstat(fd2, &st);
			if (S_ISREG(st.st_mode))
				break;
			close(fd2);
			fd2 = -1;
		}
		close(fd);
		if (fd2 < 0)
			goto err;
		fd = fd2;
		mime = get_mime_type(l->data);
	}
	if (!S_ISREG(st.st_mode)) {
		close(fd);
		status = ST_FORBIDDEN;
		goto err;
	}
	if (!mime)
		mime = get_mime_type(url);
	c->f21.read_fd = fd; /* RESP flow's source */
//TODO: FEATURE_UHTTPD_FAST? More aggressive readahead: later sendfile() calls
//are more likely to find data in page cache, block on disk reads less often:
//	posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);
	c->file_ofs = 0;
	c->file_end = st.st_size;

	/* Validators: let clients check whether their cached copy is current.
	 * ETag includes nanoseconds: a file changed twice within a second
	 * still gets a new ETag (nginx's "sec-size" ETag doesn't).
	 */
	format_http_date(lastmod, st.st_mtime);
	sprintf(etag, "\"%llx-%lx-%llx\"",
			(unsigned long long)st.st_mtime, (long)st.st_mtim.tv_nsec,
			(unsigned long long)st.st_size);
	p = xhdr + sprintf(xhdr,
			/* Last-Modified: mtime (also enables heuristic caching) */
			"Last-Modified: %s\r\n"
			/* ETag: file version tag (comes back in If-None-Match/If-Range) */
			"ETag: %s\r\n",
			lastmod, etag
	);
	/* If-None-Match takes precedence: If-Modified-Since is then ignored.
	 * (Clients send our If-Modified-Since date back verbatim:
	 * exact string match, no need to parse the date. A client which
	 * reformats it just gets the whole file - always safe)
	 */
	if (if_none_match
	 ? (if_none_match[0] == '*' || strstr(if_none_match, etag)) /* (tags are quoted: substring search is ok) */
	 : (if_mod_since && strcmp(if_mod_since, lastmod) == 0)
	) {
		/* 304: "your copy is current", headers only */
		ioloop_flow_drop_read_fd(c, RESP); /* closes fd */
		start_response(c, ST_NOT_MODIFIED, NULL, 0, xhdr);
		return;
	}
	if (if_range && strcmp(if_range, etag) != 0 && strcmp(if_range, lastmod) != 0)
		have_range = 0; /* file changed (or unknown validator): whole file */

	status = ST_OK;
	/* Accept-Ranges: "Range requests are supported" */
	strcpy(p, "Accept-Ranges: bytes\r\n");
	if (have_range && st.st_size != 0) { /* (for empty file, ignore Range) */
		if (first < 0) {
			/* "bytes=-SUFFIX": last SUFFIX bytes (SUFFIX == 0: unsatisfiable) */
			if (last == 0)
				goto unsatisfiable;
			first = (st.st_size > last) ? st.st_size - last : 0;
			last = st.st_size - 1;
		} else {
			if (first >= st.st_size)
				goto unsatisfiable;
			if (last < 0 || last >= st.st_size)
				last = st.st_size - 1;
		}
		c->file_ofs = first;
		c->file_end = last + 1;
		status = ST_PARTIAL_CONTENT;
		/* Content-Range: which part of the file this body is */
		sprintf(p, "Content-Range: bytes %"OFF_FMT"d-%"OFF_FMT"d/%"OFF_FMT"d\r\n",
				first, last, st.st_size);
	}
	if (head) /* No body: without a file to send, only headers are sent */
		ioloop_flow_drop_read_fd(c, RESP); /* closes fd */
	start_response(c, status, mime, c->file_end - c->file_ofs, xhdr);
	return;

 unsatisfiable:
	ioloop_flow_drop_read_fd(c, RESP); /* closes fd */
	/* Content-Range: for 416, the actual file size */
	sprintf(xhdr, "Content-Range: bytes */%"OFF_FMT"d\r\n", st.st_size);
	start_response(c, ST_RANGE_NOT_SATISFIABLE, NULL, 0, xhdr);
	return;

 open_err:
	status = (errno == EACCES) ? ST_FORBIDDEN : ST_NOT_FOUND;
	goto err;
 bad:
	status = ST_BAD_REQUEST;
	c->persistent = 0;
	c->linger = 1; /* garbage may continue */
 err:
	send_error(c, status);
}

/* If rdbuf[] has a complete request, start responding to it.
 * Returns 0 if more request data is needed.
 */
static int try_start_request(http_conn_t *c)
{
	unsigned reqlen = find_end_of_headers(c->rdbuf, c->rdlen);

	if (reqlen == 0) {
		if (c->rdlen != REQ_BUFSIZE)
			return 0;
		c->persistent = 0;
		c->linger = 1; /* client may still be sending headers */
		c->rdlen = 0;
		send_error(c, ST_HDRS_TOO_LARGE);
		return 1;
	}
	handle_request(c, reqlen);
	/* Keep pipelined data (if any) */
	c->rdlen -= reqlen;
	memmove(c->rdbuf, c->rdbuf + reqlen, c->rdlen);
	return 1;
}

/* Returns < 0 if c is freed */
static int response_done(http_conn_t *c)
{
	ioloop_flow_drop_read_fd(c, RESP); /* closes the file (NOP if none) */
	if (!c->persistent) {
		// On some errors, we stop reading pipelined requests, but they might be already buffered.
		// Must drain the data already received, or else close() will send a RST, not FIN.
		// (We can have more complex code with timers which also drains in-flight data,
		// but it's deemed not necessary: we only do this for clients to have clean error
		// responses instead of RSTs, 100% reliability here is not important)
		/* (Only if we stopped reading early, or the client sent more
		 * pipelined requests: no useless read() for plain "Connection: close") */
		if (c->linger || c->rdlen != 0) {
			int cnt = 15;
			/* (Short read: nothing more is buffered now) */
			while (safe_read(c->f12.read_fd, c->rdbuf, REQ_BUFSIZE) == REQ_BUFSIZE && --cnt != 0)
				continue;
		}
		close_conn(c, 0);
		return -1;
	}
	c->state = CS_READ_REQ;
	/* Idle between requests: -k timeout (any progress switches back to -T) */
	ioloop_set_timer(c, REQ, G.idle_us);
	return 0;
}

/* Timer: no progress for -T seconds (-k for idle conns) */
static int http_timeout(void *this)
{
	http_conn_t *c = this;
	/* Idle conn: close gracefully, otherwise abort */
	close_conn(c, c->state != CS_READ_REQ || c->rdlen != 0);
	return -1;
}

/* Send as much of the response as possible without blocking.
 * Returns 1: all sent, 0: wait until socket is writable, < 0: c is freed.
 */
static int send_response(http_conn_t *c)
{
	ssize_t n;

	if (c->state == CS_SEND_HDRS) {
		int more = (c->f21.read_fd >= 0 && c->file_end != c->file_ofs) ? MSG_MORE : 0;
		/* MSG_MORE: headers and the start of the body in one segment */
		n = send(c->f21.write_fd, c->obuf + c->osent, c->olen - c->osent, more | MSG_NOSIGNAL);
		if (n < 0)
			goto err;
		refresh_deadline(c);
		c->response_sent += n;
		c->osent += n;
		if (c->osent < c->olen)
			return 0;
		if (!more)
			return 1;
		c->state = CS_SEND_FILE;
		/* Socket is likely still writable: try sendfile right away */
	}

	/* Not past file_end: with Range, it's not the end of the file.
	 * At most 1M per call: fairness to other conns
	 * (with a fast client, one call could send hundreds of megabytes).
	 */
	n = sendfile(c->f21.write_fd, c->f21.read_fd, &c->file_ofs,
			MIN(c->file_end - c->file_ofs, (off_t)(1024 * 1024)));
	if (n <= 0) {
		if (n < 0)
			goto err;
		/* File shrank, can't fix Content-Length we sent */
		goto abort;
	}
	refresh_deadline(c);
	c->response_sent += n;
	if (c->file_ofs >= c->file_end)
		return 1;
	return 0; /* more to send: let other conns run first */
 err:
	if (errno == EAGAIN)
		return 0;
 abort:
	close_conn(c, 1);
	return -1;
}

/* Respond to buffered request(s) as far as possible without blocking,
 * then poll for what we need next. Returns < 0 if c is freed.
 *
 * Optimistic write: when a response is ready, the socket is very likely
 * writable (its send buffer is usually empty): send right away instead
 * of polling for writability first. In the common case (small response,
 * persistent conn) we never stop polling for reading, and never poll
 * for writing: no polling changes (no epoll_ctl() calls) per request.
 */
static int http_write(void *this)
{
	http_conn_t *c = this;

	for (;;) {
		int r;

		if (c->state == CS_READ_REQ && !try_start_request(c)) {
			/* Need more request data */
			ioloop_want_write(c, RESP, 0);
			ioloop_want_read(c, REQ, 1);
			return 0;
		}
		r = send_response(c);
		if (r <= 0) {
			if (r == 0) {
				/* Not reading while responding: backpressure vs pipelining */
				ioloop_want_read(c, REQ, 0);
				ioloop_want_write(c, RESP, 1);
			}
			return r;
		}
		if (response_done(c) < 0)
			return -1;
		/* Persistent conn: a pipelined request may be already buffered */
	}
}

static int http_read(void *this)
{
	http_conn_t *c = this;
	ssize_t n;

	/* We read only in CS_READ_REQ state, and rdbuf is never full here:
	 * if it fills up without a complete request, we respond with 431
	 * (and stop reading) */
	n = safe_read(c->f12.read_fd, c->rdbuf + c->rdlen, REQ_BUFSIZE - c->rdlen);
	if (n <= 0) {
		if (n < 0 && errno == EAGAIN) {
			/* (needed if called from accept_new_client(), else a NOP) */
			ioloop_want_read(c, REQ, 1);
			return 0;
		}
		/* EOF or error from client */
		close_conn(c, 0);
		return -1;
	}
	if (c->rdlen == 0) /* first bytes of a request (for eviction choice) */
		c->request_start_us = monotonic_us();
	c->rdlen += n;
	refresh_deadline(c);
	/* Not just "write": responds to the request(s) we may now have */
	return http_write(c);
}

/*
 * Listening socket
 */
/* Uses only flow 12, only for reading */
typedef struct accept_conn {
	STRUCT_CONNECTION
	struct accept_conn *next_accept_conn; /* G.accept_conns list */
} accept_conn_t;

/* Timer: backoff after accept() failure ended, or periodic retry while full.
 * Poll this listening socket again (if we are still full,
 * accept_new_client() tries to evict, or pauses again)
 */
static int retry_accepting(void *this)
{
	ioloop_want_read(this, IOLOOP_FLOW12, 2); /* 2: wake only one worker */
	return 0;
}

/* Full: pick a victim and make it close itself, by setting its timer
 * to "now" (we must not free other conns: the "free only yourself" rule).
 * Its timeout handler closes it on the next ioloop iteration
 * (gracefully if idle, with RST if it was sending headers),
 * then the waiting connection gets accepted.
 * Returns 0 if there is no suitable victim.
 */
static int evict_one(void)
{
	connection_t *cc;
	http_conn_t *victim = NULL, *slow = NULL, *slow_dl = NULL;
	unsigned slow_dl_rate = 0; // does not need to be off_t (capped by EVICT_MIN_RATE)
	unsigned long long m = monotonic_us();
	unsigned now = m;
	unsigned now_sec = m / (1000*1000);

	for (cc = G.io.conns; cc; cc = cc->next) {
		http_conn_t *c = (void*)cc;
		if (c->f12.read != http_read) /* accept conn */
			continue;
		if (c->evicted) /* one eviction is already pending: wait for it */
			return 1;
		if (c->state != CS_READ_REQ) {
			/* Sending a response: evictable if too slow.
			 * Not by bytes we wrote: at first, socket accepts
			 * hundreds of kbytes even if client reads nothing.
			 * SIOCOUTQ: bytes not yet acked by (TCP) / not yet
			 * read by (unix socket) the client */
			unsigned age = now_sec - c->response_start_sec;
			if (age >= EVICT_SEND_MIN_AGE_SEC) {
				int outq = 0;
				off_t rate;
				ioctl(c->f21.write_fd, SIOCOUTQ, &outq);
				rate = c->response_sent - outq;
				// the above can be negative only if we have a bug somewhere.
				// use unsigned (cheaper) division:
				rate = (uoff_t)rate / age;
				if (rate < EVICT_MIN_RATE
				 && (!slow_dl || rate < slow_dl_rate)
				) {
					slow_dl = c;
					slow_dl_rate = rate;
				}
			}
			continue;
		}
		if (c->rdlen == 0) {
			/* Idle: closing it costs the client nothing, it reconnects.
			 * Pick the one closest to its timeout */
			if (!victim || (int)(c->f12.deadline_us - victim->f12.deadline_us) < 0)
				victim = c;
		} else
		if (now - c->request_start_us >= EVICT_HDRS_MIN_AGE_MS * 1000) {
			/* Still sending headers after seconds: likely slowloris.
			 * Pick the oldest.
			 * (For pipelined leftover, request_start_us is that of
			 * the previous request: looks older than it is. Fine) */
			if (!slow || (int)(c->request_start_us - slow->request_start_us) < 0)
				slow = c;
		}
	}
	if (!victim)
		victim = slow;
	if (!victim)
		victim = slow_dl;
	if (!victim)
		return 0;
	if (G.verbose)
		bb_error_msg("full, evicting %s conn",
			victim->state != CS_READ_REQ ? "slow download"
			: victim->rdlen ? "slow" : "idle"
		);
	victim->evicted = 1;
	ioloop_set_timer(victim, REQ, 0);
	return 1;
}

/* Full and nothing to evict: stop polling listening sockets
 * (other workers, if not full, get the connections). Resume when a conn
 * closes, or retry periodically (some conn may become evictable) */
static void pause_accepting(void)
{
	accept_conn_t *a;

	if (G.verbose && !G.accepting_paused)
		bb_simple_error_msg("full, not accepting");
	G.accepting_paused = 1;
	for (a = G.accept_conns; a; a = a->next_accept_conn) {
		ioloop_want_read(a, IOLOOP_FLOW12, 0);
		ioloop_set_timer(a, IOLOOP_FLOW12, ACCEPT_FULL_RETRY_MS * 1000);
	}
}

static void resume_accepting(void)
{
	accept_conn_t *a;

	G.accepting_paused = 0;
	for (a = G.accept_conns; a; a = a->next_accept_conn)
		ioloop_want_read(a, IOLOOP_FLOW12, 2); /* 2: wake only one worker */
}

static int accept_new_client(void *this)
{
	accept_conn_t *a = this;
	http_conn_t *c;
	len_and_sockaddr_large peer;
	int fd;

	if (G.nconns >= G.max_conns) {
		if (!evict_one())
			pause_accepting();
		/* else: the victim closes on next ioloop iteration, then we accept */
		return 0;
	}

	// len_and_sockaddr is big enough for IPv4/6. For the usual unnamed
	// AF_UNIX sockets, linux returns len = 2 here - the sockaddr is only
	// 16-bit sa_family + zero-byte empty peer's name.
	// But _named_ AF_UNIX sockets exist: client can bind its socket
	// before connecting to us (!!). Guard against this
	// by using len_and_sockaddr_large type for "peer" variable.
	peer.len = sizeof(peer.u);
	fd = accept4(a->f12.read_fd, &peer.u.sa, &peer.len, SOCK_NONBLOCK | SOCK_CLOEXEC);
	if (fd < 0) {
		int err = errno;
		switch (err) {
		/* No backoff if known type of transient error. These must
		 * not stop us from accepting: e.g. (on BSD at least) anyone
		 * can cause ECONNABORTED by resetting a connection before
		 * we accept it. accept(2) says Linux also reports network
		 * errors of the new connection via accept() ("treat them like
		 * EAGAIN"), but current kernels don't seem to: they are
		 * commented out below.
		 */
		case EAGAIN: /* lost the accept() race to another worker */
		case EINTR:
		case ECONNABORTED: /* (not seen yet, but at least BSD is said to do this) */
		// enable if seen IRL, explain the scenario:
		//case EPERM: /* (not seen yet) firewall rules forbid this connection */
		//case EPROTO:
		//case ENOPROTOOPT:
		//case ENETDOWN:
		//case ENETUNREACH:
		//case EHOSTDOWN:
		//case EHOSTUNREACH:
		//case ENONET:
		//case EOPNOTSUPP:
			return 0;
		}
		// EMFILE, ENFILE, ENOBUFS, ENOMEM, anything unexpected:
		// the connection stays in the backlog and the listening
		// socket likely stays readable: don't spin on it - retry a bit later
		if (G.verbose)
			bb_simple_perror_msg("accept");
		if ( // err == EMFILE // per-process limit: shouldn't happen, we scale back MAXCONNS to make it impossible
		 err == ENFILE // systemwide open fd limit exceeded
		) {
			// Out of fds is "full" too: try to make room
			if (evict_one())
				return 0;
		}
		goto backoff;
	}
	c = xmalloc(sizeof(*c));
	/* Only the header part needs initializing, not the buffers */
	memset(c, 0, offsetof(http_conn_t, obuf));
//TODO: memset should be inside ioloop_init_connection()?
	ioloop_init_connection(c); /* all fds = -1 */
	c->f12.read    = http_read;
	c->f12.timeout = http_timeout;
	c->f21.write   = http_write;
	c->f12.read_fd  = fd; /* REQ: read requests from socket */
	c->f21.write_fd = fd; /* RESP: write responses to socket */
	//c->peer = peer;
	if (G.verbose) {
		char *s = xmalloc_sockaddr2dotted(&peer.u.sa);
		bb_simple_error_msg(s);
		free(s);
	}
	/* state = CS_READ_REQ, rdlen = 0: done by memset */

	/* We cork with MSG_MORE ourselves; avoid Nagle delays at response end */
	setsockopt_1(fd, IPPROTO_TCP, TCP_NODELAY);

	ioloop_insert_conn(a->io, (connection_t*)c);
	G.nconns++;
	refresh_deadline(c);
	dbg("accepted fd:%d", fd);
	/* Optimistic read: with TCP_DEFER_ACCEPT, the request is usually
	 * already here. Don't poll for it first: with "Connection: close",
	 * the whole conn may be served without any polling changes.
	 * (If not, http_read() turns on polling for reading).
	 * Freeing c (not "this") here is safe: ioloop_run() may have saved
	 * a pointer to the next conn after "this", but c was just inserted
	 * at the head of the list, it can't be that one.
	 */
	http_read(c);
	return 0;

 backoff:
	/* Stop polling the listening socket for a while */
	ioloop_want_read(a, IOLOOP_FLOW12, 0);
	ioloop_set_timer(a, IOLOOP_FLOW12, ACCEPT_BACKOFF_MS * 1000);
	return 0;
}

/*
 * Worker processes
 */
#if BB_MMU
/* Workers log as "uhttpd[PID]: ...", master as "uhttpd: ...",
 * so master's messages are easy to spot.
 * Syslog is unaffected: openlog() was given the original name,
 * and LOG_PID adds the PID there.
 */
static void set_applet_name_with_pid(void)
{
	applet_name = xasprintf("uhttpd[%u]", (unsigned)getpid());
}

/* Master process: keeps nworkers workers running.
 * Returns only in a worker process.
 *
 * No signal forwarding: master keeps default SIGTERM/SIGINT actions and
 * simply dies; workers have PR_SET_PDEATHSIG, so the kernel sends them
 * SIGTERM when master exits for any reason (even SIGKILL or a crash).
 */
static void run_master(unsigned nworkers)
{
// Enable this if someone actually says they need this:
//	pid_t master_pid = getpid();

	if (G.verbose)
		bb_error_msg("starting %u workers", nworkers);

	/* nworkers: how many workers need to be (re)started */
	for (;;) {
		pid_t pid;
		int status;

		while (nworkers != 0) {
			pid = fork();
			if (pid == 0) {
				/* Worker */
				prctl(PR_SET_PDEATHSIG, SIGTERM);
// Enable this if someone actually says they need this:
//				/* Master may have died before prctl() took effect */
//				if (getppid() != master_pid)
//					_exit(EXIT_SUCCESS);
				set_applet_name_with_pid();
				return;
			}
			if (pid < 0) {
				bb_simple_perror_msg("fork");
				sleep1();
				continue;
			}
			nworkers--;
		}

		pid = safe_waitpid(-1, &status, 0);
		if (pid > 0) {
			nworkers++;
			bb_error_msg("worker %d exited (status 0x%x), restarting",
					(int)pid, status);
			/* Don't fork-storm if workers die immediately */
			sleep1();
		}
	}
}
#endif

/* Create a listening socket and its accept conn (not polled yet:
 * polling creates the epoll fd, which must happen after fork(),
 * every worker needs its own).
 */
static void listen_on(const char *bind_addr_or_port, unsigned timeout_sec, unsigned tcp_ka_sec)
{
	accept_conn_t *a;
	unsigned port;
	int fd;

	port = bb_strtou(bind_addr_or_port, NULL, 10);
	if (!errno && port && port <= 0xffff)
		fd = create_and_bind_stream_or_die(NULL, port);
	else
		fd = create_and_bind_stream_or_die(bind_addr_or_port, 80);

	/* One listening socket shared by all workers.
	 * Nonblocking: workers that lose the accept() race get EAGAIN.
	 * Thundering herd problem: with select(), every worker sleeping
	 * in it wakes up on each new connection, all but one get EAGAIN
	 * from accept(). With FEATURE_IOLOOP_EPOLL, ioloop_want_read(..., 2)
	 * uses EPOLLEXCLUSIVE: only one worker is woken up.
	 */
//TODO: backlog of 64 might need increasing (bursts of new conns, many workers?),
//but only increase it *after* you have a real-world example where it matters
//(TcpExtListenOverflows grows in nstat output). Describe the scenario here.
	xlisten(fd, 64);
	ndelay_on(fd);
	close_on_exec_on(fd);
	/* Don't wake us up until the client sent some data (the request).
	 * Connections that never send anything are still passed to accept()
	 * eventually, and then are subject to our idle timeout.
	 */
	setsockopt_int(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, timeout_sec);
	/* Kill the connection if data we sent stays unacknowledged for -T SEC
	 * (kernel default: ~15 minutes of retransmits). Our -T timer covers
	 * the time we own the connection; this also covers orphan sockets:
	 * after close(), the kernel keeps trying to deliver the rest of the
	 * response (up to sndbuf size) to a client which may never read it.
	 * (Accepted sockets inherit it. Also overrides -A keepalive timing)
	 */
	setsockopt_int(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, timeout_sec * 1000);
#ifdef TCP_NOTSENT_LOWAT
	/* Limit *unsent* data queued in the socket. Without it, the send buffer
	 * of a slow (or non-reading) client grows to the autotuned maximum
	 * (tcp_wmem[2], typically 4 MB) of kernel memory, mostly data waiting
	 * to be sent. Why not just cap SO_SNDBUF? It also limits data in flight
	 * (sent, not yet acked), so it caps throughput at SNDBUF/RTT for far,
	 * fast clients, and it disables autotuning. TCP_NOTSENT_LOWAT leaves
	 * in-flight data alone: the socket is writable only while unsent data
	 * is below the limit. Cost: more wakeups (write a little, wait again).
	 * (Accepted sockets inherit it)
	 */
	/* Loopback testing (2 MB file, wrk -c128) did *not* detect a slowdown
	 * even with tiny values (1k), where the cost of extra wakeups should be
	 * most visible. It was even ~6% faster than without the limit
	 * (fewer spurious tail loss probe retransmits, and maybe it performs
	 * better if less than L2 size (512k per core on the test CPU):
	 * 4k..256k: 20.4 GB/s, 512k: 20.0, 1M: 19.7, no limit: 19.2).
	 * 128k: modest, and fewer refills on real (high RTT) links.
	 */
	setsockopt_int(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, 128 * 1024);
#endif
	if (tcp_ka_sec) {
		/* -A: TCP keepalive, same parameters as OpenWRT uhttpd:
		 * first probe after 1 sec idle, then every SEC, 3 probes.
		 * Accepted sockets inherit these from the listening socket.
		 * (Mostly redundant with our -T/-k timeouts, for compat)
		 */
		setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPIDLE, 1);
		setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, tcp_ka_sec);
		setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT, 3);
		setsockopt_keepalive(fd);
	}

	a = new_ioloop_connection(sizeof(*a)); /* fds are -1 */
	a->f12.read    = accept_new_client;
	a->f12.timeout = retry_accepting;
	a->f12.read_fd = fd;
	ioloop_insert_conn(&G.io, (connection_t*)a);
	a->next_accept_conn = G.accept_conns;
	G.accept_conns = a;
}

static unsigned measure_max_conns(unsigned max_conns)
{
	int *fds;
	unsigned i;

	// To safely open max_conns,
	// will need (a bit less than) this number of free fds:
	max_conns = (max_conns * 3) + 6;

	// Try opening them all
	fds = xmalloc(max_conns * sizeof(fds[0]));
	for (i = 0; i < max_conns; i++) {
		fds[i] = dup(STDIN_FILENO);
		if (fds[i] < 0)
			break;
	}
	max_conns = i;
	while (i != 0)
		close(fds[--i]);
	free(fds);

	// Now max_conns is approx. number of fds we can open
	// before fd exhaustion.
	// We can support about three times fewer clients
	// (in case each of them would use a CGI).
	max_conns -= 6;
	max_conns /= 3;
	// Why is there this +-6 dance, you ask?
	// We will transiently need a few more open fds, account for that
	// (probably can be 3 instead of 6, but what if I can't count?)

	if ((int)max_conns < 1)
		bb_error_msg_and_die("max conns per worker: %d", max_conns);
	if (G.verbose >= 2)
		bb_error_msg("max conns per worker: %d", max_conns);
	return max_conns;
}

int uhttpd_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int uhttpd_main(int argc UNUSED_PARAM, char **argv)
{
	const char *home_httpd = ".";
	llist_t *bind_list = NULL;
	accept_conn_t *a;
	unsigned max_conns = 0; /* 0: auto */
	unsigned opt;
	unsigned timeout_sec = 30;
	unsigned idle_sec = 20;
	unsigned tcp_ka_sec = 0;
	unsigned nworkers = 0; /* 0: auto */

	INIT_G();

#if ENABLE_LOCALE_SUPPORT
	/* Undo busybox.c: we want to speak English in http (dates etc) */
	setlocale(LC_TIME, "C");
#endif

	opt = getopt32long(argv, "^"
			"fh:p:*vT:+k:+A:+I:*N:+"
			"\0"
			"vv" // -v counts
			// We use long options for bbox-specific additions:
			IF_LONG_OPTS(
				":\xff+" // --workers N
			),
			"workers\0" Required_argument "\xff"
//TODO: --workers-max N: "up to N workers": use min(N, auto count), where
//auto count is approx. CPUs*2 maybe? Can allow scripts use
//"--workers-max 64" without creating 64 workers on a wifi router with 2 CPUs.
			, &home_httpd, &bind_list, &timeout_sec, &idle_sec, &tcp_ka_sec
			, &G.index_files, &max_conns
			IF_LONG_OPTS(
				, &nworkers
			)
			, &G.verbose
	);
	if (!G.index_files) {
		/* OpenWrt's uhttpd also tries index.htm, default.html, default.htm.
		 * Add them if someone actually needs them */
		llist_add_to_end(&G.index_files, (char*)"index.html");
	}
#if 0 //option parsing debug
	bb_error_msg("G.verbose:%d", G.verbose);
	bb_error_msg("nworkers:%d", nworkers);
	return 0;
#endif
	/* Timeouts have finite max range in ioloop: cap.
	 * 0 would drop every connection at once: make it 1.
	 */
	if (timeout_sec > IOLOOP_TIMER_MAX_SEC)
		timeout_sec = IOLOOP_TIMER_MAX_SEC;
	if (timeout_sec == 0)
		timeout_sec = 1;
	G.timeout_us = timeout_sec * 1000000;
	if (idle_sec > IOLOOP_TIMER_MAX_SEC)
		idle_sec = IOLOOP_TIMER_MAX_SEC;
	G.idle_us = idle_sec * 1000000; /* 0: close after response */

	/* Daemonize before opening the socket: on NOMMU, this re-execs us */
	if (!(opt & OPT_FOREGROUND)) {
		bb_daemonize_or_rexec(0, argv); /* don't change current directory */
		/* stderr is /dev/null now: log to syslog.
		 * (OpenWRT's uhttpd has no syslog: it just loses messages
		 * when daemonized; under procd it runs with -f, stderr goes to logd)
		 */
		openlog(applet_name, LOG_PID, LOG_DAEMON);
		logmode = LOGMODE_SYSLOG;
	} else {
		/* Make sure the listening socket, accepted fds etc
		 * can't become 0,1,2 ("uhttpd -f 0>&-" etc) */
		bb_sanitize_stdio();
	}

	if (!bind_list)
		llist_add_to_end(&bind_list, (char*)"80");
	do
		listen_on(llist_pop(&bind_list), timeout_sec, tcp_ka_sec);
	while (bind_list);

	/* After creating sockets: relative "local:PATH" is relative to our cwd */
	xchdir(home_httpd);

	/* Writes to closed sockets should give EPIPE, not kill us.
	 * (Set before forking workers: they inherit it.)
	 */
	signal(SIGPIPE, SIG_IGN);

#if BB_MMU
	if (nworkers <= 0 // no --worker option given
	 || nworkers > SANITY_LIMIT_WORKERS
	// someone has "uhttpd --workers $((BUGGY MATH))" scripted? Avert a disaster
	) {
		nworkers = count_allowed_cpus(); // never zero
# if !ENABLE_FEATURE_IOLOOP_EPOLL
		/* With select(), all workers' select() wait on the shared listening
		 * socket: every new connection wakes all of them (thundering herd),
		 * and every select() call takes the listening socket's wait queue lock
		 * (select() re-registers on every call). Both costs grow with the
		 * number of workers. With 512 workers on a 512-CPU machine:
		 * 28 times fewer conns/sec than epoll, with 300+ CPUs burnt in sys.
		 * Cap it (epoll has neither problem: EPOLLEXCLUSIVE, registers once).
		 */
		if (nworkers > 8)
			nworkers = 8; /* (explicit --workers N is not capped) */
# endif
	}
#else
	nworkers = 1; /* (no workers on NOMMU yet, see TODO below) */
#endif
	/* Connection limit (per worker) */
	if (max_conns != 0) {
		/* -N MAX is for all workers together: each gets its share,
		 * rounded up (the total can be a bit more than MAX) */
		max_conns = (max_conns - 1) / nworkers + 1;
		if (max_conns > SANITY_LIMIT_CONNS)
			max_conns = SANITY_LIMIT_CONNS;
	} else {
		max_conns = DEFAULT_MAX_CONNS_PER_WORKER;
	}
	// Instead of clumsily handling EMFILE later by trying to evict a client,
	// measure when it triggers, choose "safe" max_conns so that we never see EMFILE
	G.max_conns = measure_max_conns(max_conns);

#if BB_MMU
	if (nworkers > 1)
		run_master(nworkers); /* returns only in a worker */
#else
//TODO: NOMMU: no fork(); start workers with vfork+re-exec, passing the listening fd
#endif
	/* (with 1 worker, no master process: we run the loop ourselves) */
	dbg("worker pid:%d", (int)getpid());

	/* Only accept conns exist yet: start polling their listening sockets */
	for (a = G.accept_conns; a; a = a->next_accept_conn)
		ioloop_want_read(a, IOLOOP_FLOW12, 2); /* 2: wake only one worker */

	/* Never returns: accept conns are never removed */
	ioloop_run(&G.io);

	return EXIT_SUCCESS;
}
