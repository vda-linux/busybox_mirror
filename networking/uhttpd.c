/* vi: set sw=4 ts=4: */
/*
 * uhttpd implementation for busybox
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//config:config UHTTPD
//config:	bool "uhttpd (26 kb)"
//config:	default y
//config:	help
//config:	Performance-optimized HTTP server.
//config:
//config:config FEATURE_UHTTPD_HTTPS
//config:	bool "HTTPS support (TLS)"
//config:	default y
//config:	depends on UHTTPD
//config:	select TLS
//config:	help
//config:	Serve HTTPS on -s [IP:]PORT ports, using the built-in TLS
//config:	code. -C and -K load the server certificate and key (PEM).

//applet:IF_UHTTPD(APPLET(uhttpd, BB_DIR_USR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_UHTTPD) += uhttpd.o

//OpenWRT's options:
//>+  -f              Do not fork to background
//>   -c file         Configuration file, default is '/etc/httpd.conf'
//>+  -p [addr:]port  Bind to specified address and port, multiple allowed
//+   -s [addr:]port  Like -p but provide HTTPS on this port
//+   -C file         Server certificate file (PEM; key+cert combined if no -K)
//+   -K file         Server private key file (PEM)
//    -P ciphers      Colon separated list of allowed TLS ciphers
//    -q              Redirect all HTTP requests to HTTPS
//>+  -h directory    Specify the document root, default is '.'
//    -E string       Use given virtual URL as 404 error handler
//    -b string       Use given charset for directory listings, default to UTF-8
//+   -I string       Use given filename as index for directories, multiple allowed
//    -S              Do not follow symbolic links outside of the docroot
//+   -D              Do not allow directory listings, send 403 instead
//    -R              Enable RFC1918 filter
//+   -n count        Maximum allowed number of concurrent script requests
//+   -N count        Maximum allowed number of concurrent connections
//    -l string       URL prefix for Lua handler
//    -L file         Path to Lua handler script, -l and -L may be repeated in pairs
//    -o string       URL prefix for ucode handler
//    -O file         Path to ucode handler script, -o and -O may be repeated in pairs
//    -u string       URL prefix for UBUS via JSON-RPC handler
//    -U file         Override ubus socket path
//    -a              Do not authenticate JSON-RPC requests against UBUS session api
//    -X              Enable CORS HTTP headers on JSON-RPC api
//    -e              Events subscription reconnection time (retry value)
//+   -x string       URL prefix for CGI handler, default is '/cgi-bin'
//    -y alias[=path] URL alias handle
//    -i .ext=path    Use interpreter at path for files with the given extension
//+   -t seconds      CGI, Lua and UBUS script timeout in seconds, default is 60
//+   -T seconds      Network timeout in seconds, default is 30
//+   -k seconds      HTTP keepalive timeout
//+   -A seconds      TCP keepalive timeout, default is unset
//>   -d string       URL decode given string
//>   -r string       Specify basic auth realm
//>   -m string       MD5 crypt given string
//
//">": busybox httpd compatible, "+": implemented in our clone

//usage:#define uhttpd_trivial_usage
//usage:       "[-fv[v]] [-p [IP:]PORT]... [-h HOME] [-I INDEX]... [-x PREFIX] [-N MAXCONN] [-T|k|A|t SEC]"
//usage:	IF_FEATURE_UHTTPD_HTTPS(" [-s [IP:]PORT]... [-C CERT] [-K KEY]")
//usage:	IF_LONG_OPTS(" [--workers N]")
//usage:#define uhttpd_full_usage "\n\n"
//usage:       "Listen for incoming HTTP requests\n"
//usage:     "\n	-f		Run in foreground"
//usage:     "\n	-v[v]		Verbose"
//usage:     "\n	-p [IP:]PORT	Bind to IP:PORT (default 80)"
//usage:	IF_FEATURE_UHTTPD_HTTPS(
//usage:     "\n	-s [IP:]PORT	Like -p, but HTTPS (TLS)"
//usage:     "\n	-C FILE		PEM server certificate (key+cert file if no -K)"
//usage:     "\n	-K FILE		PEM server private key"
//usage:	)
//usage:     "\n	-h HOME		Home directory (default .)"
//usage:     "\n	-I INDEX	Index file for directories (default index.html)"
//usage:     "\n	-N MAX		Max connections (default: as many as ulimit -n allows)"
//usage:     "\n	-T SEC		Network timeout (default 30)"
//usage:     "\n	-k SEC		Timeout between requests (default 20, 0: single request per connect)"
//usage:     "\n	-A SEC		TCP keepalive probe interval (default: off)"
//usage:     "\n	-t SEC		CGI timeout: sends ALRM, overrides -T for CGIs (default 60, 0: off)"
//usage:     "\n	-n NUM[:[SEC][:/PREFIX]]	Max NUM concurrent CGIs (default no limit)"
//usage:     "\n					SEC: CGI timeout"
//usage:     "\n					longest PREFIX match wins (50, 3:30:/cgi-bin/cgit)"
//usage:     "\n	-x PREFIX	CGI URL prefix (default /cgi-bin)"
//usage:	IF_LONG_OPTS(
//usage:     "\n	--workers N	Worker processes (default: number of CPUs)"
//usage:	)

/* Event loop (libbb/ioloop.c).
 * "GET/HEAD <url> HTTP/1.x" for static files under HOME; any method
 * for CGI scripts under -x PREFIX (default /cgi-bin).
 * HTTP/1.1 persistent connections and pipelining; HTTP/1.0 always closes.
 * Static bodies are sent with sendfile().
 *
 * CGI
 *
 * The CGI runs with pipes for stdin/stdout. The same conn relays both
 * directions in the event loop (no extra processes): f12 pumps
 * socket -> CGI stdin, f21 pumps CGI stdout -> socket.
 * Request bodies are forwarded with backpressure; "Expect: 100-continue"
 * gets an interim response.
 * CGI's header block is scanned for "Status:" (we generate the status
 * line from it), "Location:" (without "Status:": we send 302),
 * "Content-Length:" (lets the conn stay persistent), "Connection:"
 * (relayed as-is, inhibits ours). Output starting with "HTTP/" (nph-
 * scripts) is passed verbatim. A CGI which produces no headers gets 502.
 * Without "Content-Length:" the response ends at stdout EOF
 * ("Connection: close"): no chunked encoding yet.
 * Completion is stdout EOF. The server never tracks or signals CGI
 * processes: SIGCHLD is SIG_IGN'd in workers (the kernel auto-reaps),
 * so there are no zombies and no pid-reuse races. The -t SECS timeout
 * is alarm() set in the CGI before exec: a hung CGI dies of SIGALRM.
 * (A CGI's own alarm() call replaces it: presumably it has its own
 * timeout logic then. While a pipe to the CGI (or a background
 * grandchild holding its stdout) is open, the conn's no-progress
 * deadline is max(-T, -t); it reverts to plain -T once only the
 * CGI's buffered output remains.)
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
 * - xmalloc: we accept the possibility of dying on malloc failure
 *   (many libbb functions can do this too).
 *   If workers > 1, the OOMed worker is replaced by a fresh one by
 *   the main waitpid() loop.
 *
 * Directories without an index file get a generated listing:
 * a forked child writes it to a pipe, the conn relays it like a
 * CGI's stdout (uhttpd_dirlist.c, #included).
 *
 * TODO (in rough order): chunked responses (keep-alive for CGIs without Content-Length),
 * -i .ext=path interpreters, splice() CGI stdout -> socket,
 * -P cipher allowlist and -q redirect (see the OpenWRT matrix above).
 */
#include "libbb.h"
#include <netinet/tcp.h>
#include <linux/sockios.h> // SIOCOUTQ
#include <sys/mman.h>      // mmap
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/syscall.h> // dirlist needs this

#define DEBUG 0

#if DEBUG
# define dbg(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg(...) ((void)0)
#endif

//
// Atomic counter operations
//
#if 0 //defined(__GNUC__) && (defined(__i386__) || defined(__x86_64__)) && defined(__GCC_ASM_FLAG_OUTPUTS__)
// x86-specific code works, and a bit smaller than the generic one which
// compiles into asm which uses "lock cmpxchg". But it has a problem with
// "worker exited, zero out counts" code, zeroing can occur between speculative
// update and its "undo". A smarter clearing code can deal with this, but
// it would defeat the size optimization.
// DEC
static ALWAYS_INLINE int atomic_dec_and_test_negative(volatile int *p)
{
	int result;
	asm volatile(
"\n	lock decl	%0"
	: "+m" (*p), "=@ccs" (result) // this is a GCC feature which exposes SF flag directly
	:
	: "cc", "memory"
	);
	return result;
}
static ALWAYS_INLINE void atomic_inc(volatile int *p)
{
	asm volatile(
"\n	lock incl	%0"
	: "+m" (*p)
	:
	: "cc", "memory"
	);
}
static ALWAYS_INLINE void atomic_dec_if_not_zero(volatile int *p)
{
	if (atomic_dec_and_test_negative(p))
		atomic_inc(p);
}
// INC
static ALWAYS_INLINE int atomic_exchange_and_inc(volatile int *p)
{
	int reg = 1;
	asm volatile(
"\n	lock xaddl	%1,%0"
	: "+m" (*p), "=r" (reg)
	: "1" (reg)
	: "cc", "memory"
	);
	return reg;
}
static ALWAYS_INLINE void atomic_exchange_and_inc_undo(volatile int *p)
{
	asm volatile(
"\n	lock decl	%0"
	: "+m" (*p)
	:
	: "cc", "memory"
	);
}
static ALWAYS_INLINE int atomic_inc_up_to(volatile int *p, int limit)
{
	int old;
	if (*p >= limit) // lockless check first (avoids two locked RMW cycles)
		return 1;
	old = atomic_exchange_and_inc(p);
	if (old >= limit) {
		atomic_exchange_and_inc_undo(p);
		return 1;
	}
	return 0;
}
#elif 0 //defined(MY_ARCH)
// If your arch/compiler has no __sync_bool_compare_and_swap
// or has more efficient way of doing this, place it here.
#else
// Non-arch-specific implementation
// DEC
static ALWAYS_INLINE void atomic_dec_if_not_zero(volatile int *p)
{
	int old;
	do {
		old = *p;
		if (old == 0) {
			break;
		}
	} while (!__sync_bool_compare_and_swap(p, old, old - 1));
}
// INC
static ALWAYS_INLINE int atomic_inc_up_to(volatile int *p, int limit)
{
	int old;
	do {
		old = *p;
		if (old >= limit) {
			return 1;
		}
	} while (!__sync_bool_compare_and_swap(p, old, old + 1));
	return 0;
}
#endif

//
// uhttpd per se starts here
//
#include "uhttpd_dirlist.c"

#define MATCH_ALIGNED32_STR(ptr,str) ((*(uint32_t*)(ptr)) == PACK32_LITERAL_STR(str))
#define STORE_ALIGNED32_STR(ptr,str) ((*(uint32_t*)(ptr)) = PACK32_LITERAL_STR(str))
#define STORE_ALIGNED64_STR(ptr,str) ((*(uint64_t*)(ptr)) = PACK64_LITERAL_STR(str))

enum {
	// Max size of request line + headers
	REQ_BUFSIZE = 8 * 1024,
	// Max lines in request line + headers, request line included
	// (431 for requests; not enforced for CGI output).
	// Legit clients send <30 lines. This also bounds per-line work
	// we do later (env var creation: the "HTTP_" prefix and the
	// envp[] pointer per line).
	MAX_HDR_LINES = 100,
	HTTP_DATE_BUFSIZE = sizeof("Sun, 06 Nov 1994 08:49:37 GMT") + 3 / 4 * 4,
	// Performance tuning:
	// TCP_NOTSENT_LOWAT size.
	// Loopback testing (2 MB file, wrk -c128) did *not* detect a slowdown
	// even with tiny TCP_NOTSENT_LOWAT values (1k), where the cost
	// of extra wakeups should be most visible: it was even ~6% faster
	// than without the limit (fewer spurious tail loss probe retransmits?
	// not exceeding L2 cache size? (512k per core on the test CPU):
	// 4k..256k: 20.4 GB/s, 512k: 20.0, 1M: 19.7, no limit: 19.2).
	// 128k: modest, and fewer refills on real (high RTT) links.
	KERNEL_WRITE_BUFSIZE = 128 * 1024,
	LOWAT_SIZE = KERNEL_WRITE_BUFSIZE,
	// sendfile chunk size.
	//SENDFILE_SIZE = KERNEL_WRITE_BUFSIZE,
	//^^^ 128K was ~5% slower than 1M in loopback testing
	SENDFILE_SIZE = 1024 * 1024,

	// After accept() failed with ENFILE etc, don't retry for this long
	ACCEPT_BACKOFF_MS = 100,
	// Connection limit reached and no victim to evict: retry this often
	// (a conn still sending headers may become old enough to evict)
	ACCEPT_FULL_RETRY_MS = 1000,
	// Conn still sending headers is evictable if it's been doing it this long
	// (legitimate clients send headers in one go, in ~one round trip)
	EVICT_HDRS_MIN_AGE_MS = 2 * 1000,
	// Download is evictable if it is older than this, and its average rate
	// is below EVICT_MIN_RATE
	EVICT_SEND_MIN_AGE_SEC = 10,
	EVICT_MIN_RATE = 1024, // bytes/s

	DEFAULT_MAX_CONNS_PER_WORKER = 4 * 1024,
	// ^^^ runtime check usually lowers the above to ~330 (if "ulimit -n 1024")
	// try insanity like "uhttpd -fvv -N999999999" or "uhttpd -fvv --workers 99999"
	// to see how these limits prevent disasters:
	SANITY_LIMIT_CONNS   = 0x40000, // 262144
	SANITY_LIMIT_WORKERS = 0x10000, // 65536

	// Response buffer xbuf[] (per conn):
	// Static responses and errors use the buffer's start: they are
	// bounded by their composition, and _much_ smaller than 8K.
	// CGI: [XBUF_CGI_OFS bytes reserved][CGI headers collected here].
	// CGI output is initially stored at xbuf[XBUF_CGI_OFS...].
	// When CGI finishes generating full headers,
	// [0..XBUF_CGI_OFS) is used to generate response header's start:
	// "HTTP/1.1 <from 'Status:' or generated>\r\nConnection: close\r\n",
	// The resit block is then moved to form one contiguous region to send.
	// If nph-scripts' raw "HTTP/..." output detected, it is sent verbatim
	// starting from XBUF_CGI_OFS.
	XBUF_CGI_OFS = 128,
	XBUF_SIZE = 8 * 1024,

	// CGI environ is constructed in G.envbuf[]:
	// only one CGI starts at a time in a worker, one buffer is enough.
	// Size accounting:
	//  "REQUEST_METHOD=METHOD" (rdbuf's first word)
	//  "SCRIPT_NAME=script_name"
	//  "PATH_INFO=/path_info"
	//  "QUERY_STRING=query"
	// ^^^ these four together are < REQ_BUFSIZE since they all fit into rdbuf[]
	//  "REQUEST_URI=script_name/path_info?query" (the URL, copied once more)
	//  "HTTP_HEADER_NAME=val"       (the header block, copied once more)
	// ^^^ these two are < REQ_BUFSIZE + num_header_lines * (5+sizeof(char*)),
	// "HTTP_" prefix and the envp[] slot is per header
	//
	//  "SCRIPT_FILENAME=/home/script_name"
	// /home/script_name is capped by MAX_SCRIPT_PATH_LEN
	// (we refuse to run the script if its name is longer)
	MAX_SCRIPT_PATH_LEN = 2 * 1024,
	//
	// The space for the rest of variable's names:
	// We allocate 32 bytes per variable with varying values,
	// and precisely account for those which are fixed:
#define CONST_ENVVAR10 "SERVER_SOFTWARE=uhttpd/"BB_VER
#define CONST_ENVVAR11 "GATEWAY_INTERFACE=CGI/1.1"
	FIXED_ENVVAR_COUNT = 11,  // see verification by BUILD_BUG_ON() in cgi_setup_env()
	ENVBUF_SIZE = (0
		+ REQ_BUFSIZE
		+ REQ_BUFSIZE + MAX_HDR_LINES * (5 + sizeof(char*))
		+ MAX_SCRIPT_PATH_LEN
		+ (FIXED_ENVVAR_COUNT - 2) * (32 + sizeof(char*))
		+ sizeof(CONST_ENVVAR10)
		+ sizeof(CONST_ENVVAR11)
		+ 256 // paranoia: I can't count
		+ 15) / 16 * 16, // multiple of 16: do not misalign envbuf[]'s tail
};

enum {
	ST_OK                     = 0x20000-0x20000, // 200 OK
	ST_PARTIAL_CONTENT        = 0x20006-0x20000, // 206 Partial Content
	ST_MOVED_PERMANENTLY      = 0x30001-0x20000, // 301 Moved Permanently
	ST_NOT_MODIFIED           = 0x30004-0x20000, // 304 Not Modified
	ST_BAD_REQUEST            = 0x40000-0x20000, // 400 Bad Request
	ST_FORBIDDEN              = 0x40003-0x20000, // 403 Forbidden
	ST_NOT_FOUND              = 0x40004-0x20000, // 404 Not Found
	ST_RANGE_NOT_SATISFIABLE  = 0x40106-0x20000, // 416 Range Not Satisfiable
	ST_HDRS_TOO_LARGE         = 0x40301-0x20000, // 431 Request Header Fields Too Large
	ST_NOT_IMPLEMENTED        = 0x50001-0x20000, // 501 Not Implemented
	ST_BAD_GATEWAY            = 0x50002-0x20000, // 502 Bad Gateway
	ST_SERVICE_UNAVAILABLE    = 0x50003-0x20000, // 503 Service Unavailable
//	ST_VERSION_NOT_SUPPORTED  = 0x50005-0x20000, // 505 HTTP Version Not Supported
};

struct cgi_limit {
	const char *l_prefix;   // what script names must start with ("" matches all)
	int l_pfx_len;          // strlen()
	unsigned l_limit;       // max concurrent CGIs matching prefix
	unsigned l_timeout_sec; // -t override for matching CGIs (0: use global -t)
};

struct globals {
	int verbose; // must be int (used by getopt32); keep at offset 0 - many users
	ioloop_state_t io;
	// -T: idle timeout, no progress in either direction for this long
	unsigned timeout_us;
	// -k: idle conn, waiting for the next request (0: close after response)
	unsigned idle_us;
	// -I: index file names to try for directories, in this order
	llist_t *index_files;
	// -N: this worker's share of the connection limit
	unsigned max_conns;
	unsigned nconns;
	smallint accepting_paused; // full, not polling listening sockets
	struct accept_conn *accept_conns; // listening sockets
	// -h: document root, for SCRIPT_FILENAME
	const char *home_httpd;
	unsigned home_httpd_len;   // strlen(home_httpd), for the CGI name cap
	// -x: URL prefix under which files are run as CGI
	unsigned cgi_prefix_len;
	const char *cgi_prefix;
	// -t: CGI runtime limit, alarm() seconds (0: off)
	unsigned cgi_timeout_sec;
	// -n: limits on concurrent CGIs (-n NUM[:T[:/PREFIX]], repeated)
	unsigned n_cgi_limits;
	struct cgi_limit *cgi_limits;
	// [n_cgi_limits] running-CGI counters, shared by all workers
	// (mmap'ed before the workers are forked, inherited)
	int *cgi_counts;
//TODO: space the counters one per 64-byte cacheline?
#if ENABLE_FEATURE_UHTTPD_HTTPS
	// Server key/cert loaded once (-C/-K), shared by all workers
	struct tls_server_ctx *server_ctx;
#endif

	// CGI environ construction (see ENVBUF_SIZE):
	// [constructed strings]...[envp[] pointer array][NULL]
	char **envp; // worst-case base of the slot array
	char envbuf[ENVBUF_SIZE];
} FIX_ALIASING;
#define G (*OFFSET_PTR_TO_GLOBALS)
#define INIT_G(envslack) do { \
	SET_OFFSET_PTR_TO_GLOBALS(xzalloc(sizeof(G) + (envslack))); \
} while (0)

enum {
	f_opt_foreground, // f
	h_opt_home_httpd, // h
	p_opt_port      , // p
#if ENABLE_FEATURE_UHTTPD_HTTPS
	s_opt_tls_port  , // s
	C_opt_cert      , // C
	K_opt_key       , // K
#endif
	v_opt_verbose   , // v
	T_opt_net_tmout , // T
	k_opt_idle_tmout, // k
	A_opt_keepaive  , // A
	I_opt_indexname , // I
	N_opt_maxconn   , // N
	n_opt_cgi_max   , // n
	x_opt_cgi_pfx   , // x
	t_opt_cgt_tmout , // t
	D_opt_no_dirlist, // D
	OPT_FOREGROUND  = 1 << f_opt_foreground,
	OPT_NO_DIRLIST  = 1 << D_opt_no_dirlist,
};

//
// Client connection
//
enum {
	CS_READ_REQ,    // reading request line + headers
	CS_SEND_HDRS,   // sending xbuf[] (set_up_response_in_xbuf() wrote the head)
	CS_SEND_FILE,   // sendfile() from the file
	CS_CGI_HDRS,    // CGI: collecting its output headers at xbuf[XBUF_CGI_OFS]
	CS_CGI_SEND,    // CGI: sending the response from xbuf[] (head + block: one region)
};

enum {
	METHOD_UNKNOWN, // other methods are only run as CGI
	METHOD_GET,
	METHOD_HEAD,
};

// Two flows:
// Static: f12.read_fd = socket (f12.write_fd = -1: requests go to our
// parser), f21.write_fd = socket, f21.read_fd = file being sent, or -1
// (it's never polled: regular files can't be, it's sendfile()'s source).
// CGI: f12 also writes the body to CGI's stdin pipe, f21 also reads
// CGI's stdout pipe (f21.read_fd).
// The conn owns the fds: ioloop_flow21_drop_read_fd(c) closes the file,
// conn_close_fds_remove_and_free() closes everything.
// One timer (12 flow's): idle timeout, re-armed on progress in either direction.
typedef struct http_conn {
	STRUCT_CONNECTION
	smallint state;
	smallint method;        // METHOD_XXX
	smallint persistent;    // conn continues after this response
	smallint drain_net_input;// we stopped reading early: drain input before close
	smallint evicted;       // chosen as eviction victim, closes on its timer
	unsigned request_start_us; // when the first bytes of current request arrived
	unsigned response_start_sec; // (sec: slow downloads can take hours)
	off_t content_length_from_peer; // request body bytes not yet written to the CGI's stdin. < 0 if "Content-Length:" was not specified
	off_t response_sent;    // bytes of current response written to socket
	off_t file_ofs;
	off_t file_end;
	int cgi_n_idx;          // -n: spec index charging this conn's CGI, -1: none
	unsigned cgi_timeout_us;// from -t SEC, or from -n per-prefix -t override
	unsigned rdlen;         // bytes in rdbuf[]
	unsigned xlen;          // bytes valid in xbuf[] (see XBUF_SIZE)
	unsigned xsent;         // of them: the first byte not yet sent

// Scan state of rdbuf[] request headers or CGI output headers in xbuf[].
// We scan the buffer on every read; without remembering the position
// we'd rescan the same bytes again and again.
// When to re-init: every time when state is set to CS_READ_REQ or CS_CGI_HDRS.
	unsigned hdr_pos;       // offset of current (maybe still incomplete) line
	unsigned hdr_linecnt;   // complete lines seen so far, empty terminator line excluded

#if ENABLE_FEATURE_UHTTPD_HTTPS
	tls_state_t *tls;       // non-NULL for HTTPS connections
#endif
	char ipstr[DOTTED_IP_STR_SIZE];
	char rdbuf[REQ_BUFSIZE] ALIGN8;
	char xbuf[XBUF_SIZE];
} http_conn_t;

#define STRNCASECMP(a, str) strncasecmp((a), (str), sizeof(str)-1)
#define STRNCMP(a, str)     strncmp((a), (str), sizeof(str)-1)

// Progress was made: restart idle timer
static void refresh_conn_close_deadline(http_conn_t *c)
{
	unsigned us = G.timeout_us; // -T SEC
	// While a CGI is in flight (a pipe to it is still open), -t SEC,
	// not -T, is the bound for "nothing happens": a CGI may compute,
	// or wait for its stdin, for up to -t SEC with no network traffic.
	// (-t also bounds its total runtime, - t 0 disables _that_,
	// but -t 0 "CGI timeouts off" still has -T SEC between writes.
//^^^Why? Imagine a CGI which implements a "tail -F logfile"-like
//functionality. Why do we require it to _periodically_ generate output
//(even if "number of running CGIs" cap is not exceeded)?
//Why we do not allow it to pause for many minutes?
	// When only the CGI's buffered output remains
	// (its pipes are closed, we may just be draining to a slow client),
	// revert to plain -T.
	if (c->state >= CS_CGI_HDRS
	 && (c->f21.read_fd >= 0 || c->f12.write_fd >= 0)
	) {
		// -t SEC (maybe per-PREFIX via -n), 0: off
		unsigned t = c->cgi_timeout_us;
		// If it's larger than -T, use it
		if (t > us)
			us = t;
	}
	ioloop_set_timer12(c, us); // postpone conn close by -T or -t SEC
}

// The CGI relay on this conn is over (response completed, or conn closed):
// give back its -n slot. The counter is shared by all workers.
// We deliberately release when the *relay* ends, not when the CGI process
// exits: we don't track CGI pids (we use auto-reap + alarm()).
// The release must saturate (can't go below zero): the master resets all
// counts when a worker dies (see run_master()), be ready for this possibility
static void release_cgi_slot(http_conn_t *c)
{
	if (c->cgi_n_idx >= 0) {
		int *cnt = &G.cgi_counts[c->cgi_n_idx];
		atomic_dec_if_not_zero(cnt);
		c->cgi_n_idx = -1;
	}
	c->cgi_timeout_us = 0;
}

static void resume_all_listening_sockets(void);

// Frees c
static int close_conn_return_minus_1(http_conn_t *c, int rst)
{
	release_cgi_slot(c); // -n: our CGI (if any) is over with this conn
#if ENABLE_FEATURE_UHTTPD_HTTPS
	if (c->tls) {
		if (!rst && c->tls->handshake_step == TLS_HANDSHAKE_STEP_DONE)
			tls_send_close_notify(c->tls); // best effort, one flush try
		tls_free_state(c->tls);
		c->tls = NULL;
	}
#endif
	if (rst) {
		// Send RST, discard unsent data. Plain close() would send FIN
		// and the kernel would keep trying to send buffered data
		// (orphaned socket), still pinning memory.
		static const struct linger l = { .l_onoff = 1, .l_linger = 0 };
		setsockopt(c->f12.read_fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
	}
	dbg("close fd:%d RST:%d", c->f12.read_fd, rst);
	conn_close_fds_remove_and_free((connection_t*)c); // closes socket and file
	G.nconns--;
	if (G.verbose >= 3)
		bb_error_msg("%s, active:%u", rst ? "RST" : "closed", G.nconns);
	if (G.accepting_paused) // we were full: not anymore, accept again
		resume_all_listening_sockets();
	return -1; // our callers usually also return this, help them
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
	// Unknown: send no Content-Type at all. Browsers then sniff the content
	// (e.g. firefox plays .mp4), with "application/octet-stream"
	// they offer to download instead.
	return NULL;
}

// The only date format HTTP lets us send (RFC 9110 "IMF-fixdate",
// inherited from 1982 e-mail): "Sun, 06 Nov 1994 08:49:37 GMT".
// (Day and month names are English: we set LC_TIME to "C")
#define Date_DATEFMT "Date: %a, %d %b %Y %H:%M:%S GMT"
#define DATEFMT (Date_DATEFMT + 6)
static char *format_http_date(char *buf, const char *fmt, time_t t)
{
	int n = strftime(buf, 6 + HTTP_DATE_BUFSIZE, fmt, gmtime(&t));
	return buf + n;
}

// Fill xbuf[0..) with response headers, switch to CS_SEND_HDRS:
// stop reading requests, start sending.
// If c->f21.read_fd >= 0, body is sent from it after headers.
// extra_hdr: more header lines (each ending in "\r\n"), or "" (not NULL).
static void set_up_response_in_xbuf(http_conn_t *c, unsigned status, const char *mime,
		off_t len, const char *extra_hdr)
{
	uint32_t v32;
	char *p;

	STORE_ALIGNED64_STR(c->xbuf, "HTTP/1.1");
	// status 431 is encoded as 0x40301-0x20000
	v32 = status + 0x20323030; // " 200"
	*(uint32_t*)(c->xbuf + 8) = SWAP_BE32(v32);
	// space after code is mandatory: the syntax is "HTTP/1.1 404 [Not Found]"
	STORE_ALIGNED32_STR(c->xbuf + 8 + 4, " \r\n");
	p = c->xbuf + 8 + 4 + 3;

	// 401 needs WWW-Authenticate
	// 405 needs Allow
	// 407 needs Proxy-Authenticate
	// 426 needs Upgrade
	// For a byte-range 416, Content-Range is recommended.
	if (status == ST_RANGE_NOT_SATISFIABLE)
		goto add_extra; // 416: needs to show "Content-Range:" (it is in extra_hdr)
	if (status < 0x40000-0x20000) { // skip "Date:", etc, generation for errors
		// Date: response time (clients compute ages from it)
		p = format_http_date(p, Date_DATEFMT, time(NULL)); // slow...
		*p++ = '\r';
		*p++ = '\n';
		// Content-Type: how to interpret the body (omitted if unknown)
		if (mime)
			p += sprintf(p, "Content-Type: %s\r\n", mime);
 add_extra:
		p = stpcpy(p, extra_hdr);
	}
	// Content-Length: where the body ends (persistent conns need it).
	if (status != ST_NOT_MODIFIED	// not for "304 Not modified": it would have to be the full file's length
	 && (c->persistent || len != 0) // if we close the conn with no body, formatting and sending "CL: 0" is a waste of cycles and bandwidth
	) {
		p += sprintf(p, "Content-Length: %"OFF_FMT"d\r\n", len);
	}
	// Send "Connection: close" if we close after this response
// Can use (c->persistent || len == 0) condition instead: closed connection with len=0 does not strictly need "Connection: close" - it's obvious to client by seeing 0 bytes before EOF
	p = stpcpy(p, c->persistent ? "\r\n" : "Connection: close\r\n" "\r\n");

	c->xlen = p - c->xbuf;
	if (G.verbose >= 4)
		bb_error_msg("R:'%.*s'", (int)c->xlen, c->xbuf);
	c->xsent = 0;
	c->state = CS_SEND_HDRS;
	c->response_start_sec = monotonic_sec();
	c->response_sent = 0;
	// (Polling is set by http_send_to_net())
}

static void set_up_error_in_xbuf(http_conn_t *c, int status)
{
	ioloop_flow21_drop_read_fd(c); // no file to send (NOP if none)
	set_up_response_in_xbuf(c, status, /*mime*/ NULL, /*len*/ 0, /*extra_hdr*/ "");
}

//TODO: reject raw (unencoded) control chars (other than CR, LF, TAB)
//in header VALUES and in the request line's method: header NAMES are
//now validated+upcased by get_line(), path_decode_in_place() checks
//the URL. A raw NUL etc in a value lands in the CGI env as-is
//(sprintf "%s" cuts at it - not a framing hazard, just ugly).

// Returns:
// >0: length of request line + headers (incl. the empty line).
// 0: not complete yet.
// Accepts both CRLF and bare LF line ends.
// Also counts lines in c->hdr_linecnt - callers may bail out on too many.
static unsigned find_end_of_headers(http_conn_t *c, const char *buf, unsigned len)
{
	int n;

	while ((n = len - c->hdr_pos) > 0) { // c->hdr_pos < len?
		unsigned linelen;
		const char *line = buf + c->hdr_pos;
		const char *nl = memchr(line, '\n', n);

		if (!nl) {
			// The last line is not complete yet
			break;
		}
		c->hdr_pos = nl + 1 - buf; // points past '\n'
		linelen = nl - line;
		if (linelen == 0 || (linelen == 1 && nl[-1] == '\r')) {
			// Empty line: the header block ends here
			return c->hdr_pos;
		}
		c->hdr_linecnt++;
	}
	return 0;
}

// NUL-terminate the line at *pp (stripping CR), advance *pp to the next one.
// hdr_name: this line is a "NAME: value" header line: upcase NAME in place
// and validate it. Only letters, digits, '-', '.', '_' pass
// (stricter than RFC 9110: !#$%&'*+^`|~ are legal chars too,
// but look more like a shell attack than a legit header name).
// Space/tab before ':' - RFC says to reject,
// folded lines (start with a space), control chars and 0x7F+ also reject.
// A NAME without ':' rejects. NAME can't be empty.
// Returns NULL on bad NAME, or if line has NULs.
// Else returns the pointer to next line's start.
// The empty line (end of the header block) is accepted: returned ptr points to NUL.
static char *get_line(char **pp, smallint hdr_name)
{
	char *s = *pp;
	char *p = s;

	if (hdr_name) {
		while (1) {
			unsigned char ch = *p;
			// a-z becomes A-Z, A-Z stays - test for either
			unsigned char uch = ch & ~0x20;

			if ((unsigned char)(uch - 'A') <= 'Z' - 'A') {
				if (ch != uch)
					*p = uch; // store only if modified
				p++;
				continue;
			}
			if (ch < '-') { // 00..2C: reject (unless it's empty line)
				// NUL, control chars, space, !"#$%&'()*+,
				// all bad in a name.
				// (RFCs allow !#$%&'*+ but we don't, looks dangerous.)
				// CR/LF as the *first* bytes is the empty line
				// (end of the header block): special-case this.
				if (p == s
				 && (ch == '\n'                    // we accept "\n" too
				  || (ch == '\r' && p[1] == '\n')) // "\r\n" per protocol
				) {
					goto is_empty_line;
				}
				return NULL;
			}
			if (ch == '/') // 2F: reject
				return NULL;
			if (ch < ':') { // '-','.',0-9: 2D,2E,30..39: accept verbatim
//NB: if you allow more than '.' and '-' in names here, change cgi_setup_env() accordingly
				p++;
				continue;
			}
			if (ch == ':') // 3A (directly after ch < ':' check, saves code)
				break; // the name ends
			if (ch == '_') { // 5F: accept verbatim (rare, but is used IRL)
				p++;
				continue;
			}
			return NULL; // BTW: ^|~ aka 5E,7C,7E are valid per RFCs too, but look more like shell attack than legitimate headers
		}
		if (p == s)
			return NULL; // ": value": the name is empty
	}
 is_empty_line: ;
	// The '\n' is necessarily after the (valid, or absent) name -
	// continue the scan from where the name scan stopped.
	// find_end_of_headers() guarantees '\n' exists,
	// however it does not check that there were no NULs before \n!
	p = strchr(p, '\n');
	if (!p) // NUL found instead?
		return p; // NULL
	*pp = p + 1;
	if (p != s && p[-1] == '\r')
		p--;
	*p = '\0';
	if (G.verbose >= 4)
		bb_error_msg("H:'%s'", s);
	return s;
}

// CGI

static int close_conn_or_switch_to_reading_next_req(http_conn_t *c);
static int http_send_to_net(void *this);
static int http_recv_from_net(void *this);

// Does this (decoded) URL fall under the CGI prefix (-x)?
static int url_is_cgi(const char *url)
{
	unsigned len = G.cgi_prefix_len;
	// (empty prefix: CGI disabled)
	if (len == 0 || strncmp(url, G.cgi_prefix, len) != 0)
		return 0;
	return url[len] == '/';
}

// Set polling for a conn running a CGI, from its current state
static int cgi_set_polling_return_0(http_conn_t *c)
{
	/* Request body: socket -> CGI stdin. Stop reading when rdbuf[]
	 * is full (CGI is not consuming it: backpressure) or the whole
	 * body is buffered (content_length_from_peer counts body bytes
	 * not yet written to the CGI's stdin, rdlen of them are buffered) */
	ioloop_want_read12(c, c->f12.read_fd >= 0
			&& c->content_length_from_peer > (off_t)c->rdlen
			&& c->rdlen < sizeof(c->rdbuf));
	ioloop_want_write12(c, c->f12.write_fd >= 0 && c->rdlen != 0);
	/* Response: CGI stdout -> socket. Stop reading CGI output while
	 * its buffer is full (a slow client applies backpressure
	 * all the way to the CGI) */
	ioloop_want_read21(c, c->f21.read_fd >= 0
			&& c->xlen < XBUF_SIZE);
	ioloop_want_write21(c, c->xsent < c->xlen
#if ENABLE_FEATURE_UHTTPD_HTTPS
		// TLS: not-yet-flushed records count as "unsent" too
		|| (c->tls && c->tls->out_queue_size != 0)
#endif
	);
	return 0;
}

// rdbuf[] -> CGI's stdin (the request body), with backpressure
static int cgi_write_stdin(void *this)
{
	http_conn_t *c = this;
	ssize_t n;

	for (;;) {
		if (c->rdlen != 0 && c->content_length_from_peer > 0) {
			unsigned len = c->rdlen;

			// rdbuf[] may also hold a pipelined request behind the body
			if (len > c->content_length_from_peer)
				len = c->content_length_from_peer;
			n = safe_write(c->f12.write_fd, c->rdbuf, len);
			if (n < 0) {
				if (errno == EAGAIN)
					goto set_polling;
				// EPIPE: the CGI has closed its stdin.
				// The CGI may still be alive and generate output.
				// Drop the data we tried to write to CGI.
				n = len;
			}
			c->content_length_from_peer -= n;
			c->rdlen -= n;
			memmove(c->rdbuf, c->rdbuf + n, c->rdlen);
			// If rdlen is nonzero yet:
			//  content_length_from_peer is zero,
			//  rdbuf[] now holds next pipelined request.
			// If rdlen become zero:
			//  rdbuf[] is empty.
			//  If content_length_from_peer is NOT zero,
			//  there is still data for CGI not yet read from network!
			refresh_conn_close_deadline(c);
//TODO: do we really drop conns after -T SEC even if they are for CGI, not for a file?
		}
		if (c->content_length_from_peer <= 0) {
			if (c->f12.write_fd >= 0) {
				// The body is fully forwarded (or there is none):
				// the CGI sees EOF on its stdin
				ioloop_flow12_drop_write_fd(c);
			}
		}
#if ENABLE_FEATURE_UHTTPD_HTTPS
		// TLS: more body bytes may be waiting in the clear window
		// while the socket itself is idle (a record can hold more
		// than rdbuf's free space): pull them now that we have room
		else if (c->tls
		 && c->f12.read_fd >= 0
		 && c->content_length_from_peer > c->rdlen
		 && c->rdlen < sizeof(c->rdbuf)
		) {
///subtract
			unsigned space = sizeof(c->rdbuf) - c->rdlen;
			off_t may_read = c->content_length_from_peer - c->rdlen;
			if (space > may_read)
				space = may_read;
			n = tls_read(c->tls, c->rdbuf + c->rdlen, space);
			if (n == TLS_WANT_READ)
				break; // nothing more to pull now
			if (n > 0) {
				c->rdlen += n;
				refresh_conn_close_deadline(c);
				continue; // forward what we just pulled
			}
			// n == 0 (EOF) or TLS_FATAL: the body is short.
			// Mirror the plain-path EOF handling.
			ioloop_flow12_drop_read_fd(c);
			c->content_length_from_peer = c->rdlen;
			c->persistent = 0;
			if (c->rdlen == 0)
				ioloop_flow12_drop_write_fd(c);
		}
#endif
		break;
	}
 set_polling:
	return cgi_set_polling_return_0(c); // 0
}

#if 0
//Needs more careful work wrt page sizes, not fixed 4K.
//Needs real performance testing.
//Shows good results under "uhttpd-memstress 2000" (use MADV_DONTNEED to see it)
static void tell_kernel_we_dont_need_this(void *addr, int len)
{
	uintptr_t base = (uintptr_t)addr;
	unsigned adv = (- base) & 0xfff;
	addr += adv;
	len -= adv;
	len &= ~0xfff;
	if (len <= 0)
		return;
	// MADV_DONTNEED drops pages immediately.
	// MADV_FREE drops pages only under memory pressure,
	// otherwise they are not touched: we save time and L1 by not needlessely clearing-to-zero.
	madvise(addr, len, MADV_FREE);
}
#else
#define tell_kernel_we_dont_need_this(addr, len) ((void)0)
#endif

// Send the CGI response from xbuf[] (our head + the CGI's output,
// one contiguous region - see XBUF_SIZE). If the drain completed a
// chunk, counters restart for the next one.
// Returns:
// 1: all sent
// 0: wait until the socket is writable
// <0: c is freed
static int cgi_send_to_net(http_conn_t *c)
{
	int n;

	// Send the contiguous response region, xbuf[xsent..xlen).
	// (For HEAD requests the read side simply never lets body
	// bytes into the region - it discards them as they arrive.
	// Nothing in this function needs to know about HEAD)
	n = c->xlen - c->xsent;
#if ENABLE_FEATURE_UHTTPD_HTTPS
	if (c->tls) {
		int r;
		// tls_write() performs tls_write_flush() even if called with zero size - need this effect here
		// tls_write() consumes whole region at once (even if returns TLS_WANT_WRITE)
		r = tls_write(c->tls, c->xbuf + c->xsent, n); // n == 0 is ok
		if (r == TLS_FATAL)
			goto abort;
		refresh_conn_close_deadline(c);
		c->response_sent += n;
		// One chunk fully sent (head + block/body): restart counters
		c->xsent = c->xlen = 0;
		if (r == TLS_WANT_WRITE)
			goto wait;
		goto check_cgi_stdout;
	}
#endif
	if (n > 0) {
		n = safe_write(c->f21.write_fd, c->xbuf + c->xsent, n);
		if (n < 0) {
			if (errno == EAGAIN)
				goto wait;
			goto abort;
		}
		refresh_conn_close_deadline(c);
		c->response_sent += n;
		c->xsent += n;
	}
	if (c->xsent == c->xlen) {
		// One chunk fully sent (head + block/body): restart
		// counters at the buffer's start for the next chunk
		c->xsent = c->xlen = 0;

 IF_FEATURE_UHTTPD_HTTPS(check_cgi_stdout:)
		// The pages of [rdbuf's unread tail; all of xbuf] are dead,
		// only [0..rdlen) may hold a pipelined request.
		// Sanity: check that [rdbuf][xbuf] is a contiguous region
		BUILD_BUG_ON(offsetof(http_conn_t, xbuf) - offsetof(http_conn_t, rdbuf) != REQ_BUFSIZE);
		tell_kernel_we_dont_need_this(c->rdbuf + c->rdlen, REQ_BUFSIZE - c->rdlen + XBUF_SIZE);

		if (c->f21.read_fd < 0) // CGI's stdout is closed (EOF was seen)?
			return 1; // yes - then response is complete
	}
 wait:
	// More CGI output may still come
	return cgi_set_polling_return_0(c); // 0
 abort:
	return close_conn_return_minus_1(c, /*RST:*/ 1); // -1
}

/* The CGI's header block is at xbuf[XBUF_CGI_OFS .. XBUF_CGI_OFS+hdrlen)
 * (terminated by an empty line), body bytes may already follow it
 * (up to xlen). Build our response head in the reserved xbuf[0..OFS)
 * area (status line from "Status:" or generated, maybe
 * "Connection: close"), remove what must not be relayed to the client,
 * slide the [block|body] flush behind the head,
 * and switch the conn to CS_CGI_SEND. nph output: not touched at all.
 */
static void cgi_parse_headers(http_conn_t *c, unsigned hdrlen)
{
	char *p, *q;
	char *end;
	char *status_line;
	char *status_val;
	char *status_line_end;
	smallint have_location;
	smallint have_content_len;
	smallint have_connection;
	// The headers are known to be complete (there is terminating empty line)

	if (c->method == METHOD_HEAD) {
		// HEAD: body bytes must never be sent. Forget the ones
		// which arrived together with the header block here;
		// cgi_read_stdout() discards the ones arriving later.
		// (nph scripts' raw HTTP header block is still passed
		// through below - today's empty-for-HEAD was a bug)
		// From here on, every byte in [xsent..xlen) is to send:
		// nothing downstream needs to know what a HEAD is
		c->xlen = XBUF_CGI_OFS + hdrlen;
	}

	// nph- script: speaks raw HTTP itself, pass it through verbatim.
	// (No head of ours, nothing to strip or move: counters already
	// describe the block: xlen/xsent start at XBUF_CGI_OFS)
	if (strncmp(c->xbuf + XBUF_CGI_OFS, "HTTP/", 5) == 0) {
		c->persistent = 0;
		goto relay_all;
	}
	status_line = NULL;
	have_location = 0;
	have_content_len = 0;
	have_connection = 0;
	p = c->xbuf + XBUF_CGI_OFS;
	end = p + hdrlen;
	while (p < end) {
		char *nl = strchr(p, '\n'); // can't run off buffer: '\n' exists
		if (!status_line && STRNCASECMP(p, "Status:") == 0) {
			// "Status: 302 Moved"
			char *val = skip_whitespace(p + 7);
			if (isdigit(val[0]) && isdigit(val[1]) && isdigit(val[2])) {
				status_line = p;
				status_val = val;
				status_line_end = nl;
			}
		} else
		if (STRNCASECMP(p, "Content-Length:") == 0)
			have_content_len = 1;
		else
		if (STRNCASECMP(p, "Connection:") == 0)
			have_connection = 1;
		else
		if (STRNCASECMP(p, "Location:") == 0)
			have_location = 1;
		p = nl + 1;
	}

	// Create response's 1st line in the reserved head area
	// (status text is clamped below: the head fits XBUF_CGI_OFS)
	STORE_ALIGNED64_STR(c->xbuf + 0, "HTTP/1.1");
	c->xbuf[8] = ' ';
	q = c->xbuf + 9;
	if (status_line) {
		// Inserted status must not make newly generated header block
		// overwrite CGI's output at xbuf[XBUF_CGI_OFS].
		// How much space, max, can be already taken?
		const int taken = sizeof("HTTP/1.1 ""\r\nConnection: close\r\n");
		unsigned len = status_line_end - status_val;
		if (status_line_end[-1] == '\r')
			len--;
		if (len > XBUF_CGI_OFS - taken)
			len = XBUF_CGI_OFS - taken; // this is what we can safely fit
		strncpy(q, status_val, len);
		q += len;
		// "Status:" line is not relayed: remove it
		// (status_line_end is at the '\n': strip begins past it)
		status_line_end++;
		memmove(status_line, status_line_end,
				(c->xbuf + c->xlen) - status_line_end);
		c->xlen -= status_line_end - status_line;
	} else
	if (have_location) // "Location:" without "Status:"
		q = stpcpy(q, "302 "); // "Found"
	else
		q = stpcpy(q, "200 "); // "OK"
	*q++ = '\r';
	*q++ = '\n';

	// The conn stays persistent only if the CGI told the body's size
	if (!have_content_len || have_connection || !c->persistent) {
		c->persistent = 0;
		if (!have_connection) // if the CGI sent its own, it governs, else:
			q = stpcpy(q, "Connection: close\r\n");
	}
	// The block is at [XBUF_CGI_OFS..xlen): slide it flush behind
	// the head -> the whole response is one contiguous region
	memmove(q, c->xbuf + XBUF_CGI_OFS, c->xlen - XBUF_CGI_OFS);
	c->xlen -= XBUF_CGI_OFS - (q - c->xbuf);
	c->xsent = 0;
	if (G.verbose >= 4)
		bb_error_msg("R:'%.*s'", (int)c->xlen, c->xbuf);

 relay_all:
	c->state = CS_CGI_SEND;
	c->response_start_sec = monotonic_sec();
	c->response_sent = 0;
}

/* The CGI failed before producing a complete header block.
 * (No buffer freeing: xbuf[] is part of the conn.
 * The collected garbage block is simply abandoned: set_up_*()
 * resets xlen/xsent for the error head and it is never sent) */
static int cgi_send_BAD_GATEWAY_to_net(http_conn_t *c)
{
	c->persistent = 0;
	set_up_error_in_xbuf(c, ST_BAD_GATEWAY);
	return http_send_to_net(c); // 0 or -1
}

// CGI's stdout -> xbuf[] (see XBUF_CGI_OFS). Returns < 0 if c is closed and freed
static int cgi_read_stdout(void *this)
{
	http_conn_t *c = this;
	int rc;
	ssize_t n;

	n = safe_read(c->f21.read_fd,
			c->xbuf + c->xlen,
			XBUF_SIZE - c->xlen);
	if (n <= 0) {
		if (n < 0 && errno == EAGAIN)
			return 0;
		// EOF or error: the CGI is done
		ioloop_flow21_drop_read_fd(c);
		if (c->state == CS_CGI_HDRS) {
			// No complete header block: nothing to send.
			// (Also covers "CGI produced no output")
			if (G.verbose >= 2)
				bb_simple_error_msg("CGI incomplete header");
			return cgi_send_BAD_GATEWAY_to_net(c); // 0 or -1
		}
		if (c->xsent == c->xlen) {
			// Response head was sent, the body is complete
			if ((rc = close_conn_or_switch_to_reading_next_req(c)) < 0)
				return rc; // -1
			// Persistent: look for a pipelined next request
			return http_send_to_net(c); // 0 or -1
		}
		/* The rest of the response is still buffered:
		 * cgi_send_to_net() finishes it, then close_conn_or_switch_to_reading_next_req() */
		return cgi_set_polling_return_0(c); // 0
	}
	/* HEAD requests: the body (if any) is not relayed - xlen stays
	 * put, each read simply overwrites the same dead-space spot.
	 * The read above must still happen: the CGI has to be able to
	 * finish (not block on its stdout pipe and die of its own -t
	 * alarm). The EOF branch above completes the response (xsent==xlen) */
	if (c->method != METHOD_HEAD)
		c->xlen += n;
	refresh_conn_close_deadline(c);
	if (c->state == CS_CGI_HDRS) {
		unsigned hdrlen = find_end_of_headers(c,
				c->xbuf + XBUF_CGI_OFS,
				c->xlen - XBUF_CGI_OFS);
		if (hdrlen == 0) {
			// Headers are not complete yet
			if (c->xlen != XBUF_SIZE) {
				return cgi_set_polling_return_0(c); // 0
			}
			// Header block does not fit: bail out
			if (G.verbose >= 2)
				bb_simple_error_msg("CGI headers too big");
			return cgi_send_BAD_GATEWAY_to_net(c); // 0 or -1
		}
		// Have complete headers
		cgi_parse_headers(c, hdrlen);
	}
	// Send what we have (optimistic write).
	// (Can't be "all sent" here: the CGI's stdout is still open)
	return cgi_send_to_net(c);
}

/* Build the environment for a CGI: a copy of ours, plus CGI-specific
 * variables and HTTP_* copies of the request headers (name uppercased,
 * non-alphanumeric chars become '_', "Content-Type" gets no HTTP_ prefix;
 * same as httpd).
 * Built in G.envbuf[]: strings grow from the buffer's start,
 * the envp[] pointer array grows up from its worst-case base
 * at the buffer's end (the belt after the build checks that
 * the strings do not cross into the slot array's reservation -
 * the ENVBUF_SIZE accounting says so). The result is G.envp[],
 * the NULL-terminated pointer array for execve().
 * Nothing is malloc'ed: can't fail.
 * NB: a worker is single-threaded: only one CGI starts at a time,
 * the next one simply overwrites everything.
 */
static void cgi_setup_env(http_conn_t *c,
		const char *script_name, // "/cgi-bin/x.cgi"
		const char *path_info,   // "foo/bar": no leading '/'
		const char *query,       // "" if none
		char *ver)               // "HTTP/1.1"
{
	char **e;
	char *p;
	char *s;
	char *hdr;
	unsigned i;

	// The result: G.envp[...] - the NULL-terminated pointer array
	// (worst-case base computed in main()) for execve()
	e = G.envp;
	p = G.envbuf;

	// Request header lines sit in c->rdbuf[] right after the request
	// line ("METHOD\0url\0ver\0..."), NUL-terminated by get_line().
	// A "\r\n" line end leaves its '\n' behind the NUL; the blank
	// line's NUL ends them
	hdr = ver + strlen(ver) + 1;

#define ENVV(...) do { *e++ = p; p += 1 + sprintf(p, __VA_ARGS__); } while (0)
#define ENVC(str) do { *e++ = p; p += sizeof(str); } while (0)
	// CGI vars first: getenv() returns the first match)
// RFC 3875:
// This specification does not distinguish between zero-length (NULL)
// values and missing values.  For example, a script cannot distinguish
// between the two requests http://host/script and http://host/script?
// as in both cases the QUERY_STRING meta-variable would be NULL.
// ...
// An optional meta-variable may be omitted (left unset) if its value is
// NULL.
	// the method is the NUL-terminated string at c->rdbuf[0])
	ENVV("REQUEST_METHOD=%s", c->rdbuf); // 1
	ENVV("SCRIPT_NAME=%s", script_name); // 2
	if (*path_info)
		ENVV("PATH_INFO=/%s", path_info); // 3
	else // (why do we do this?)
		ENVV("PATH_INFO=");
// The server MUST set this variable; if the Script-URI does not include
// a query component, the QUERY_STRING MUST be defined as an empty
// string ("").
	ENVV("QUERY_STRING=%s", query); // 4
	// decoded path + query, not the raw request line
// Not mentioned in RFC 3875, but common:
	ENVV("REQUEST_URI=%s%s%s%s%s", script_name,
			*path_info ? "/" : "", path_info,
			*query ? "?" : "", query); // 5
	if (c->content_length_from_peer >= 0)
		ENVV("CONTENT_LENGTH=%llu", (unsigned long long)c->content_length_from_peer); // 6
// Not mentioned in RFC 3875, but common:
	if (G.home_httpd[0] == '/') // required by PHP in CGI mode
		ENVV("SCRIPT_FILENAME=%s%s", G.home_httpd, script_name); // 7
	ENVV("SERVER_PROTOCOL=%s", ver); // 8
	if (c->ipstr[0])
		ENVV("REMOTE_ADDR=%s", c->ipstr); // 9
	ENVC(CONST_ENVVAR10); // SERVER_SOFTWARE=...   10
	ENVC(CONST_ENVVAR11); // GATEWAY_INTERFACE=... 11
	BUILD_BUG_ON(FIXED_ENVVAR_COUNT != 11);
// SERVER_PORT
// Note that this variable MUST be set, even if the port is the default
// port for the scheme and could otherwise be omitted from a URI.
// [How about "no"?]
// SERVER_NAME
// The SERVER_NAME variable MUST be set to the name of the server host
// to which the client request is directed.
// [RFC says it can be name, IPv4, or [IPv6] - with brackets!]
// CONTENT_TYPE
// The server MUST set this meta-variable if an HTTP Content-Type field
// is present in the client request header.
// [cgi_setup_env() handles this by special-casing that header]

	// HTTP_* copies of the request headers. The lines are in rdbuf[],
	// which is discarded after this: transform them in place
	s = hdr;
	while (*s) {
		char *colon;
		char *cp;
		const char *fmt = "HTTP_%.*s=%s";

		if (*s == '\n') { // the previous line ended "\r\n"
			s++;
			continue;
		}
		if (STRNCMP(s, "CONTENT-TYPE:") == 0)
			fmt += 5; // no HTTP_ prefix
		// Map the name in place, and find its end - in one walk.
		// Names arrive upcased and validated ("NAME:" form), ':'
		// always exists, and only '-' and '.' can remain in a name
		// which need mapping (everything else there is [A-Z0-9_]).
		colon = s;
		while (*colon != ':') {
//NB: if get_line() changed to allow more than '.' and '-' in names, this needs changing:
			if (*colon < '0') // i.e. '.' or '-'
				*colon = '_';
			colon++;
		}
		*e++ = p;
		cp = skip_whitespace(colon + 1);
//NB: according to protocol, trailing whitespace is not part of header's value.
//we can go to end = cp + strlen(cp) and truncate this whitespace, if any.
//But do we care enough?
		p += 1 + sprintf(p, fmt, (int)(colon - s), s, cp);
		s = cp + strlen(cp) + 1;
	}
	// Sanity check
	if (p > (char*)G.envp)
		bb_error_msg_and_die("BUG: envbuf[] overflow");
	// The rest of our environment (PATH etc)
	if (environ)
		for (i = 0; environ[i] != NULL; i++)
			*e++ = environ[i];
	*e = NULL;
	return;
#undef ENVV
}

// -n: which limit applies to this script?
// Longest PREFIX match wins; "" in a spec matches every script
// (that's the "-n NUM" given without a PREFIX).
// -1 if -n was not given: callers treat it as "no limit".
//
// PREFIX may name one script ("/cgi-bin/cgit"), or a directory
// ("/cgi-bin/" or "/cgi-bin"). The match ends on a URL component
// boundary: "/cgi-bin/cgit" does not match "/cgi-bin/cgit2.cgi",
// it matches only that exact name, or a path below it ("/cgi-bin/cgit/x.cgi").
// This lets an entire CGI *application* be limited with one option -
// apps deployed as many fat scripts in one directory are the reason
// -n exists, e.g. bugzilla: ~20 perl .cgi scripts, each spawning its
// own (tens of MB) interpreter process:
//   uhttpd -n 8:60:/bugzilla/ -n 2:300:/bugzilla/process_bug.cgi
// (at most 8 bugzilla CGIs at once - but batch jobs capped at 2,
// with their own larger -t; scripts not matched by any PREFIX are
// governed by the "-n NUM" option given without one, if any).
// NB: a PREFIX which matches no script (e.g. a typo) simply does
// nothing: -n never turns into a refusal because of a bad PREFIX.
static int find_cgi_limit(const char *script_name)
{
	int i;
	int best = -1;
	int best_len = 0;

	for (i = 0; i < G.n_cgi_limits; i++) {
		const char *pfx = G.cgi_limits[i].l_prefix;
		int len = G.cgi_limits[i].l_pfx_len;

		if (len >= best_len
		 && strncmp(script_name, pfx, len) == 0 // 1 "/c/pathxyz" matches "-n ...:/c/path"
		 && (0 /*len == 0*/                     // 2 plain "-n LIMIT", prefix is "", everything matches this (no need to check separately, caught by check #4)
		    || script_name[len] == '\0' // 3 exact match
		    || script_name[len] == '/'  // 4 "/c/path/xyz" matches "-n ...:/c/path"
		    || pfx[len-1] == '/'        // 5 "/c/path/xyz" matches "-n ...:/c/path/"
		    )
		) {
			best = i;
			best_len = len; // of equal lengths, the last -n wins [rationale?]
		}
	}
	return best;
}

// Run the CGI, morph the conn into a CGI relay.
// script_name is "/cgi-bin/[/dirs/]x.cgi" (points into c->rdbuf[],
// valid until we return), path_info is the URL after it,
// query is the part after '?' in URL (if any).
// Returns 1 if the CGI started, 0 on failure (error response was sent).
static int cgi_start(http_conn_t *c,
		char *script_name,
		const char *path_info,
		const char *query,
		char *ver)
{
#if !BB_MMU
	char appname[sizeof("uhttpd")];
#endif
	char *argv[2 + 2 * !BB_MMU];
	int toCgi[2];   // [0]: CGI's stdin, [1]: ours
	int fromCgi[2]; // [0]: ours, [1]: CGI's stdout
	char *dir;
	pid_t pid;
	unsigned t_alarm;   // -t: the CGI's alarm() seconds (maybe per -n PREFIX)
	int idx_n;

	t_alarm = G.cgi_timeout_sec;
	// -n concurrent-CGI limit at work: the counter is shared by all
	// workers, no matter how many workers race here,
	// no more than limit CGIs are ever admitted.
	// Real CGIs only (ver != NULL): the internal dirlist child
	// does not consume -n slots (it is small and short-lived).
	// On failure we send 503 (drain_net_input: the client may
	// still be sending the body of the request it made).
	if (ver && (idx_n = find_cgi_limit(script_name)) >= 0) {
		struct cgi_limit *cgi_n = &G.cgi_limits[idx_n];
		int *cnt = &G.cgi_counts[idx_n];
		int limit = cgi_n->l_limit;
		if (atomic_inc_up_to(cnt, limit)) { // did we try to go above limit?
			// yes: too many of CGIs (of this type) are running
			dbg("-n hit for '%s'", cgi_n->prefix);
			c->persistent = 0;
			c->drain_net_input = 1;
			set_up_error_in_xbuf(c, ST_SERVICE_UNAVAILABLE);
			return 0;
		}
		t_alarm = cgi_n->l_timeout_sec;
		c->cgi_n_idx = idx_n;
	}
	c->cgi_timeout_us = t_alarm * 1000000;

	if (ver)
		cgi_setup_env(c, script_name, path_info, query, ver);
	// else: we are going to create a dirlist child, need no env
#define dirfd ((int)(uintptr_t)query)

	// O_CLOEXEC: we never leak our pipe ends into CGIs (and their
	// descendants), the kernel closes them at execve().
	// Not O_NONBLOCK too: pipe2() sets flags on both ends of the pipe,
	// and CGIs don't expect nonblocking stdin/stdout -
	// we ndelay_on() our two ends instead.
	if (pipe2(toCgi, O_CLOEXEC) != 0)
		goto pipe_err;
	if (pipe2(fromCgi, O_CLOEXEC) != 0) {
		close(toCgi[0]);
		close(toCgi[1]);
 pipe_err:
		bb_simple_perror_msg("pipe2");
		goto err;
	}

	// Cut the script's dir off ("/cgi-bin/sub/x.cgi" -> "/cgi-bin/sub"
	// + "x.cgi"): the child chdirs to it and execs the plain name.
	// Done here, not in the child: vfork shares memory, the child
	// must not write to it
	dir = strrchr(script_name, '/');
	if (ver) { // unless dirlist child (ver == NULL: not an HTTP request)...
		*dir = '\0';
		argv[0] = dir + 1;
		argv[1] = NULL;
		USE_FOR_MMU(pid = vfork();)
	} USE_FOR_MMU(else pid = fork();)
	// ^^^ The dirlist child (ver == NULL) can generate
	// large listing and block on output pipe.
	// With vfork this can trivially deadlock.
	// On NOMMU we re-exec, vfork is fine (and the only possibility):
	USE_FOR_NOMMU(pid = vfork();)

	if (pid == 0) {
		// CGI child
		////NB: close _first_, then move fds!
		//close(toCgi[1]);   // not necessary due to pipe2(O_CLOEXEC)
		//close(fromCgi[0]); // not necessary due to pipe2(O_CLOEXEC)
		xdup2(toCgi[0], 0);   // 0/1 are not O_CLOEXEC: dup() does not copy O_CLOEXEC'ness
		xdup2(fromCgi[1], 1); // also, no need to xmove_fd(): old fds are auto-closed by exec

		signal(SIGPIPE, SIG_DFL); // re-enable "die on broken pipes"
		signal(SIGCHLD, SIG_DFL); // re-enable "children inform us when they terminate"
		if (t_alarm)
			alarm(t_alarm); // -t (or this PREFIX's own -t): a hung CGI dies of SIGALRM

		if (!ver) { // dirlist?
#if BB_MMU
			// dirlist gets four extra O_CLOEXEC'ed fds which are still open.
			// It does not care.
			print_dirlist_and_exit(dirfd, path_info);
#else
			// Re-exec ourselves as the dirlist generator
			xmove_fd(dirfd, 0);
// (1) undo "[PID]" suffix, (2) provide scratch argv[0] for re_exec() to do its bit magic
			argv[0] = safe_strncpy(appname, applet_name, sizeof(appname));
			argv[1] = (char*)""; // the secret "dirlist child" marker
			argv[2] = (char*)path_info;
			argv[3] = NULL;
			re_exec(argv); // NORETURN
#endif
		}

		if (dir != script_name // "/cgi-bin/sub"
		 && chdir_or_warn(script_name + 1) != 0
		) {
			goto cannot_exec;
		}
		// _NOT_ execvp: no PATH search, argv[0] is a plain name
		execve(argv[0], argv, G.envp);
		bb_perror_msg("can't execute '%s'", argv[0]);
 cannot_exec:
		// Report via the CGI channel, the parent relays it
		{
			static const char msg[] ALIGN1 =
				"Status: 404 \r\n" // yes, space after number is mandatory according to rfc9112!
				"Content-Type: text/plain\r\n"
				"\r\n"
				"Can't execute CGI";
			write(1, msg, sizeof(msg) - 1);
		}
		// Not die(): exit() flushes stdio and runs atexit handlers
		// on the parent's memory, which vfork shares with us
		_exit(127);
	}
#undef dirfd
	// Parent or fork failure.
	// (No free(envp) here: G.envp[] is envbuf[]'s memory,
	// the parent can simply reuse it for the next CGI)
	close(toCgi[0]);
	close(fromCgi[1]);
	if (pid < 0) {
		close(toCgi[1]);
		close(fromCgi[0]);
		bb_simple_perror_msg("vfork");
		goto err;
	}
	// Parent

	if (G.verbose >= 4) {
		*dir = '/'; // fix script_name[0]
		bb_error_msg("cgi pid %u: %s", (unsigned)pid, script_name);
	}

	c->f12.write    = cgi_write_stdin;
	c->f21.read     = cgi_read_stdout;
	c->f12.write_fd = toCgi[1];
	c->f21.read_fd  = fromCgi[0];
	// Make our pipe ends nonblocking
	ndelay_on(toCgi[1]);
	ndelay_on(fromCgi[0]);
	// Do not let other CGIs inherit our conn's pipes
	//close_on_exec_on(toCgi[1]);   // done by pipe2(O_CLOEXEC)
	//close_on_exec_on(fromCgi[0]); // done by pipe2(O_CLOEXEC)
	c->state = CS_CGI_HDRS;
	c->hdr_pos = c->hdr_linecnt = 0;
	// The CGI's output is collected at xbuf[XBUF_CGI_OFS...]:
	// counters start there (see XBUF_SIZE comment)
	c->xlen = c->xsent = XBUF_CGI_OFS;
	// The last deadline so far was armed back when the request
	// was still being received (plain -T). Re-arm it with the
	// CGI's -t: a CGI which produces nothing for up to -T SEC
	// (but not past -t) must not get the conn killed mid-compute.
	// Works even if no further progress event ever comes
	// (bodyless request, silent CGI).
	refresh_conn_close_deadline(c);
	return 1;
 err:
	c->persistent = 0;
	set_up_error_in_xbuf(c, ST_SERVICE_UNAVAILABLE);
	return 0;
}

/* Generate a directory listing: a "mini-CGI" internal to us
 * (old httpd needs /cgi-bin/index.cgi installed and configured
 * for this; we just run the same code ourselves). It rides the
 * CGI machinery _unmodified_: same fork, same pipes (including
 * the stdin one, unused and pointless here), same relay.
 */
static int dirlist_start(http_conn_t *c, char *url, int dirfd)
{
	int rc = cgi_start(c,
		url, // script_name
		url, // path_info
		(void*)(uintptr_t)dirfd, // query, horribly abused to pass a fd
		NULL // ver == NULL: "please run dirlist"
	);
	close(dirfd); // the child has its own copy
	return rc;
}

/* Parse a decimal number into *v (if s starts with a digit).
 * Returns pointer past it, or NULL on overflow.
 */
static const char *parse_off(const char *s, off_t *v)
{
	if (isdigit(*s)) {
		char *end;
		unsigned long long u;

		/* BB_STRTOOFF sets EINVAL when the number is followed by
		 * a char other than NUL: that's fine here, the caller
		 * validates the terminator ("123-456" of a Range header).
		 * ERANGE is a real error: overflow, or an alphanumeric
		 * terminator ("123x") */
		u = BB_STRTOOFF(s, &end, 10);
		if (errno == ERANGE || u > OFF_T_MAX)
			return NULL;
		*v = u;
		s = end;
	}
	return s;
}

/* Parse value of "Range:" header. We support only a single range:
 * "bytes=FIRST-LAST", "bytes=FIRST-" (*last = -1),
 * "bytes=-SUFFIX" (*first = -1) - this means "last N bytes"
 * (example: fetch last 5K of a web-accessible large log file).
 * Returns 0 if it's not one of these (multiple ranges, bad syntax):
 * then the header is ignored, and the whole file is sent (RFC allows this).
 */
static int parse_range(const char *s, off_t *first, off_t *last)
{
	*first = *last = -1;
	s = skip_whitespace(s);
	if (STRNCASECMP(s, "bytes=") != 0)
		return 0;
	s = parse_off(s + 6, first);
	if (!s || *s != '-')
		return 0;
	s = parse_off(s + 1, last);
	if (!s || *skip_whitespace(s) != '\0') // also rejects "a-b,c-d"
		return 0;
	if (*last < 0) // "bytes=-" or "bytes=FIRST-"
		return (*first >= 0);
	// "bytes=FIRST-LAST" or "bytes=-SUFFIX"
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
		// RFC 3986 "pchar" chars and '/' need no encoding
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
	char *next_line;
	char *xptr;
	char *line, *url, *ver;
	char *query;
	const char *mime;
	struct stat st;
	off_t first, last;
	int fd, status;
	int cgi_started;
	smallint have_range = 0;
	smallint have_transfer_encoding = 0;
	smallint expect_continue = 0;
	char *if_none_match = NULL;
	char *if_mod_since = NULL;
	char *if_range = NULL;
	char lastmod[HTTP_DATE_BUFSIZE];
//TODO: maybe move these largish buffers to G, to reduce stack usage and generate smaller code
	// "mtime_sec-size", each in hex, quoted
	char etag[sizeof("\"-\"") + sizeof(long)*2 + sizeof(off_t)*2];
	// Last-Modified + ETag + (Accept-Ranges or Content-Range) headers.
	// Content-Range: 3 off_t's, each has less than 3 digits per byte
	char xhdr[sizeof("Last-Modified: \r\n" "ETag: \r\n") + sizeof(lastmod) + sizeof(etag)
		+ sizeof("Content-Range: bytes -/\r\n") + 3 * (sizeof(off_t)*3)];
	// (Fits into xbuf[]'s head area together with other 301 headers)
	char location[sizeof("Location: ") + 224];

	/* NB: no NUL is planted to terminate the request block:
	 * find_end_of_headers() guarantees each line ends with '\n'
	 * (the empty last line included), so strchr in get_line()
	 * never scan past it. get_line() NUL-terminates each line as
	 * it consumes it - that's what later string walks step on. */
	c->persistent = 0;
	c->method = METHOD_UNKNOWN;
	c->file_ofs = 0;
	c->file_end = 0;
	c->content_length_from_peer = -1;

	// Request line: "METHOD <url> HTTP/1.x".
	// get_line() NUL-terminates it: the method is the string
	// at c->rdbuf[0] from here on
	BUILD_BUG_ON(offsetof(http_conn_t, rdbuf) & 3);
	next_line = c->rdbuf;
	url = get_line(&next_line, 0); // the request line: not a NAME: line
	if (MATCH_ALIGNED32_STR(c->rdbuf, "GET ")) {
		// GET: most common
		c->method = METHOD_GET;
		url = c->rdbuf + 4;
	} else if (MATCH_ALIGNED32_STR(c->rdbuf, "HEAD") && c->rdbuf[4] == ' ') {
		// HEAD: same response headers as GET would have, no body
		c->method = METHOD_HEAD;
		url = c->rdbuf + 5;
	} else {
		url = strchr(url, ' ');
		if (!url)
			goto bad;
		url++;
	}
	// Any other method string is allowed too for CGIs, we pass it
	// down as REQUEST_METHOD. For non-CGI, see METHOD_UNKNOWN check below

	// The request line ends with " HTTP/N.N": its position is known,
	// no need to search for the space
	ver = next_line - 1;
	if (*ver != '\0')
		ver--; // used to be "\r\n" line end: we are at "\n", NUL is one char back
	// ver is at the NUL ending "HTTP/N.N" now
	ver -= sizeof(" HTTP/1.1")-1; // the version and the space before it
	if (ver < c->rdbuf)
		goto bad;
	{
		uint64_t v64;
		uint8_t v;
		move_from_unaligned64(v64, ver);
		if (v64 != PACK64_LITERAL_STR(" HTTP/1."))
			goto bad;
		v = ver[8] - '0';
		if (v > 1)
			goto bad;
		if (G.idle_us != 0) // not -k 0?
			c->persistent = v;
		// else: c->persistent stays zero
	}
	*ver = '\0'; // the URL ends here

	// Process headers
	while (1) {
		line = get_line(&next_line, 1);
		if (!line) // A header line has no valid "NAME:" form: respond 400
			goto bad;
		if (!line[0])
			break;
		if (STRNCMP(line, "CONNECTION:") == 0) {
			// (lists like "CONNECTION: foo, close" aren't recognized)
			line = skip_whitespace(line + sizeof("CONNECTION:")-1);
			if (strcasecmp(line, "close") == 0)
				c->persistent = 0;
		} else
		if (STRNCMP(line, "CONTENT-LENGTH:") == 0) {
			// (bodies are only read for CGI)
			if (c->content_length_from_peer >= 0)
				goto bad; // two Content-Length headers
			// Request smuggling hardening (RFC 9110 8.6): two Content-Length
			// headers (even equal values) make request framing ambiguous, reject.
			// (Bogus values "42, 42", "11junk", "+11" are separately rejected by
			// the strict BB_STRTOOFF parse below - it requires a clean decimal number.)
			line = skip_whitespace(line + sizeof("CONTENT-LENGTH:")-1);
			c->content_length_from_peer = BB_STRTOOFF(line, NULL, 10);
			if (errno || c->content_length_from_peer < 0)
				goto bad;
		} else
		if (STRNCMP(line, "TRANSFER-ENCODING:") == 0) {
			have_transfer_encoding = 1;
		} else
		if (STRNCMP(line, "EXPECT:") == 0) {
			line = skip_whitespace(line + sizeof("EXPECT:")-1);
			if (strcasecmp(line, "100-continue") == 0)
				expect_continue = 1;
		} else
		// Range: "send only these bytes" (resume, seeking): 206
		if (STRNCMP(line, "RANGE:") == 0) {
			have_range = parse_range(line + 6, &first, &last);
		} else
		// If-Range: "honor Range only if file is still this version"
		if (STRNCMP(line, "IF-RANGE:") == 0) {
			if_range = skip_whitespace(line + sizeof("IF-RANGE:")-1);
		} else
		// If-None-Match: "my cached copy has this ETag": 304 if current
		if (STRNCMP(line, "IF-NONE-MATCH:") == 0) {
			if_none_match = skip_whitespace(line + sizeof("IF-NONE-MATCH:")-1);
		} else
		// If-Modified-Since: "my copy is from this date": 304 if current
		if (STRNCMP(line, "IF-MODIFIED-SINCE:") == 0) {
			if_mod_since = skip_whitespace(line + sizeof("IF-MODIFIED-SINCE:")-1);
		}
	}

	// URL
	// Decode and canonicalize ("//", "/./", "/../" resolved).
	// Bad hex, encoded '/', control chars, ".." above root: 400
	query = path_decode_in_place(url);
	if (!query)
		goto bad;
	if (*query == '?')
		*query++ = '\0';
	// now url has "?QUERY" part chopped off
	if (G.verbose)
		bb_simple_error_msg(c->rdbuf);

	// CGI: -x prefix, first non-directory path component is the
	// script (must be an executable regular file), the rest is PATH_INFO
	if (url_is_cgi(url)) {
		char *slash = url;
		const char *path_info = ""; // (no PATH_INFO)

		if (have_transfer_encoding) {
			// chunked request bodies are not supported
			status = ST_NOT_IMPLEMENTED;
//do we abort pipelining on this?
			goto err_and_drain;
		}
		//Find the first path component which is not a directory:
		// it's the script, the rest of the URL is PATH_INFO
		while ((slash = strchr(slash + 1, '/')) != NULL) {
			int dir;

			*slash = '\0';
			dir = is_directory(url + 1, /*followlinks:*/ 1);
			*slash = '/';
			if (!dir)
				break; // "script.cgi/PATH_INFO"
		}
		if (slash) {
			// "[dirs/]script.cgi/PATH_INFO": the whole URL
			// before the slash is SCRIPT_NAME
			path_info = slash + 1;
			*slash = '\0'; // url is SCRIPT_NAME now
		}
		// env gets "SCRIPT_FILENAME=" + home + script_name:
		// refuse absurd lengths (envbuf[] is sized for sane ones,
		// no real CGI lives at such a path anyway)
		if (G.home_httpd_len + strlen(url) > MAX_SCRIPT_PATH_LEN)
			goto not_found;
		if (stat(url + 1, &st) == 0
		 && S_ISREG(st.st_mode)
		 && (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH))
		) {
			url[-1] = '\0'; // NUL-terminate METHOD
			cgi_started = cgi_start(c, url, path_info, query, ver);
 check_cgi_start:
			if (cgi_started) {
				// CGI started

				// The request (still at the start of rdbuf[]) is consumed:
				// the body, or a pipelined next request, follows
				c->rdlen -= reqlen;
				memmove(c->rdbuf, c->rdbuf + reqlen, c->rdlen);
				if (c->content_length_from_peer <= 0) {
					// No body to forward: the CGI sees EOF on stdin at once
					ioloop_flow12_drop_write_fd(c);
				} else
				if (c->rdlen != 0 IF_FEATURE_UHTTPD_HTTPS(|| c->tls)) {
					// Body bytes are already buffered (in rdbuf[],
					// or in the TLS layer): forward them now
					cgi_write_stdin(c);
				}
				cgi_set_polling_return_0(c);

				if (expect_continue && c->content_length_from_peer > 0) {
					// Interim response: the client waits for it
					// before sending the body. The send buffer is
					// empty at this point (we only send after
					// receiving the request), ~20 bytes always fit.
					// (The result is ignored: a failure means the
					// client is gone, the final response or close
					// will handle it).
					safe_write(c->f21.write_fd,
						"HTTP/1.1 100 \r\n\r\n", sizeof("HTTP/1.1 100 \r\n\r\n")-1);
					//^^^ the space after "100" *is* mandatory!
				}
			}
			return;
		}
		if (slash) {
			/* The path component before the slash is not a directory
			 * (the walk stopped on it) and not an executable script
			 * (the stat above): a file, or nothing at all.
			 * "path/rest" can't name an existing file: return 404 */
			goto not_found;
		}
		/* Only directories so far (or nothing): fall through to
		 * normal file serving (non-executable files under the
		 * prefix are served as data, Apache compat) */
	}
	if (c->method == METHOD_UNKNOWN) {
		/* Other methods are only run as CGI, and the URL was not one.
		 * May have a body we won't read: will close */
		status = ST_NOT_IMPLEMENTED;
		goto err_and_drain;
	}
	if (c->content_length_from_peer >= 0 || have_transfer_encoding) {
		/* We don't read bodies of non-CGI requests: close after
		 * responding, else the body would be parsed as the next request */
		c->persistent = 0;
		c->drain_net_input = 1;
	}

	// url + 1: skip leading '/': open relative to HOME (our cwd)
	fd = open(url[1] ? url + 1 : ".", O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
	if (fd < 0)
		goto open_err;
	if (fstat(fd, &st) != 0)
		goto close_fd_and_send_err;
	mime = NULL;
	if (S_ISDIR(st.st_mode)) {
		llist_t *l;
		int fd2;
		char *last_slash = last_char_is(url, '/');
		if (!last_slash) {
			// Redirect to "url/", or relative links in index.html
			// would resolve against the parent directory.
			// (Query string, if any, is dropped: we ignore it anyway)
			char *p;
			close(fd);
			p = encode_path(stpcpy(location, "Location: "),
					location + sizeof(location) - sizeof("/\r\n"),
					url);
			if (!p) { // absurdly long name: as before 301 existed
				goto not_found;
			}
			strcpy(p, "/\r\n");
			set_up_response_in_xbuf(c, ST_MOVED_PERMANENTLY, NULL, 0, location);
			return;
		}
		// Listing /cgi-bin/ is not allowed
		// Very carefully make sure /cgi-bin/ and /cgi-bin match:
		//bb_error_msg("'%s'=='%s' %d", G.cgi_prefix, url, G.cgi_prefix_len);
		if (last_slash - url == G.cgi_prefix_len
		 && strncmp(G.cgi_prefix, url, G.cgi_prefix_len) == 0
		) {
			//bb_simple_error_msg("FORBIDDEN");
			close(fd);
			status = ST_FORBIDDEN;
			goto err;
		}
		// Try index files in order, use the first regular file found
		status = ST_NOT_FOUND;
		for (l = G.index_files; l; l = l->link) {
			fd2 = openat(fd, l->data, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
			if (fd2 < 0) {
				if (errno == EACCES) // 403 if no other one is usable
					status = ST_FORBIDDEN;
				continue;
			}
			if (fstat(fd2, &st) == 0 && S_ISREG(st.st_mode))
				goto found_index_file;
			close(fd2);
		}
		// No index file
		if (option_mask32 & OPT_NO_DIRLIST) // -D?
			goto close_fd_and_send_err;
		// Generate a listing by a "private CGI"
		cgi_started = dirlist_start(c, url, fd);
		goto check_cgi_start;
 found_index_file:
		close(fd);
		fd = fd2;
		mime = get_mime_type(l->data);
	}
	if (!S_ISREG(st.st_mode))
		goto close_fd_and_send_err;
	if (!mime)
		mime = get_mime_type(url);
	c->f21.read_fd = fd; // 21 flow's source
	// NB: from now on, ioloop_flow21_drop_read_fd(c) instead of close(fd)!
	//c->file_ofs = 0; // already set to 0
	c->file_end = st.st_size;
//TODO: FEATURE_UHTTPD_FAST? More aggressive readahead: later sendfile() calls
//are more likely to find data in page cache, block on disk reads less often:
//	posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);

	// Validators: let clients check whether their cached copy is current.
	// ETag includes nanoseconds: a file changed twice within a second
	// still gets a new ETag (nginx's "sec-size" ETag doesn't).
	format_http_date(lastmod, DATEFMT, st.st_mtime);
	sprintf(etag, "\"%lx-%"OFF_FMT"x\"", (unsigned long)st.st_mtime, st.st_size);
//^^^ if you change this, check etag[] size calc!
	xptr = xhdr + sprintf(xhdr,
			// Last-Modified: mtime (also enables heuristic caching)
			"Last-Modified: %s\r\n"
			// ETag: file version tag (comes back in If-None-Match/If-Range)
			"ETag: %s\r\n",
			lastmod, etag
	);
	// If-None-Match takes precedence: If-Modified-Since is then ignored.
	// (Clients send our If-Modified-Since date back verbatim:
	// exact string match, no need to parse the date. A client which
	// reformats it just gets the whole file - always safe)
	if (if_none_match
	 ? (if_none_match[0] == '*' || strstr(if_none_match, etag)) // (tags are quoted: substring search is ok)
	 : (if_mod_since && strcmp(if_mod_since, lastmod) == 0)
	) {
		// 304: "your copy is current", headers only
		ioloop_flow21_drop_read_fd(c); // closes fd
		set_up_response_in_xbuf(c, ST_NOT_MODIFIED, NULL, 0, xhdr);
		return;
	}
	if (if_range && strcmp(if_range, etag) != 0 && strcmp(if_range, lastmod) != 0)
		have_range = 0; // file changed (or unknown validator): whole file

	if (have_range && st.st_size != 0) { // (for empty file, ignore Range)
		if (first < 0) {
			// "bytes=-SUFFIX": last SUFFIX bytes (SUFFIX == 0: unsatisfiable)
			if (last == 0) // according to protocol, range can't have zero bytes
				goto unsatisfiable;
			first = (st.st_size > last) ? st.st_size - last : 0;
			last = st.st_size - 1;
		} else {
			if (first >= st.st_size)
				goto unsatisfiable;
			if (last < 0 || last >= st.st_size)
				last = st.st_size - 1;
		}
//can we optimize range parsing to store directly into c->file_ofs/end?
		if (lseek(fd, first, SEEK_SET) < 0)
			goto cant_range;
		c->file_ofs = first;
		c->file_end = last + 1;
		// Content-Range: which part of the file this body is
		sprintf(xptr, "Content-Range: bytes %"OFF_FMT"u-%"OFF_FMT"u/%"OFF_FMT"u\r\n",
				first, last, st.st_size);
		status = ST_PARTIAL_CONTENT;
	} else {
 cant_range:
		// Accept-Ranges: "Range requests are supported"
		strcpy(xptr, "Accept-Ranges: bytes\r\n");
		status = ST_OK;
	}
	if (c->method == METHOD_HEAD) // no body: only headers are sent
		ioloop_flow21_drop_read_fd(c); // closes fd
	set_up_response_in_xbuf(c, status, mime, c->file_end - c->file_ofs, xhdr);
	return;

 unsatisfiable:
	ioloop_flow21_drop_read_fd(c); // closes fd
	// Content-Range: for 416, the actual file size
	sprintf(xhdr, "Content-Range: bytes */%"OFF_FMT"u\r\n", st.st_size);
	set_up_response_in_xbuf(c, ST_RANGE_NOT_SATISFIABLE, NULL, 0, xhdr);
	return;

 close_fd_and_send_err: // some operation on fd failed, need to close
	close(fd);
 open_err:
	status = (errno == EACCES) ? ST_FORBIDDEN : ST_NOT_FOUND;
	goto err;
 not_found:
	status = ST_NOT_FOUND;
	if (c->content_length_from_peer >= 0 || have_transfer_encoding) {
		// the body, if any, is not read: close after
		goto err_and_close_after;
	}
	goto err;
 bad:
	status = ST_BAD_REQUEST;
 err_and_close_after:
	c->persistent = 0;
//it looks possible all goto's to here should actually "goto err_and_close_after"?
 err_and_drain:
	c->drain_net_input = 1; // garbage may follow
 err:
	set_up_error_in_xbuf(c, status);
}

// If rdbuf[] has a complete request, start responding to it.
// Returns 0 if more request data is needed.
static int try_to_handle_request(http_conn_t *c)
{
	unsigned reqlen = find_end_of_headers(c, c->rdbuf, c->rdlen);

	if (c->hdr_linecnt > MAX_HDR_LINES)
		goto too_large; // even a complete block: too many lines to be nice
	if (reqlen == 0) {
		if (c->rdlen != REQ_BUFSIZE)
			return 0;   // just need more request data
		// Headers don't fit (no empty line in REQ_BUFSIZE bytes)
 too_large:
		// 431: can't be nice to everyone, decline
		c->persistent = 0;
		c->drain_net_input = 1; // client may still be sending headers
		c->rdlen = 0;
		set_up_error_in_xbuf(c, ST_HDRS_TOO_LARGE);
		return 1;
	}
	handle_request(c, reqlen);
	if (c->state == CS_CGI_HDRS) {
		// CGI started: it took over rdbuf[] (the request, and any
		// body bytes which arrived with it)
		return 1;
	}
	// Keep pipelined data (if any)
	c->rdlen -= reqlen;
	memmove(c->rdbuf, c->rdbuf + reqlen, c->rdlen);
	return 1;
}

// Returns < 0 if c is closed and freed
static int close_conn_or_switch_to_reading_next_req(http_conn_t *c)
{
	ioloop_flow21_drop_read_fd(c); // closes the file (NOP if none)
	release_cgi_slot(c); // -n: a completed CGI gives its slot back
	if (c->f12.write_fd >= 0 || c->content_length_from_peer > 0) {
		// CGI request body is not fully forwarded: the rest would
		// be parsed as the next request
		c->persistent = 0;
	}
	if (!c->persistent) {
		// On some errors, we stop reading pipelined requests, but they might be already buffered.
		// Must drain the data already received, or else close() will send a RST, not FIN.
		// (We can have more complex code with timers which also drains in-flight data,
		// but it's deemed not necessary: we only do this for clients to have clean error
		// responses instead of RSTs, 100% reliability here is not important)

		// Only if we stopped reading early, or the client sent more
		// pipelined requests: don't read() for plain "Connection: close"
		if (c->drain_net_input || c->rdlen != 0) {
			int cnt = 15;
			while (read(c->f12.read_fd, c->rdbuf, REQ_BUFSIZE) == REQ_BUFSIZE && --cnt != 0)
				continue;
		}
		return close_conn_return_minus_1(c, /*RST:*/ 0); // -1
	}
	c->state = CS_READ_REQ;
	c->hdr_pos = c->hdr_linecnt = 0;
	// Idle between requests
	ioloop_set_timer12(c, G.idle_us); // postpone conn close by -k SECS
	return 0;
}

// Timer: no progress for -T seconds (-k for idle conns)
static int http_timeout(void *this)
{
	http_conn_t *c = this;
	// Idle conn: close gracefully, otherwise RST
	return close_conn_return_minus_1(c, /*RST:*/ c->state != CS_READ_REQ || c->rdlen != 0); // -1
}

// Send as much of the response as possible without blocking.
// Returns 1: all sent, 0: wait until socket is writable, < 0: c is freed.
static int file_send_to_net(http_conn_t *c)
{
	int n;

#if ENABLE_FEATURE_UHTTPD_HTTPS
	if (c->tls) {
		// TLS: no sendfile() - everything goes through the record
		// layer. Headers/body boundaries don't matter to it.
		// Chunked as TLS_MAX_OUTBUF-sized (16k) records; xbuf[] is
		// the file-read buffer once the headers are queued (8k).
		for (;;) {
			off_t sz;
			int r;

			// First flush what earlier iterations queued
			r = tls_write_flush(c->tls);
			if (r == TLS_WANT_WRITE)
				return 0;
			if (r == TLS_FATAL)
				goto close_conn; // Write error

			if (c->state == CS_SEND_HDRS) {
				n = c->xlen - c->xsent;
				if (n > 0) {
					r = tls_write(c->tls, c->xbuf + c->xsent, n);
					if (r == TLS_FATAL)
						goto close_conn;
					c->response_sent += n;
					c->xsent += n;
					if (r == TLS_WANT_WRITE)
						return 0;
					// r == TLS_OK: all written
				}
//make file open code have f21.read_fd < 0 if zero size?
				if (c->f21.read_fd < 0 || c->file_end == c->file_ofs)
					return 1; // "all is sent" (no body to send)
				c->state = CS_SEND_FILE;
			}

			// CS_SEND_FILE: send one file chunk via xbuf[]
			sz = c->file_end - c->file_ofs;
			if (sz <= 0)
				return 1;
			if (sz > sizeof(c->xbuf))
				sz = sizeof(c->xbuf);
			n = safe_read(c->f21.read_fd, c->xbuf, sz);
			if (n <= 0)
				goto close_conn; // File shrank, can't fix Content-Length we sent
			r = tls_write(c->tls, c->xbuf, n);
			if (r == TLS_FATAL)
				goto close_conn; // Write error
			c->response_sent += n;
			c->file_ofs += n;
			if (r == TLS_WANT_WRITE)
				return 0;
			// loop: flush, then maybe read the next chunk
			// (fairness: the flush above runs every iteration)
		} // for (;;)
	}
#endif
	if (c->state == CS_SEND_HDRS) {
		// MSG_MORE: headers and the start of the body in one segment
		int more = (c->f21.read_fd >= 0 && c->file_end != c->file_ofs) ? MSG_MORE : 0;
//is NORE worth it? measure it
		n = send(c->f21.write_fd, c->xbuf + c->xsent, c->xlen - c->xsent, more);
		if (n < 0)
			goto err;
		refresh_conn_close_deadline(c);
		c->response_sent += n;
		c->xsent += n;
		if (c->xsent < c->xlen)
			return 0; // "more to sent, no error"
		if (!more)
			return 1; // "all is sent"
		c->state = CS_SEND_FILE;
		// Socket is likely still writable: try sendfile right away
	}

	// Not past file_end: with Range, it's not the end of the file.
	// At most SENDFILE_SIZE per call: fairness to other conns
	// (with a fast client, one call could send hundreds of megabytes).
	n = sendfile(c->f21.write_fd, c->f21.read_fd, &c->file_ofs,
			MIN(c->file_end - c->file_ofs, (off_t)SENDFILE_SIZE));
	if (n <= 0) {
		if (n < 0)
			goto err;
		// File shrank, can't fix Content-Length we sent
		goto close_conn;
	}
	refresh_conn_close_deadline(c);
	c->response_sent += n;
	if (c->file_ofs >= c->file_end)
		return 1; // "all is sent"
	return 0; // "more to sent, no error"
 err:
	if (errno == EAGAIN)
		return 0;
 close_conn:
	return close_conn_return_minus_1(c, /*RST:*/ 1); // -1: "error, conn is closed and removed"
}

// Respond to buffered request(s) as far as possible without blocking,
// then poll for what we need next. Returns < 0 if c is freed.
// Optimistic write: when a response is ready, the socket is very likely
// writable (its send buffer is usually empty): send right away instead
// of polling for writability first. In the common case (small response,
// persistent conn) we never stop polling for reading, and never poll
// for writing: no polling changes (no epoll_ctl() calls) per request.
// Returns < 0 if c is freed, 0 otherwise.
static int http_send_to_net(void *this)
{
	http_conn_t *c = this;

	for (;;) {
		int r;

#if ENABLE_FEATURE_UHTTPD_HTTPS
		if (c->tls && c->tls->handshake_step != TLS_HANDSHAKE_STEP_DONE) {
			// Writable socket during the handshake: flush the
			// pending handshake records and resume the step.
			// http_recv_from_net() is the handshake driver.
			return http_recv_from_net(c);
		}
#endif
		if (c->state == CS_READ_REQ && !try_to_handle_request(c)) {
#if ENABLE_FEATURE_UHTTPD_HTTPS
			// TLS: pipelined request bytes may sit in the TLS
			// layer's clear window, or in records it has read
			// but not decrypted yet, while the socket is idle:
			// pull them before deciding to poll the socket
			if (c->tls
			 && (c->tls->clear_end > c->tls->clear_ofs
			    || c->tls->inbuf_buffered != 0)
			) {
				int n = REQ_BUFSIZE - c->rdlen;
				if (n > 0) {
					n = tls_read(c->tls, c->rdbuf + c->rdlen, n);
					if (n > 0) {
						c->rdlen += n;
						continue; // we may have a full request now
					}
					if (n != TLS_WANT_READ) {
						// n == 0 (EOF) or TLS_FATAL
						return close_conn_return_minus_1(c, /*RST:*/ 0);
					}
					// n == TLS_WANT_READ: fall through to polling
				}
			}
#endif
			// Need more request data
			ioloop_want_write21(c, 0);
			ioloop_want_read12(c, 1);
			return 0;
		}
		if (c->state >= CS_CGI_HDRS) {
			if (c->state == CS_CGI_HDRS) {
				// Collecting CGI output headers in xbuf[],
				// not completed yet.
				return cgi_set_polling_return_0(c); // 0
			}
			// c->state == CS_CGI_SEND:
			r = cgi_send_to_net(c);
			if (r > 0)
				goto all_sent;
			return r; // 0 or -1
		}
		r = file_send_to_net(c);
		if (r <= 0) {
			if (r == 0) { // Sent some, but not yet done?
				// Not reading while responding: backpressure vs pipelining
				ioloop_want_read12(c, 0);
				ioloop_want_write21(c, 1);
			}
			return r; // 0 or -1
		} // else: >0: all is sent
 all_sent:
		if ((r = close_conn_or_switch_to_reading_next_req(c)) < 0)
			return r; // -1
		// Persistent conn: a pipelined request may be already buffered
	}
}

static int http_recv_from_net(void *this)
{
	http_conn_t *c = this;
	off_t may_read;
	unsigned space;
	int n;

#if ENABLE_FEATURE_UHTTPD_HTTPS
	if (c->tls && c->tls->handshake_step != TLS_HANDSHAKE_STEP_DONE) {
		// Drive the handshake first (state stays CS_READ_REQ:
		// the conn looks "idle" to eviction,
		// which is correct - the client can always reconnect).
		// NB: in this branch, we might be called by http_send_to_net(),
		// not by ioloop, want_read12() might be _off_ in this case.
		n = tls_handshake_server_step(c->tls);
		if (n < 0) {
			if (n == TLS_WANT_READ
			 || n == TLS_WANT_WRITE
			) {
				// Handshake incomplete, set polling the way it needs to continue:
				ioloop_want_write21(c, n == TLS_WANT_WRITE);
				ioloop_want_read12(c, n == TLS_WANT_READ);
				return 0;
			}
			// FATAL or EOF, handshake failed
			return close_conn_return_minus_1(c, /*RST:*/ 0); // -1
		}
		// TLS_OK: initial handshake finished.
		// Fall through to reading the request.
		// The optimistic read below may already have data
		// waiting in the TLS layer's buffers.
		ioloop_want_write21(c, 0); // in case handshake left it on
	}
#endif
	if (c->state == CS_READ_REQ) {
		// -N MAXCONN eviction code needs to know when header reading started
		if (c->rdlen == 0)
			c->request_start_us = monotonic_us();
		// Reading requests: rdbuf is never full here (if it fills up
		// without a complete request, we respond with 431 and stop reading)
#if ENABLE_FEATURE_UHTTPD_HTTPS
		if (c->tls) {
			n = tls_read(c->tls, c->rdbuf + c->rdlen, REQ_BUFSIZE - c->rdlen);
			if (n <= 0) {
				if (n == TLS_WANT_READ) {
					// Needed if the handshake did not have to
					// wait for data (from accept_new_client(),
					// or the client was faster than us), else a NOP
					ioloop_want_read12(c, 1);
					return 0;
				}
				// Premature EOF or error from network
				return close_conn_return_minus_1(c, /*RST:*/ 0); // -1
			}
		} else
#endif
		{
			n = safe_read(c->f12.read_fd, c->rdbuf + c->rdlen, REQ_BUFSIZE - c->rdlen);
			if (n <= 0) {
				if (n < 0 && errno == EAGAIN) {
					// Needed if called from accept_new_client(), else a NOP.
					// We do it here, _after_ read, in order to avoid epoll_ctl()
					// syscall if read succeeds immediately.
					ioloop_want_read12(c, 1);
					return 0;
				}
				// Premature EOF or error from network
				return close_conn_return_minus_1(c, /*RST:*/ 0); // -1
			}
		}
		c->rdlen += n;
		refresh_conn_close_deadline(c);
		// Responds to the request(s) we may now have
		return http_send_to_net(c); // 0 or -1
	}

	// CGI: reading the request body, cgi_write_stdin()
	// forwards it to the CGI's stdin
	space = sizeof(c->rdbuf) - c->rdlen;

	// Never read past the body: what follows may be
	// a pipelined next request. content_length_from_peer
	// counts body bytes not yet written to the CGI's stdin.
	// rdlen can be larger (content body AND a pipelined request
	// behind it), but in this case we should never end up here...
	may_read = c->content_length_from_peer - c->rdlen;
	if (may_read < 0 || space == 0) { // can't happen: polling is off when there is nowhere to read into
		bb_error_msg_and_die("BUG in %s", __func__);
	}
	if (space > may_read)
		space = may_read;
#if ENABLE_FEATURE_UHTTPD_HTTPS
	if (c->tls) {
		n = tls_read(c->tls, c->rdbuf + c->rdlen, space);
		if (n <= 0) {
			if (n == TLS_WANT_READ)
				return 0; // polling is already on
			// EOF (close_notify) or error: like a short body
			goto premature_end;
		}
	} else
#endif
	{
		n = safe_read(c->f12.read_fd, c->rdbuf + c->rdlen, space);
		if (n <= 0) {
			if (n < 0 && errno == EAGAIN) {
				//cgi_set_polling_return_0(c); // not needed: nothing changed, polling can't change too
				return 0;
			}
 IF_FEATURE_UHTTPD_HTTPS(premature_end:)
			// EOF: the body is short. Stop reading the socket;
			// the response (if any) is still delivered, then close
			ioloop_flow12_drop_read_fd(c);
			// rdbuf[] may hold received body bytes not yet forwarded:
			// give ALL of them to the CGI, only then it may see EOF
			// on stdin. We never read past Content-Length, so rdbuf
			// can not hold a pipelined request behind them: pretend
			// the (short) body is exactly what we have buffered.
			// cgi_write_stdin() (on stdin pipe becoming writable)
			// forwards the rest, then drops the write fd: CGI sees EOF.
			c->content_length_from_peer = c->rdlen;
			c->persistent = 0;
			if (c->rdlen == 0)
				ioloop_flow12_drop_write_fd(c);
			return cgi_set_polling_return_0(c); // 0
		}
	}
	c->rdlen += n;
	refresh_conn_close_deadline(c);
	return cgi_write_stdin(c);
}

// Listening socket

// Uses only flow 12, only for reading
typedef struct accept_conn {
	STRUCT_CONNECTION
	IF_FEATURE_UHTTPD_HTTPS(smallint is_tls;) // -s listener
	struct accept_conn *next_accept_conn; // G.accept_conns list
} accept_conn_t;

// Timer: backoff after accept() failure ended, or periodic retry while full.
// Poll this listening socket again (if we are still full,
// accept_new_client() tries to evict, or pauses again)
static int retry_accepting(void *this)
{
	ioloop_want_read12(this, 2); // 2: wake only one worker
	return 0;
}

// Full: pick a victim and make it close itself, by setting its timer
// to "now" (we must not free other conns: the "free only yourself" rule).
// Its timeout handler closes it on the next ioloop iteration
// (gracefully if idle, with RST if it was sending headers).
// Returns 0 if there is no suitable victim.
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
		if (c->f12.read != http_recv_from_net) // accept conn
			continue;
		if (c->evicted) // one eviction is already pending: wait for it
			return 1;
		if (c->state >= CS_CGI_HDRS) {
			/* CGI conn: not evictable (a script which takes a while
			 * is not a slow client; the -T timeout still applies) */
			continue;
		}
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
	ioloop_set_timer12(victim, 0);
	return 1;
}

/* Full and nothing to evict: stop polling listening sockets
 * (other workers, if not full, get the connections). Resume when a conn
 * closes, or retry periodically (some conn may become evictable) */
static void pause_all_listening_sockets(void)
{
	accept_conn_t *a;

	if (G.verbose && !G.accepting_paused)
		bb_simple_error_msg("full, not accepting");
	G.accepting_paused = 1;
	for (a = G.accept_conns; a; a = a->next_accept_conn) {
		ioloop_want_read12(a, 0);
		ioloop_set_timer12(a, ACCEPT_FULL_RETRY_MS * 1000);
	}
}

static void resume_all_listening_sockets(void)
{
	accept_conn_t *a;

	G.accepting_paused = 0;
	for (a = G.accept_conns; a; a = a->next_accept_conn)
		ioloop_want_read12(a, 2); // 2: wake only one worker
}

static int accept_new_client(void *this)
{
	accept_conn_t *a = this;
	http_conn_t *c;
	// If we would use xmalloc_sockaddr2dotted():
	//// len_and_sockaddr is big enough for IPv4/6. For the usual unnamed
	//// AF_UNIX sockets, linux returns len = 2 here - the sockaddr is only
	//// 16-bit sa_family + zero-byte empty peer's name.
	//// But _named_ AF_UNIX sockets exist: client can bind its socket
	//// before connecting to us (!!).
	//// In this case accept() returns LARGER len than we gave it (!!)
	//// (it says "the socket address len is this big" to us).
	//// xmalloc_sockaddr2dotted is not ready for this (it trusts the size!).
	//// Guard against this
	//// by using len_and_sockaddr_large type for "peer" variable.
	//len_and_sockaddr_large peer;
	// We use sockaddr2dotted_noport() which only handles IPv4/6:
	len_and_sockaddr peer;
	int fd;
	int port;

	if (G.nconns >= G.max_conns) {
		if (!evict_one())
			pause_all_listening_sockets(); // couldn't evict, pause
		// else: victim self-closes on next ioloop iteration,
		// we'll return here (the listening fd is still ready)
		// and will accept.
		return 0;
	}

	peer.len = sizeof(peer.u);
	fd = accept4(a->f12.read_fd, &peer.u.sa, &peer.len, SOCK_NONBLOCK | SOCK_CLOEXEC);
	if (fd < 0) {
		int err = errno;
		switch (err) {
		// No backoff if known type of transient error. These must
		// not stop us from accepting: e.g. (on BSD at least) anyone
		// can cause ECONNABORTED by resetting a connection before
		// we accept it. accept(2) says Linux also reports network
		// errors of the new connection via accept() ("treat them like
		// EAGAIN"), but current kernels don't seem to: they are
		// commented out below.
		case EAGAIN: // lost the accept() race to another worker
		case EINTR:
		case ECONNABORTED: // (not seen yet, but at least BSD is said to do this)
		// enable if seen IRL, explain the scenario:
		//case EPERM: // (not seen yet) firewall rules forbid this connection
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
			// "Out of fds" is "full" too: try to make room
			//if (evict_one()) // evicted?
			//	return 0; // yes, probably have free fds now
			//^^^ No, let's back off even if we did evict someone
			evict_one();
		}
		goto backoff;
	}
	c = xmalloc(sizeof(*c));
	// Only the header part needs initializing, not the buffers */
	memset(c, 0, offsetof(http_conn_t, rdbuf));
//TODO: memset should be inside ioloop_init_connection()?
	ioloop_init_connection(c); // all fds = -1
	c->f12.read    = http_recv_from_net;
	c->f12.timeout = http_timeout;
	c->f21.write   = http_send_to_net;
	c->cgi_n_idx   = -1;  // -n: we occupy no CGI slot (0 is a valid spec idx)
	c->f12.read_fd  = fd; // 12: read requests from socket
	c->f21.write_fd = fd; // 21: write responses to socket
#if ENABLE_FEATURE_UHTTPD_HTTPS
	if (a->is_tls) {
		c->tls = new_tls_state();
		c->tls->async = 1;
		c->tls->ifd = c->tls->ofd = fd;
		c->tls->server_ctx = G.server_ctx;
	}
#endif
	// state = CS_READ_REQ, rdlen = 0: done by memset
	port = sockaddr2dotted_noport(c->ipstr, &peer.u.sa);
	G.nconns++;
	if (G.verbose >= 2) {
		const char *fmt = "connected:"; // we want to see AF_UNIX connects too (used in tests)
		if (port >= 0) {
			fmt = "connected:%s:%u active:%u";
			// A protocol-specific hack. My eyes!!!
			if (peer.u.sa.sa_family == AF_INET6)
				fmt = "connected:[%s]:%u active:%u";
		}
		bb_error_msg(fmt, c->ipstr, port, G.nconns);
	}

	// We cork with MSG_MORE ourselves; avoid Nagle delays at response end
	setsockopt_1(fd, IPPROTO_TCP, TCP_NODELAY);

	ioloop_insert_conn(a->io, (connection_t*)c);
	refresh_conn_close_deadline(c);
	dbg("accepted fd:%d", fd);

	// Optimistic read: with TCP_DEFER_ACCEPT, the request is usually
	// already here.
	//ioloop_want_read12(c, 1); // No!
	// Don't poll for it yet: with "Connection: close",
	// the whole conn may be served without any polling changes.
	// (If not, http_recv_from_net() turns on polling for reading).
	// Freeing c (not "this") here is safe: ioloop_run() may have saved
	// a pointer to the next conn after "this", but c was just inserted
	// at the head of the list, it can't be that one.
	http_recv_from_net(c);
	return 0;

 backoff:
	// Stop polling (only) our listening socket for a while
	ioloop_want_read12(a, 0);
	ioloop_set_timer12(a, ACCEPT_BACKOFF_MS * 1000);
	return 0;
}

// Worker processes

#if BB_MMU
// Workers log as "uhttpd[PID]: ...", master as "uhttpd: ...",
// so master's messages are easy to spot.
static void set_applet_name_with_pid(void)
{
	applet_name = xasprintf("%s[%u]", applet_name, (unsigned)getpid());
}

// Master process: keeps nworkers workers running.
// Returns only in a worker process.
//
// No signal forwarding: master keeps default SIGTERM/SIGINT actions and
// simply dies; workers have PR_SET_PDEATHSIG, so the kernel sends them
// SIGTERM when master exits for any reason (even SIGKILL or a crash).
static void run_master(unsigned nworkers)
{
// Enable this if someone actually says they need this:
//	pid_t master_pid = getpid();

	if (G.verbose)
		bb_error_msg("starting workers:%u", nworkers);

	// nworkers: how many workers need to be (re)started
	for (;;) {
		pid_t pid;
		int status;

		while (nworkers != 0) {
			pid = fork();
			if (pid == 0) {
				// Worker
				prctl(PR_SET_PDEATHSIG, SIGTERM);
// Enable this if someone actually says they need this:
//				// Master may have died before prctl() took effect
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
			// The dead worker can't release its -n CGI slots
			// (they are forever held otherwise). Zero them all:
			// other workers' still-running CGIs become briefly
			// unaccounted, but their releases saturate at zero
			// (release_cgi_slot), so this heals by itself.
			if (G.n_cgi_limits)
				memset(G.cgi_counts, 0,
					G.n_cgi_limits * sizeof(G.cgi_counts[0]));
			// Don't fork-storm if workers die immediately
			sleep1();
		}
	}
}
#endif

/* Create a listening socket and its accept conn (not polled yet:
 * polling creates the epoll fd, which must happen after fork(),
 * every worker needs its own).
 */
#if !ENABLE_FEATURE_UHTTPD_HTTPS
#define listen_on(bind,tmout,ka,tls) \
	listen_on(bind,tmout,ka)
#endif
static void listen_on(const char *bind_addr_or_port, unsigned timeout_sec, unsigned tcp_ka_sec,	int is_tls)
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
	 * from accept(). With FEATURE_IOLOOP_EPOLL, ioloop_want_read12(..., 2)
	 * uses EPOLLEXCLUSIVE: only one worker is woken up.
	 */
//TODO: backlog of 64 might need increasing (bursts of new conns?),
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
	setsockopt_int(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, LOWAT_SIZE);
#endif
	if (tcp_ka_sec) {
		/* -A: TCP keepalive, same parameters as OpenWRT uhttpd:
		 * first probe after 1 sec idle, then every SEC, 3 probes.
		 * Accepted sockets inherit these from the listening socket.
		 * (Mostly redundant with our -T/-k timeouts, for compat)
		 */
		setsockopt_1(fd, IPPROTO_TCP, TCP_KEEPIDLE);
		setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, tcp_ka_sec);
		setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT, 3);
		setsockopt_keepalive(fd);
	}

	a = new_ioloop_connection(sizeof(*a)); // fds are -1
	a->f12.read    = accept_new_client;
	a->f12.timeout = retry_accepting;
	a->f12.read_fd = fd;
	IF_FEATURE_UHTTPD_HTTPS(a->is_tls = is_tls;)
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
	max_conns = (max_conns * 3) + 8;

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
	max_conns -= 8;
	max_conns /= 3;
	// Why is there this +-8 dance, you ask?
	// We will transiently need a few more open fds, account for that
	// (probably can be 3 instead of 8, but what if I can't count?)

	if ((int)max_conns < 1)
		bb_error_msg_and_die("max conns per worker: %d", max_conns);
	if (G.verbose)
		bb_error_msg("max conns per worker: %d", max_conns);
	return max_conns;
}

int uhttpd_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int uhttpd_main(int argc UNUSED_PARAM, char **argv)
{
	llist_t *bind_list = NULL;
#if ENABLE_FEATURE_UHTTPD_HTTPS
	llist_t *tls_bind_list = NULL;
	const char *tls_cert = NULL;
	const char *tls_key = NULL;
#endif
	llist_t *cgi_limits_list = NULL;
	accept_conn_t *a;
	unsigned len;
	unsigned max_conns = 0; // 0: auto
	unsigned opt;
	unsigned timeout_sec = 30;
	unsigned idle_sec = 20;
	unsigned tcp_ka_sec = 0;
	unsigned nworkers = UINT_MAX; // auto
	unsigned env_cnt;
	char *envbuf_end;

	// The CGI environ builder appends our environ's entries
	// (envp[] slots, one pointer each) and the terminating NULL
	// to the env vars it constructs in envbuf[] - count them now,
	// INIT_G() extends envbuf[] space right past sizeof(G)
	env_cnt = 0;
	if (environ) // yes, environ can be NULL: empty-env programs on some libcs
		while (environ[env_cnt])
			env_cnt++;
	INIT_G((env_cnt + 1) * sizeof(char *));
	// The very end of envbuf[]:
	envbuf_end = ((char*)&G) + sizeof(G) + (env_cnt + 1) * sizeof(char*);
	// The envp[] worst-case base (request-independent):
	// our environ's entries,
	// fixed vars, one slot per header line, NULL
	env_cnt += FIXED_ENVVAR_COUNT + MAX_HDR_LINES + 1;
	G.envp = ((char**)envbuf_end) - env_cnt;

#if ENABLE_LOCALE_SUPPORT
	// Undo busybox.c: we want to speak English in http (dates etc)
	setlocale(LC_TIME, "C");
#endif

	// NOMMU dirlist child: a re-execed copy of us
	// (fd 0 = the directory, fd 1 = the output pipe).
	// Secret parameter is argv[1] == "".
	if (re_execed && argv[1] && !argv[1][0])
		print_dirlist_and_exit(0, argv[2]);

	// Accept and ignore not-option args (OpenWRT does the same)
	G.home_httpd = ".";
	G.cgi_prefix = "/cgi-bin";
	G.cgi_timeout_sec = 60; // same default as OpenWRT's uhttpd
	opt = getopt32long(argv, "^"
			"fh:p:*" IF_FEATURE_UHTTPD_HTTPS("s:*C:K:") "vT:+k:+A:+I:*N:+n:*x:t:+D"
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
			, &G.home_httpd, &bind_list
			IF_FEATURE_UHTTPD_HTTPS(
				, &tls_bind_list, &tls_cert, &tls_key
			)
			, &timeout_sec, &idle_sec, &tcp_ka_sec
			, &G.index_files, &max_conns, &cgi_limits_list, &G.cgi_prefix, &G.cgi_timeout_sec
			IF_LONG_OPTS(
				, &nworkers
			)
			, &G.verbose
	);
#if 0 //option parsing debug
	bb_error_msg("G.verbose:%d", G.verbose);
	bb_error_msg("nworkers:%d", nworkers);
	bb_error_msg("D?:%d", opt & OPT_NO_DIRLIST);
	return 0;
#endif
	len = strlen(G.cgi_prefix);
	// OpenWRT removes trailing slashes from -x CGIDIR
	while (len > 0 && G.cgi_prefix[len - 1] == '/')
		len--;
	G.cgi_prefix_len = len;
	G.home_httpd_len = strlen(G.home_httpd); // for the CGI name cap
	if (!G.index_files) {
		// OpenWrt's uhttpd also tries index.htm, default.html, default.htm.
		// Add them if someone actually needs them
		llist_add_to_end(&G.index_files, (char*)"index.html");
	}
	// Timeouts have finite max range in ioloop: cap.
	// 0 would drop every connection at once: make it 1.
	if (timeout_sec > IOLOOP_TIMER_MAX_SEC)
		timeout_sec = IOLOOP_TIMER_MAX_SEC;
	if (timeout_sec == 0)
		timeout_sec = 1;
	G.timeout_us = timeout_sec * 1000000;
	if (idle_sec > IOLOOP_TIMER_MAX_SEC)
		idle_sec = IOLOOP_TIMER_MAX_SEC;
	G.idle_us = idle_sec * 1000000; // 0: close after response
	// -t also feeds ioloop timers (conns with a CGI in flight):
	// cap it like the others. 0 ("CGI timeout off") is a valid value
	if (G.cgi_timeout_sec > IOLOOP_TIMER_MAX_SEC)
		G.cgi_timeout_sec = IOLOOP_TIMER_MAX_SEC;
	if (cgi_limits_list) {
		// -n NUM[:[SEC][:/PREFIX]] (repeated). We count running CGIs
		// per PREFIX: this protects the machine from running
		// too many fat CGIs at once (OOM protection), and lets
		// different prefixes have different limits and -t timeouts.
		// The counters must be shared by all workers: mmap before
		// forking them (they inherit the mapping). MAP_ANONYMOUS
		// memory starts zeroed, and survives worker restarts.
		struct cgi_limit *spec;
		char *s;
		unsigned n = 0;
		llist_t *l = cgi_limits_list;

		while (l) {
			n++;
			l = l->link;
		}
		G.n_cgi_limits = n;
		G.cgi_counts = mmap(NULL, n * sizeof(G.cgi_counts[0]),
				PROT_READ | PROT_WRITE,
				MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		if (G.cgi_counts == MAP_FAILED)
			bb_simple_perror_msg_and_die("mmap");
		G.cgi_limits = spec = xzalloc(n * sizeof(G.cgi_limits[0]));
		while ((s = llist_pop(&cgi_limits_list)) != NULL) {
			char *p = strchr(s, ':');

			if (p)
				*p = '\0';
			//spec->l_timeout_sec = 0; // xzalloc did this already
			spec->l_prefix = "";
			spec->l_limit = xatou_range(s, 0, 1024 * 1024); // keep things sane (not close to signed overflow)
			//^^^ if 0, matching CGIs are always refused
			if (p) { // -n LIMIT:
				*p++ = ':';
				s = p;
				p = strchr(s, ':');
				if (p)
					*p = '\0';
				if (*s) { // -n LIMIT:SEC
					spec->l_timeout_sec = xatoi_positive(s);
					if (spec->l_timeout_sec > IOLOOP_TIMER_MAX_SEC)
						spec->l_timeout_sec = IOLOOP_TIMER_MAX_SEC;
				} // else: -n LIMIT::PREFIX, ->t_sec=0 ("use -t SEC")
				if (p) { // parse PREFIX
					*p++ = ':';
					if (*p != '/') // script names must start with '/'
						bb_error_msg_and_die("-n PREFIX must start with '/'");
					spec->l_prefix = p;
//not safe against 2Gb+ long option. Probably not possible on Linux
					spec->l_pfx_len = strlen(p);
				} // else: -n LIMIT:[SEC] ->prefix is ""
			} // else: -n LIMIT, ->t_sec=0, ->prefix=""

			if (spec->l_timeout_sec == 0)
				spec->l_timeout_sec = G.cgi_timeout_sec;
			spec++;
		}
	}

#if ENABLE_FEATURE_UHTTPD_HTTPS
	if (tls_bind_list) {
		// -s given: load the server key/cert once, before the fork.
		// Either -K key + -C cert, or a combined -C PEM file.
		if (!tls_cert && !tls_key)
			bb_simple_error_msg_and_die("-s requires -C or -K");
		G.server_ctx = tls_create_server_ctx(tls_key, tls_cert);
		if (!G.server_ctx)
			bb_simple_error_msg_and_die("can not load TLS cert/key");
	}
#endif

	// Daemonize before opening the socket: on NOMMU, this re-execs us
	if (!(opt & OPT_FOREGROUND)) {
		bb_daemonize_or_rexec(0, argv); // don't change current directory
		// OpenWRT's uhttpd does not do this:
		//// stderr is /dev/null now: log to syslog
		//openlog(applet_name, LOG_PID, LOG_DAEMON);
		//logmode = LOGMODE_SYSLOG;
	} else {
		// Make sure the listening socket, accepted fds etc
		// can't become 0,1,2 ("uhttpd -f 0>&-" etc)
		bb_sanitize_stdio();
	}

	if (!bind_list
	IF_FEATURE_UHTTPD_HTTPS(&& !tls_bind_list)
	) {
		llist_add_to_end(&bind_list, (char*)"80");
	}
	while (bind_list)
		listen_on(llist_pop(&bind_list), timeout_sec, tcp_ka_sec, /*is_tls:*/ 0);
#if ENABLE_FEATURE_UHTTPD_HTTPS
	while (tls_bind_list)
		listen_on(llist_pop(&tls_bind_list), timeout_sec, tcp_ka_sec, /*is_tls:*/ 1);
#endif

	// After creating sockets: relative "local:PATH" is relative to our cwd
	xchdir(G.home_httpd);

	// Writes to closed sockets should give EPIPE, not kill us.
	// (Set before forking workers: they inherit it.)
	signal(SIGPIPE, SIG_IGN);

#if BB_MMU
	if (nworkers > SANITY_LIMIT_WORKERS // someone has "uhttpd --workers $((BUGGY MATH))" scripted? Avert a disaster
	 // || nworkers == UINT_MAX // no --worker option given?
	) {
		nworkers = count_allowed_cpus(); // never zero
# if !ENABLE_FEATURE_IOLOOP_EPOLL
		// With select(), all workers' select() wait on the shared listening
		// socket: every new connection wakes all of them (thundering herd),
		// and every select() call takes the listening socket's wait queue lock
		// (select() re-registers on every call). Both costs grow with the
		// number of workers. With 512 workers on a 512-CPU machine:
		// 28 times fewer conns/sec than epoll, with 300+ CPUs burnt in sys.
		// Cap it. epoll has neither problem: EPOLLEXCLUSIVE, registers once.
		if (nworkers > 8)
			nworkers = 8; // (explicit --workers N is not capped)
# endif
	}
#else
	nworkers = 1; // (no workers on NOMMU yet, see TODO below)
#endif
	// Connection limit (per worker)
	if (max_conns != 0) {
		// -N MAX is for all workers together: each gets its share,
		// rounded up (the total can be a bit more than MAX)
		if (nworkers != 0)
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
	if (nworkers != 0) {
		// ^^ NOT "nworkers > 1"!
		// We always have a "watcher" process, even for just one worker,
		// this allows to not worry about rare errors in workers
		// (OOMs, potential rarely triggering crashing bugs we did not find yet).
		// Only explicit "--workers 0" makes us not have a watcher.
		// We don't document this in --help ;)
		run_master(nworkers); // returns only in a worker
	} // else: with 1 worker, no master process: we run the loop ourselves
#else
//TODO: NOMMU: no fork(); start workers with vfork+re-exec, passing the listening fd
#endif
	// Auto-reap dead CGI processes: the server never tracks, waits for
	// or signals them (the -t timeout is alarm() inside the CGI itself),
	// so there are no zombies and no pid-reuse races.
	// (Workers only, not the master: its waitpid(-1) for dead workers
	// would fail with ECHILD)
	signal(SIGCHLD, SIG_IGN);

	dbg("worker pid:%d", (int)getpid());

	// Only accept conns exist yet: start polling their listening sockets
	for (a = G.accept_conns; a; a = a->next_accept_conn)
		ioloop_want_read12(a, 2); // 2: wake only one worker

	// Never returns: accept conns are never removed
	ioloop_run(&G.io);

	return EXIT_SUCCESS;
}
