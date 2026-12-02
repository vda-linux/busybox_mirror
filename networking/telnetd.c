/* vi: set sw=4 ts=4: */
/*
 * Simple telnet server
 * Bjorn Wesen, Axis Communications AB (bjornw@axis.com)
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 *
 * ---------------------------------------------------------------------------
 * (C) Copyright 2000, Axis Communications AB, LUND, SWEDEN
 ****************************************************************************
 *
 * The telnetd manpage says it all:
 *
 * Telnetd operates by allocating a pseudo-terminal device (see pty(4)) for
 * a client, then creating a login process which has the slave side of the
 * pseudo-terminal as stdin, stdout, and stderr. Telnetd manipulates the
 * master side of the pseudo-terminal, implementing the telnet protocol and
 * passing characters between the remote client and the login process.
 *
 * Vladimir Oleynik <dzo@simtreas.ru> 2001
 * Set process group corrections, initial busybox port
 */
//config:config TELNETD
//config:	bool "telnetd (13 kb)"
//config:	default y
//config:	select FEATURE_SYSLOG
//config:	help
//config:	A daemon for the TELNET protocol, allowing you to log onto the host
//config:	running the daemon. Please keep in mind that the TELNET protocol
//config:	sends passwords in plain text. If you can't afford the space for an
//config:	SSH daemon and you trust your network, you may say 'y' here. As a
//config:	more secure alternative, you should seriously consider installing the
//config:	very small Dropbear SSH daemon instead:
//config:		http://matt.ucc.asn.au/dropbear/dropbear.html
//config:
//config:	Note that for busybox telnetd to work you need several things:
//config:	First of all, your kernel needs:
//config:		  CONFIG_UNIX98_PTYS=y
//config:
//config:	Next, you need a /dev/pts directory on your root filesystem:
//config:
//config:		  $ ls -ld /dev/pts
//config:		  drwxr-xr-x  2 root root 0 Sep 23 13:21 /dev/pts/
//config:
//config:	Next you need the pseudo terminal master multiplexer /dev/ptmx:
//config:
//config:		  $ ls -la /dev/ptmx
//config:		  crw-rw-rw-  1 root tty 5, 2 Sep 23 13:55 /dev/ptmx
//config:
//config:	Any /dev/ttyp[0-9]* files you may have can be removed.
//config:	Next, you need to mount the devpts filesystem on /dev/pts using:
//config:
//config:		  mount -t devpts devpts /dev/pts
//config:
//config:	You need to be sure that busybox has LOGIN and
//config:	FEATURE_SUID enabled. And finally, you should make
//config:	certain that busybox has been installed setuid root:
//config:
//config:		chown root.root /bin/busybox
//config:		chmod 4755 /bin/busybox
//config:
//config:	with all that done, telnetd _should_ work....
//config:
//config:config FEATURE_TELNETD_SELFTEST_DEBUG
//config:	bool "Include self-test (telnetd -@)"
//config:	default n
//config:	depends on TELNETD
//config:	help
//config:	  Include self-test code for pty/vhangup() behavior.
//config:	  Useful for development and validation on new platforms.
//config:
//config:config FEATURE_TELNETD_STANDALONE
//config:	bool "Support standalone telnetd (not inetd only)"
//config:	default y
//config:	depends on TELNETD
//config:	help
//config:	Selecting this will make telnetd able to run standalone.
//config:
//config:config FEATURE_TELNETD_PORT_DEFAULT
//config:	int "Default port"
//config:	default 23
//config:	range 1 65535
//config:	depends on FEATURE_TELNETD_STANDALONE
//config:
//config:config FEATURE_TELNETD_INETD_WAIT
//config:	bool "Support -w SEC option (inetd wait mode)"
//config:	default y
//config:	depends on FEATURE_TELNETD_STANDALONE
//config:	help
//config:	This option allows you to run telnetd in "inet wait" mode.
//config:	Example inetd.conf line (note "wait", not usual "nowait"):
//config:
//config:	telnet stream tcp wait root /bin/telnetd telnetd -w10
//config:
//config:	In this example, inetd passes _listening_ socket_ as fd 0
//config:	to telnetd when connection appears.
//config:	telnetd will wait for connections until all existing
//config:	connections are closed, and no new connections
//config:	appear during 10 seconds. Then it exits, and inetd continues
//config:	to listen for new connections.
//config:
//config:	This option is rarely used. "tcp nowait" is much more usual
//config:	way of running tcp services, including telnetd.
//config:	You most probably want to say N here.

//applet:IF_TELNETD(APPLET(telnetd, BB_DIR_USR_SBIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_TELNETD) += telnetd.o

//usage:#define telnetd_trivial_usage
//usage:       "[OPTIONS]"
//usage:#define telnetd_full_usage "\n\n"
//usage:       "Handle incoming telnet connections"
//usage:	IF_NOT_FEATURE_TELNETD_STANDALONE(" via inetd") "\n"
//usage:     "\n	-l LOGIN	Exec LOGIN on connect (default /bin/login)"
//usage:     "\n	-f ISSUE_FILE	Display ISSUE_FILE instead of /etc/issue.net"
//usage:     "\n	-K		Close connection as soon as login exits"
//usage:     "\n			(normally wait until all programs close slave pty)"
//usage:	IF_FEATURE_TELNETD_STANDALONE(
//usage:     "\n	-p PORT		Port to listen on. Default "STR(CONFIG_FEATURE_TELNETD_PORT_DEFAULT)
//usage:     "\n	-b ADDR[:PORT]	Address to bind to"
//usage:     "\n	-F		Run in foreground"
//usage:     "\n	-i		Inetd mode"
//usage:	IF_FEATURE_TELNETD_INETD_WAIT(
//usage:     "\n	-w SEC		Inetd 'wait' mode, linger time SEC"
//usage:     "\n		inetd.conf line: 23 stream tcp wait root telnetd telnetd -w10"
//usage:     "\n	-S		Log to syslog (implied by -i or without -F and -w)"
//usage:	)
//usage:	)
//usage:     "\n	-v		Verbose"

#include "libbb.h"
#include "common_bufsiz.h"
#include <syslog.h>
#include <arpa/telnet.h>

#define DEBUG         0
#define DEBUG_CLOSING 0
#define DEBUG_POLLING 0

#if DEBUG
# define dbg(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg(...) ((void)0)
#endif
#if DEBUG_CLOSING
# define dbg_close(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg_close(...) ((void)0)
#endif
#if DEBUG_POLLING
# define dbg_poll(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg_poll(...) ((void)0)
#endif

#define SELFTEST_VHANGUP 1
#define SELFTEST_NET2PTY 1
#define SELFTEST_PTY2NET 1

#define TESTDATA_SIZE (16 * 1024 * 1024)

#define SAVE_NET2PTY_INPUT    1
#define SAVE_NET2PTY_EXPECTED 1
#define SAVE_NET2PTY_ACTUAL   1

#define SAVE_PTY2NET_EXPECTED 1
#define SAVE_PTY2NET_ACTUAL   1

/* Must match getopt32 string */
enum {
	OPT_WATCHCHILD = (1 << 2), /* -K */
	OPT_INETD      = (1 << 3) * ENABLE_FEATURE_TELNETD_STANDALONE, /* -i */
	OPT_PORT       = (1 << 4) * ENABLE_FEATURE_TELNETD_STANDALONE, /* -p PORT */
	OPT_FOREGROUND = (1 << 6) * ENABLE_FEATURE_TELNETD_STANDALONE, /* -F */
	OPT_SYSLOG     = (1 << 7) * ENABLE_FEATURE_TELNETD_INETD_WAIT, /* -S */
	OPT_WAIT       = (1 << 8) * ENABLE_FEATURE_TELNETD_INETD_WAIT, /* -w SEC */
};

/* Globals */
struct globals {
	ioloop_state_t io;
	const char *loginpath;
	const char *issuefile;
	unsigned verbose;
	IF_FEATURE_TELNETD_INETD_WAIT(unsigned sec_linger;)
} FIX_ALIASING;
#define G (*(struct globals*)bb_common_bufsiz1)
#define INIT_G() do { \
	setup_common_bufsiz(); \
	G.loginpath = "/bin/login"; \
	G.issuefile = "/etc/issue.net"; \
} while (0)

#define log1(...) do { if (G.verbose) bb_error_msg(__VA_ARGS__); } while (0)

static NOINLINE void fabricate_ctrl_D_on_pty(int fd)
{
	struct termios tio;
	// Master pty can see slave's termios - abuse that
	if (tcgetattr(fd, &tio) != 0) {
		dbg_close("%s: no termios(%d)", __func__, fd);
		return;
	}
	dbg_close("%s: termios(%d) ICANON:%d,VEOF:%02x", __func__,
		fd, !!(tio.c_lflag & ICANON), (uint8_t)tio.c_cc[VEOF]);
	if ((tio.c_lflag & ICANON) && tio.c_cc[VEOF] != 0) {
		// _Should_ look like EOF on input on the slave side...
		write(fd, &tio.c_cc[VEOF], 1); // usually ^D
		// One ^D often won't do. If a program was blocked on read already,
		// ^D makes _that_ read return:
		//  read(0, "some data", 64) = 9
		// but the program will likely read more
		// (it did not interpret above as EOF), block, and die:
		//  read(0, 0x123456, 64) = ...<blocked>... -1 EIO
		//  +++ killed by SIGHUP +++
		// Well, I'm not greedy...
		write(fd, &tio.c_cc[VEOF], 1); // here is another EOF for you
		// If this doesn't work, they can see 0x04 bytes. Tough cookies
	}
}

#define TELNET_CONNECTION \
	STRUCT_CONNECTION \
	pid_t shell_pid;

enum { TO_PTY_BUFSIZE = 2 * 1024 };
enum { TO_PTY_BUFMASK = TO_PTY_BUFSIZE - 1 };
#define BUF2PTY_INC(n, inc) ((n) = ((n) + (inc)) & TO_PTY_BUFMASK)
#define BUF2PTY_DEC(n, dec) ((n) = ((n) - (dec)) & TO_PTY_BUFMASK)

enum { TO_NET_BUFSIZE = 2 * 1024 };
enum { TO_NET_BUFMASK = TO_NET_BUFSIZE - 1 };
#define BUF2NET_INC(n, inc) ((n) = ((n) + (inc)) & TO_NET_BUFMASK)

/* A telnet session is one bidirectional conn with two flows:
 * NET2PTY: f12.read_fd = netfd, f12.write_fd = ptyfd
 * PTY2NET: f21.read_fd = ptyfd, f21.write_fd = netfd
 * (in inetd mode, netfd is 0 for reading and 1 for writing).
 * The conn owns the fds: ioloop_flow_drop_*() closes an fd
 * only when no flow uses it anymore.
 * (selftest runs conns with only one of the flows: other flow's fds are -1)
 */
enum {
	NET2PTY = IOLOOP_FLOW12,
	PTY2NET = IOLOOP_FLOW21,
};
typedef struct telnet_conn {
	TELNET_CONNECTION
	struct {
		int rdidx, wridx, size;
		smallint skip_LF_or_NUL;
		unsigned char buf[TO_PTY_BUFSIZE];
	} n2p;
	struct {
		int rdidx, wridx, size;
		unsigned eio_count;
		smallint respond_to_AYT;
		char extra_byte_to_write;
		unsigned char buf[TO_NET_BUFSIZE];
	} p2n;
} telnet_conn_t;
#define BUF2PTY(ts) ((ts)->n2p.buf)
#define BUF2NET(ts) ((ts)->p2n.buf)

// Theory of operation
// (AKA "when should I close fds? when should I end the session?").
//
// NET2PTY flow:
//  read: read netfd into n2p buffer, preprocess IAC/CR sequences,
//   start polling ptyfd for writing if there is writable data.
//   EOF or error on netfd (no way to tell pty the difference): stop reading
//   netfd (drop it). When n2p buffer is written out, fabricate ^D and
//   hang up the pty after 20 ms pause (timer).
//  write: write n2p buffer to ptyfd. Write error: pty is dead, drop this
//   flow's fds (PTY2NET will see the error reading ptyfd too, and finish).
//  timer: 20 ms pause after netfd EOF ended: end the session.
// PTY2NET flow:
//  read: read ptyfd into p2n buffer, start polling netfd for writing.
//   EIO: retry 1 ms later (timer), up to 10 times (login may call vhangup()).
//   EOF/fatal error on ptyfd, or -K and shell exited: pty is dead,
//   drop ptyfd. When p2n buffer is sent, end the session.
//  write: send p2n buffer (escaping IACs), AYT responses. Write error:
//   client is gone, end the session.
//  timer: EIO retry.
// "End the session" = close all fds (closing ptyfd hangs up the pty:
// shell and its children get SIGHUP), remove and free the conn.
//
// Each of these functions needs to not forget to enable/disable read and/or
// write polling whenever conditions change (e.g. "buffer full -> can't read
// into it anymore, stop polling for reading"). Bugs here cause a stall
// (neither read nor write polled), calls to read with no free buffer,
// calls to write with no data to write.

/* End the session: close all fds (closing ptyfd hangs up the pty),
 * remove and free the conn. Returns -1 ("conn is gone").
 */
static int end_session(telnet_conn_t *ts)
{
	dbg_close("%s:%p shell_pid:%d", __func__, ts, ts->shell_pid);
	conn_close_fds_remove_and_free((void*)ts);
	return -1;
}

static unsigned char read_byte_unescaping_IAC(int *iac_cnt, unsigned char **pp)
{
	unsigned char c = *(*pp)++;
	// Theoretically, can check only first IAC: the second byte ought to be
	// IAC as well, anything else would be malformed data.
	// But there are buggy clients out there which simply do no IAC
	// escaping in NAWS: they simply send unescaped byte 0xFF
	// whenever heigth or width has 0xFF in its low byte.
	// Code here handles this "correctly" (as intended by buggy client).
	if (c == IAC && **pp == IAC) {
		(*iac_cnt)++;
		(*pp)++;  /* Skip the second IAC in IAC IAC sequence */
	}
	return c;
}

/* Process (consume) IAC commands and CR+LF/CR+NUL at the head of n2p buffer.
 * Return > 0 if there is data to write to pty.
 */
static int net_to_pty__process_special_sequences(telnet_conn_t *ts)
{
	unsigned char *buf;
	int size, increment;

 again:
	size = ts->n2p.size;
	if (size == 0)
		return 0;

	buf = BUF2PTY(ts) + ts->n2p.wridx;
	if (ts->n2p.skip_LF_or_NUL) {
		/* last char we wrote was '\r' */
		ts->n2p.skip_LF_or_NUL = 0;
		/* we have the next one: examine */
		if (buf[0] == '\n' || buf[0] == '\0') {
			increment = 1; /* drop it now */
 inc:
			BUF2PTY_INC(ts->n2p.wridx, increment);
			ts->n2p.size -= increment;
			goto again;
		}
		/* else: not '\r\n' or '\rNUL' */
	}
	if (buf[0] != IAC) /* very likely */
		return size;
	if (size == 1) { /* we only have one char: IAC */
 cant_write:
		if (ts->f12.read_fd < 0)
			ts->n2p.size = 0; /* EOF was seen: ignore incomplete IAC, prevent infinite loop */
		//bb_error_msg("cant_write");
		return 0; /* "can't write" */
	}

	/* size is >= 2 and buf[0] is IAC */
	//dbg_iac("size:%d %02x %02x", size, buf[0], buf[1]);

	/* Cannot process IACs which wrap around buffer's end.
	 * Worst case: IAC SB NAWS with all bytes IAC-escaped = 13 bytes */
	while (ts->n2p.wridx > TO_PTY_BUFSIZE - 14) {
		uint64_t v64;
		if (ts->n2p.wridx < ts->n2p.rdidx) {
			/* |.......WRxRD.| */
			/* Buffer is not wrapped */
			break;
		}
		/* Possible situations: */
		/* |xRD.......WRx| wrapped */
		/* |xxxxxxxxRDWRx| wrapped and full! rdidx = wridx */
		/* Rotate entire buffer 8 bytes back */
		v64 = *(uint64_t*)BUF2PTY(ts);
		memmove(BUF2PTY(ts), BUF2PTY(ts) + 8, TO_PTY_BUFSIZE - 8);
		*(uint64_t*)(BUF2PTY(ts) + TO_PTY_BUFSIZE - 8) = v64;
		ts->n2p.wridx -= 8; /* can't underflow */
		buf -= 8;
		BUF2PTY_DEC(ts->n2p.rdidx, 8); /* can underflow, use DEC() */
	}

	if (buf[1] == IAC) /* IAC-IAC: we have something to write */
		return size;

	if (buf[1] >= 240 && buf[1] <= 249) {
		/* 2-byte commands (240..250 and 255):
		 * IAC IAC (255) Literal 255.
		 * IAC SE  (240) End of subnegotiation. Treated as NOP.
		 * IAC NOP (241) NOP.
		 * IAC BRK (243) Break. Like serial line break. TODO via tcsendbreak()?
		 * IAC AYT (246) Are you there.
		 *  These don't look useful:
		 * IAC DM  (242) Data mark. What is this?
		 * IAC IP  (244) Suspend, interrupt or abort the process. (Ancient cousin of ^C).
		 * IAC AO  (245) Abort output. "You can continue running, but do not send me the output".
		 * IAC EC  (247) Erase character. The receiver should delete the last received char.
		 * IAC EL  (248) Erase line. The receiver should delete everything up to last newline.
		 * IAC GA  (249) Go ahead. For half-duplex lines: "now you talk".
		 */
		if (buf[1] == AYT && ts->f21.write_fd >= 0) {
			/* tell PTY2NET flow that AYT was seen */
			ts->p2n.respond_to_AYT = 1;
			dbg_poll("respond_to_AYT want_write fd:%d", ts->f21.write_fd);
			ioloop_want_write(ts, PTY2NET, 1);
		}
		/* NOP (241). Ignore (putty keepalive, etc) */
		/* All other 2-byte commands also treated as NOPs here */
		increment = 2;
		goto inc;
	}
	if (size <= 2) {
		/* only 2 bytes of the longer IAC is in the buffer */
		goto cant_write; /* incomplete, can't process */
	}
	if (buf[1] == SB) {
		if (buf[2] == TELOPT_NAWS) {
			// IAC,SB,TELOPT_NAWS,<4 bytes possibly IAC-escaped>,IAC,SE
			struct {
				struct winsize ws;
				int iac_cnt;
			} s;
			unsigned char *p;
			unsigned char byte45, byte67, byte89; /* read from from 4,5,6,7,8,9th bytes (in the worst case) */

			// The usual: IAC,SB,TELOPT_NAWS,w,w,h,h (IAC,SE later): 7 + 2 = 9 bytes
			// 255*HH:    IAC,SB,TELOPT_NAWS,0,255,255,h,h: 8 bytes (10 with IAC,SE)
			// The worst: IAC,SB,TELOPT_NAWS,w,w,w,w,h,h,h,h (eight IACs): 11 bytes (not counting IAC,SE)
			// We can't simply check for size < 11:
			// will mishandle IAC,SB,TELOPT_NAWS,w,w,h,h,IAC,SE,'A' (10 bytes)
			// the write of 'A' (ordinary visible char) can be delayed!
			// Also mishandles 255*HH case (10 bytes) by delaying its processing
			// until at least one more byte after it is received and size becomes >= 11.
			if (size < 9) // postpone parsing until have 9+ bytes
				goto cant_write;
			memset(&s, 0, sizeof(s)); // pixel sizes are set to 0
			//s.iac_cnt = 0; //done
			p = buf + 3;
			byte45 = read_byte_unescaping_IAC(&s.iac_cnt, &p);
			byte67 = read_byte_unescaping_IAC(&s.iac_cnt, &p);
			byte89 = read_byte_unescaping_IAC(&s.iac_cnt, &p); // fetches at most byte#9 - allowed by size
			// If any one of these is IAC, the NAWS seq must be at least 10 bytes.
			// IOW: it can't be case 'A' above. *Can* postpone if size == 10!
			if (size < 9 + s.iac_cnt) // if IAC was seen: postpone parsing until have 10 bytes
				goto cant_write;  // if 2+ IACs seen: postpone parsing until have 11 bytes
			s.ws.ws_col = (byte45 << 8) | byte67;
			s.ws.ws_row = (byte89 << 8) | read_byte_unescaping_IAC(&s.iac_cnt, &p); // fetches _at most_ byte#11 (if four IACs)

			if (s.ws.ws_col != 0 && s.ws.ws_row != 0) // don't provoke bugs elsewhere with "zero-sized screen"
				ioctl(ts->f12.write_fd, TIOCSWINSZ, (char *)&s.ws);
			log1("pfd:%d window size:%dx%d", ts->f12.write_fd, s.ws.ws_row, s.ws.ws_col);
			increment = p - buf;
			goto inc;
			// trailing IAC,SE will be eaten separately, as 2-byte NOP
		}
//fixme: skip them correctly
		/* else: other subnegs not supported yet */
	}

	/* Assume it is a 3-byte WILL/WONT/DO/DONT 251..254 command and skip it */
	dbg("ignoring IAC,%02x,%02x", buf[1], buf[2]);
	increment = 3;
	goto inc;
}

/* EOF on netfd was seen and n2p buffer is written out.
 * Fabricate ^D, and end the session after 20 ms pause.
 */
static void net_to_pty__start_hangup(telnet_conn_t *ts)
{
	dbg_close("EOF on netfd was seen, n2p.size:%d", ts->n2p.size);
	/* pty has a design problem: close(master_ptyfd)
	 * is defined as causing hangup on slave pty.
	 * Which discards all currently buffered unread data
	 * (in our case, all data we just wrote).
	 * usleep(20000) is a crude solution.
	 * A better one (does not block other conns):
	 */
	fabricate_ctrl_D_on_pty(ts->f12.write_fd);
	ioloop_set_timer(ts, NET2PTY, 20000);
}

/* We are called because n2p buffer is not empty and pty is ready for writing.
 * Write some buffer data to pty. Update wridx and size.
 * If buffer drained and netfd EOF was seen: start hangup.
 * In all cases, change read/write polling status if necessary.
 */
static int net_to_pty__write(void *this)
{
	telnet_conn_t *ts = this;
	int count;
	unsigned char *buf;
	unsigned char *found;

	buf = BUF2PTY(ts) + ts->n2p.wridx;
	count = MIN(TO_PTY_BUFSIZE - ts->n2p.wridx, ts->n2p.size);
	/* count is at least 1 here */

	found = memchr(buf, IAC, count);
	if (found == buf) {
		/* The first char is IAC.
		 * net_to_pty__process_special_sequences() ensures
		 * we are only called this way if there are two IAC.
		 * (If there is only one IAC, we don't poll for writing.
		 * If there was IAC+nonIAC(s), it was handled and "eaten").
		 * It also ensures buffer is not wrapping within 7 chars.
		 * Write one IAC. If that works, skip both.
		 */
//TODO: advance ptr by one, and memchr up to _next_ IAC (if any):
//this would write more data
		count = safe_write(ts->f12.write_fd, buf, 1);
		if (count > 0) {
			//dbg_iac("wrote: IAC");
			count = 2;
			goto adjust_buf;
		}
		goto check_for_write_error;
	}
	/* No leading IACs: found != buf.
	 * IOW: there is a "prefix" of non-IAC chars.
	 * Write only them, and return.
	 */
	if (found)
		count = found - buf;

	/* We map \r\n ==> \r for pragmatic reasons:
	 * many client implementations send \r\n when
	 * the user hits the CarriageReturn key.
	 * See RFC 1123 3.3.1 Telnet End-of-Line Convention.
	 */
	found = memchr(buf, '\r', count);
	if (found)
		count = found - buf + 1; /* write up to and including \r */
	count = safe_write(ts->f12.write_fd, buf, count);
	if (count <= 0)
		goto check_for_write_error;
	//dbg_iac("wrote: %s", bin_to_hex(buf, count));
	/* check is needed: imagine that write was _short_ */
	if (buf[count - 1] == '\r') /* last written byte was CR? */
		ts->n2p.skip_LF_or_NUL = 1;
 adjust_buf:
	BUF2PTY_INC(ts->n2p.wridx, count);
	if (ts->n2p.size == TO_PTY_BUFSIZE) { /* buffer transitioning from full to not-full? */
		dbg_poll("net_to_pty__write size:TO_PTY_BUFSIZE count:%d", count);
		if (ts->f12.read_fd >= 0) /* netfd EOF not seen yet? */
			ioloop_want_read(ts, NET2PTY, 1);
	}
	ts->n2p.size -= count;
	if (ts->n2p.size == 0) { /* very typical */
		/* Avoid buffer wrapping most of the time (-> have bigger writes) */
		ts->n2p.rdidx = 0;
		ts->n2p.wridx = 0;
	}
	/* Is there anything (complete) left to write? */
	if (net_to_pty__process_special_sequences(ts) <= 0) {
		/* No: buffer is empty or only has incomplete IAC seq */
		dbg_poll("net_to_pty__write nothing to write, n2p.size:%d", ts->n2p.size);
		ioloop_want_write(ts, NET2PTY, 0);
		if (ts->f12.read_fd < 0) /* netfd EOF was seen: we are done */
			net_to_pty__start_hangup(ts);
	}
	return 0; // "I did not remove myself"

 check_for_write_error:
	if (count == 0 || errno == EAGAIN)
		return 0;
	/* Write error on pty: pty is dead.
	 * Stop this flow. (PTY2NET flow will see the error reading ptyfd too,
	 * and will end the session). If no fds are left (selftest), we are done.
	 */
	dbg_close("write error on ptyfd:%d", ts->f12.write_fd);
	if (ioloop_flow_drop_fds(ts, NET2PTY))
		return end_session(ts);
	return 0;
}

/* Timer callback: final 20 ms pause after netfd EOF ended. Client is gone.
 * End the session: closing ptyfd hangs up the pty (shell and its children
 * get SIGHUP). Our ^D is not enough: shells with line editing (readline etc),
 * vi and other raw mode programs don't see it as EOF
 * (and fabricate_ctrl_D_on_pty() does nothing in non-canonical mode).
 * Unsent p2n data (if any) is dropped.
 */
static int net_to_pty__timeout(void *this)
{
	return end_session(this);
}

/* Read from socket to n2p buffer */
static int net_to_pty__read(void *this)
{
	telnet_conn_t *ts = this;
	int count;

	/* Calculate available space and contiguous segment */
	/* we ensure we never poll for read if buffer has 0 free bytes */
	count = TO_PTY_BUFSIZE - ts->n2p.size; /* > 0 */
	count = MIN(TO_PTY_BUFSIZE - ts->n2p.rdidx, count);
	/* Read into contiguous segment from rdidx */
	count = safe_read(ts->f12.read_fd, BUF2PTY(ts) + ts->n2p.rdidx, count);
	if (count <= 0) {
		if (count < 0 && errno == EAGAIN)
			return 0; // "didn't read anything"
		dbg_close("EOF/error on netfd:%d polling_for_write:%d", ts->f12.read_fd, ts->f12.polling_for_write);
		/* There is no way to signal to pty that input is in "error state",
		 * therefore treat both EOF and error the same: stop reading netfd
		 * (it's closed unless PTY2NET still writes to it),
		 * write out what we have, then hang up the pty.
		 */
		ioloop_flow_drop_read_fd(ts, NET2PTY);
		if (!ts->f12.polling_for_write) {
			/* The write side is drained already,
			 * we can't depend on it wrapping things up.
			 */
			net_to_pty__start_hangup(ts);
		}
		return 0; /* "didn't read anything" */
	}
	BUF2PTY_INC(ts->n2p.rdidx, count);
	ts->n2p.size += count;

	/* Must preprocess buffer, write function requires this */
	count = net_to_pty__process_special_sequences(ts);
	if (count > 0) { /* Is there writable data? */
		/* Start polling ptyfd for writing (NOP if we already do) */
		dbg_poll("net_to_pty count:%d want_write fd:%d", count, ts->f12.write_fd);
		ioloop_want_write(ts, NET2PTY, 1);
	}
	/* else: the entire received buffer contains no user data (e.g. IAC NOP) */

	if (ts->n2p.size == TO_PTY_BUFSIZE) { /* buffer transitioned from not-full to full? */
		dbg_poll("net_to_pty__read size:TO_PTY_BUFSIZE");
		ioloop_want_read(ts, NET2PTY, 0); /* stop polling netfd for reading */
	}

	return count; /* "did read something" */
}

static int pty_to_net__timeout(void *this)
{
	/* 1ms passed since EIO, try reading again */
	ioloop_want_read(this, PTY2NET, 1);
	return 0;
}

/* ptyfd is dead (EOF/error, or -K and shell exited): stop reading it.
 * Once p2n buffer is sent, end the session (NET2PTY flow is pointless
 * as well: nobody would read what it writes to pty).
 * Returns -1 if conn is gone.
 */
static int pty_to_net__pty_is_dead(telnet_conn_t *ts)
{
	dbg_close("pty is dead, ptyfd:%d p2n.size:%d", ts->f21.read_fd, ts->p2n.size);
	ioloop_flow_drop_read_fd(ts, PTY2NET);
	if (ts->p2n.size == 0 && !ts->p2n.extra_byte_to_write)
		return end_session(ts); /* nothing to send */
	return 0; /* stay alive yet: need to drain data to net */
}

/* Read from pty to p2n buffer, handling vhangup() EIO retries */
static int pty_to_net__read(void *this)
{
	telnet_conn_t *ts = this;
	int count;

	if (ts->shell_pid == -1) // -K and the process exited. Treat it as if ptyfd had an error
		return pty_to_net__pty_is_dead(ts);

	/* Calculate available space and contiguous segment */
	count = TO_NET_BUFSIZE - ts->p2n.size;
	// not zero: we are not polled for reading if buffer is full
	/* Read into contiguous segment from rdidx */
	count = MIN(TO_NET_BUFSIZE - ts->p2n.rdidx, count);
	count = safe_read(ts->f21.read_fd, BUF2NET(ts) + ts->p2n.rdidx, count);
	if (count <= 0) {
		if (count < 0) {
			if (errno == EAGAIN)
				return 0;
			/* login process might call vhangup(),
			 * which causes intermittent EIOs on read above
			 * (observed on kernel 4.12.0, not seen on 5.18.0).
			 * Try up to 10*1000 us.
			 */
			if (errno == EIO) {
				ts->p2n.eio_count++;
				dbg_close("EIO ptyfd:%d eio_count:%d %06u",
						ts->f21.read_fd, ts->p2n.eio_count,
						(unsigned)(monotonic_us() % 1000000)
				);
				if (ts->p2n.eio_count < 10) {
					ioloop_want_read(ts, PTY2NET, 0); /* do not read for now */
					ioloop_set_timer(ts, PTY2NET, 1000);
					return 0; /* "I read nothing", timer will retry 1 ms later */
				}
			} else {
				/* (what other read errors from pty are possible, apart from EIO?) */
				dbg_close("error on ptyfd:%d %m", ts->f21.read_fd);
			}
		}
		/* else: EOF (doesn't happen with master ptys on Linux when slave closes - always EIO instead?) */
		return pty_to_net__pty_is_dead(ts);
	}
	ts->p2n.eio_count = 0;

	BUF2NET_INC(ts->p2n.rdidx, count);
	if (ts->p2n.size == 0) {
		dbg_poll("pty_to_net buf z->nz want_write fd:%d", ts->f21.write_fd);
		ioloop_want_write(ts, PTY2NET, 1);
	}
	ts->p2n.size += count;
	if (ts->p2n.size == TO_NET_BUFSIZE)
		ioloop_want_read(ts, PTY2NET, 0);
	return count;
}

/* We are called because p2n buffer is not empty (or we need to respond to AYT/resend a byte)
 * and netfd is ready for writing.
 * Write some buffer data to netfd, escaping IACs; or write response to AYT.
 * Update wridx and size.
 * If buffer drained, stop polling to write; if pty is dead too, end the session.
 * If buffer transitioned from full to not-full, start polling for read.
 */
static int pty_to_net__write(void *this)
{
	telnet_conn_t *ts = this;
	int count;
	unsigned char *buf;
	unsigned char *iac_ptr;

	/* Did we fail to send a byte last time? */
	if (ts->p2n.extra_byte_to_write) {
		count = safe_write(ts->f21.write_fd, &ts->p2n.extra_byte_to_write, 1);
		if (count == 1) {
			ts->p2n.respond_to_AYT = 0; // the peer saw us just now
			ts->p2n.extra_byte_to_write = 0;
			if (ts->p2n.size == 0) /* this was the only byte we wanted to send */
				goto drained;
		}
		goto check_for_write_error;
	}
	/* Send AYT response if requested */
	if (ts->p2n.size == 0) {
		if (ts->p2n.respond_to_AYT) { /* other side pinged us? */
			/* Send back evidence that AYT was seen: IAC NOP */
			static const char ayt_response[2] ALIGN1 = { IAC, NOP };
			count = safe_write(ts->f21.write_fd, ayt_response, 2);
			if (count >= 1) {
				ts->p2n.respond_to_AYT = 0;
				if (count == 2)
					goto drained;
				ts->p2n.extra_byte_to_write = NOP; /* goddamit */
			}
			goto check_for_write_error;
		}
		/* nothing to write (we shouldn't have been polled, bug?) */
		goto drained;
	}

	buf = BUF2NET(ts) + ts->p2n.wridx;
	count = MIN(TO_NET_BUFSIZE - ts->p2n.wridx, ts->p2n.size);
	dbg("rem:%d sz:%d ch:0x%02x", TO_NET_BUFSIZE - ts->p2n.wridx, ts->p2n.size, *buf);

	if (*buf == IAC) {
		static const char IACIAC[2] ALIGN1 = { IAC, IAC };
		count = safe_write(ts->f21.write_fd, IACIAC, 2);
		if (count <= 1) {
			if (count < 1) /* wrote nothing? */
				goto check_for_write_error;
			/* Wrote only one byte of two. Amazing... */
			ts->p2n.extra_byte_to_write = IAC;
		}
		/* Consume one byte from buffer */
		count = 1;
	} else {
		/* Find next IAC or write up to end of segment */
		iac_ptr = memchr(buf, IAC, count);
		if (iac_ptr)
			count = iac_ptr - buf;
		count = safe_write(ts->f21.write_fd, buf, count);
		if (count <= 0)
			goto check_for_write_error;
	}

	/* count >= 1 now, and we did write _from the buffer_ */
	ts->p2n.respond_to_AYT = 0; // the peer now knows we are indeed here
	if (ts->p2n.size == TO_NET_BUFSIZE) { /* are we currently not polling for read? */
		if (ts->f21.read_fd >= 0) /* ptyfd did not error out? */
			ioloop_want_read(ts, PTY2NET, 1);
	}
	BUF2NET_INC(ts->p2n.wridx, count);
	ts->p2n.size -= count;
	if (ts->p2n.size != 0 || ts->p2n.extra_byte_to_write)
		return 0; // "I'm still alive"
	// Optimization: avoid buffer wrapping most of the time (-> have bigger writes)
	ts->p2n.rdidx = 0;
	ts->p2n.wridx = 0;
 drained:
	/* Nothing more to send */
	ioloop_want_write(ts, PTY2NET, 0);
	if (ts->f21.read_fd < 0) /* pty is dead and everything is sent: we are done */
		return end_session(ts);
	return 0; // "I'm still alive"

 check_for_write_error:
	if (count >= 0 || errno == EAGAIN) // "not error"
		return 0;
	/* Write error on netfd: client is gone. (If peer closes its read side
	 * with shutdown(SHUT_RD), we'll see EPIPE or ECONNRESET,
	 * both were seen to occur in practice). End the session.
	 */
	dbg_close("write error on netfd:%d", ts->f21.write_fd);
	return end_session(ts);
}

static telnet_conn_t *new_telnet_conn(void)
{
	telnet_conn_t *ts = new_ioloop_connection(sizeof(*ts)); /* fds are -1 */
	ts->f12.read    = net_to_pty__read;
	ts->f12.write   = net_to_pty__write;
	ts->f12.timeout = net_to_pty__timeout;
	ts->f21.read    = pty_to_net__read;
	ts->f21.write   = pty_to_net__write;
	ts->f21.timeout = pty_to_net__timeout;
	/* indexes and sizes are all 0 */
	return ts;
}

#if !ENABLE_FEATURE_TELNETD_STANDALONE
#define make_new_session(io, sockrd) \
	make_new_session(io)
#endif
static void make_new_session(ioloop_state_t *io, int sockrd)
{
	IF_NOT_FEATURE_TELNETD_STANDALONE(enum { sockrd = 0 };)
	const int sockwr = sockrd != 0 ? sockrd : 1;
	const char *login_argv[2];
	struct termios termbuf;
	int ptyfd, pid;
	char tty_name[GETPTY_BUFSIZE];

	/* Got a new connection, set up a pty */
	ptyfd = xgetpty(tty_name);
//FIXME: xgetpty can fail and make entire server go down
	ndelay_on(ptyfd);
	close_on_exec_on(ptyfd);

	/* SO_KEEPALIVE by popular demand */
	setsockopt_keepalive(sockrd);
	ndelay_on(sockrd);
	if (sockrd == 0) /* called with fd 0 (inetd mode?) */
		ndelay_on(sockwr);

	/* Make the telnet client understand we will echo characters so it
	 * should not do it locally. We don't tell the client to run linemode,
	 * because we want to handle line editing and tab completion and other
	 * stuff that requires char-by-char support. */
	{
		static const char iacs_to_send[] ALIGN1 = {
			IAC, WILL, TELOPT_ECHO, // "I will echo your chars"
			// (Not really, _we_ won't - our programs in pty usually
			// handle that. In practice, this says: "do not echo
			// your user's input chars back to him _on your side_".)
			IAC, WILL, TELOPT_SGA,  // "I assume full-duplex, won't send GA's"
			//IAC, DO, TELOPT_ECHO, //WRONG: "can you echo my chars to me"??
			IAC, DO, TELOPT_NAWS,   // "can you send me terminal size data?"
			// This requires telnetd.ctrlSQ.patch (incomplete):
			//IAC, DO, TELOPT_LFLOW,
		};
//Theoretically, our "WILL X" are requests and should only activate when client responds with "DO X".
//However, we do not wait/check for "DO"s. Why?
//There is nothing to "activate" on our side for TELOPT_ECHO.
//For TELOPT_SGA, we don't even have code to support sending/understanding GAs,
//so SGA is "always activated".
		/* Just stuff it into TCP stream! (no error check...) */
		safe_write(sockwr, iacs_to_send, sizeof(iacs_to_send));
	}

	fflush_all();
	pid = vfork(); /* NOMMU-friendly */
	if (pid < 0) {
		close(ptyfd);
		close(sockrd);
		bb_simple_perror_msg("vfork");
		return;
	}
	if (pid > 0) {
		/* Parent */
		telnet_conn_t *ts = new_telnet_conn();

		dbg("new session:%p", ts);
		ts->f12.read_fd  = sockrd; /* NET2PTY */
		ts->f12.write_fd = ptyfd;
		ts->f21.read_fd  = ptyfd;  /* PTY2NET */
		ts->f21.write_fd = sockwr;
		ts->shell_pid = pid;
		ioloop_insert_conn(io, (connection_t *)ts);
		/* Buffers are empty, we can read but not write */
		ioloop_want_read(ts, NET2PTY, 1);
		ioloop_want_read(ts, PTY2NET, 1);
		return;
	}

	/* Child */
	/* Careful - we are after vfork! */

	/* Restore default signal handling ASAP */
	bb_signals((1 << SIGCHLD) + (1 << SIGPIPE), SIG_DFL);

	/* Make new session and process group */
	//pid = getpid(); // redundant, setsid gives us our pid
	pid = setsid();

	/* Open the child's side of the pty */
	/* NB: setsid() disconnects from any previous ctty's. Therefore
	 * we must open child's side of the tty AFTER setsid! */
	close(0);
	xopen(tty_name, O_RDWR); /* fd 0: becomes our ctty */
	xdup2(0, 1);
	xdup2(0, 2);
	tcsetpgrp(0, pid); /* switch this tty's process group to us */

#if ENABLE_FEATURE_UTMP
	{
		len_and_sockaddr *lsa = get_peer_lsa(sockrd);
		char *hostname = NULL;
		if (lsa) {
			hostname = xmalloc_sockaddr2dotted(&lsa->u.sa);
			free(lsa);
		}
		write_new_utmp(pid, LOGIN_PROCESS, tty_name, /*username:*/ "LOGIN", hostname);
		IF_FEATURE_CLEAN_UP(free(hostname);)
	}
#endif

	/* The pseudo-terminal allocated to the client is configured to operate
	 * in cooked mode, and with XTABS CRMOD enabled (see tty(4)) */
	tcgetattr(0, &termbuf);
	termbuf.c_lflag |= ECHO; /* if we use readline we dont want this */
	termbuf.c_oflag |= ONLCR | XTABS;
	termbuf.c_iflag |= ICRNL;
	termbuf.c_iflag &= ~IXOFF;
	/*termbuf.c_lflag &= ~ICANON;*/
	tcsetattr_stdin_TCSANOW(&termbuf);

	/* Uses FILE-based I/O to stdout, but does fflush_all(),
	 * so should be safe with vfork.
	 * I fear, though, that some users will have ridiculously big
	 * issue files, and they may block writing to fd 1,
	 * (parent is supposed to read it, but parent waits
	 * for vforked child to exec!) */
	print_login_issue(G.issuefile, tty_name);

	/* Exec shell / login / whatever */
	login_argv[0] = G.loginpath;
	login_argv[1] = NULL;
	/* exec busybox applet (if PREFER_APPLETS=y), if that fails,
	 * exec external program.
	 * NB: sockrd is either 0 or has CLOEXEC set on it.
	 * ptyfd has CLOEXEC set on it too. These two fds will be closed here.
	 */
	BB_EXECVP(G.loginpath, (char **)login_argv);
	/* _exit is safer with vfork, and we shouldn't send message
	 * to remote clients anyway */
	_exit_FAILURE(); /*bb_perror_msg_and_die("execv %s", G.loginpath);*/
}


#if ENABLE_FEATURE_TELNETD_STANDALONE
struct accept_conn {
	TELNET_CONNECTION
};

static int accept_conn__accept(void *this)
{
	struct accept_conn *ts = this;
	int fd;

	dbg("%s:%d", __func__, __LINE__);
	fd = accept(ts->f12.read_fd, NULL, NULL);
//TODO: accept4(SOCK_NONBLOCK) - can remove ndelay_on() in make_new_session
//FIXME: if accept fails with EMFILE/ENFILE (also ENOBUFS/ENOMEM), the pending
//connection stays in the listen backlog, so the listening socket stays readable.
//We always want to read the listening socket, so poll returns at once,
//accept() fails again: 100% CPU busy loop until some fd gets freed.
//Fix: on these errors, ioloop_want_read(conn, IOLOOP_FLOW12, 0) and
//ioloop_set_timer(conn, IOLOOP_FLOW12, 100ms);
//in timeout(), ioloop_want_read(conn, IOLOOP_FLOW12, 1) again.
//(Alternative: keep a spare fd open; on EMFILE close it, accept + close
//the new connection, reopen the spare - this drops the client instead of
//leaving it waiting.)
//Related: if accept() succeeds but takes the last free fd, xgetpty()
//in make_new_session() fails and *dies*, killing all other sessions too.
	if (fd >= 0) {
		close_on_exec_on(fd);
		/* Create two new pipes and insert them into ioloop */
		make_new_session(ts->io, fd);
	}
	return 0;
}

static struct accept_conn *new_accept_conn(int fd)
{
	struct accept_conn *this = new_ioloop_connection(sizeof(*this)); /* fds are -1 */
	/* Only flow 12 is used, and only for reading */
	this->f12.read = accept_conn__accept;
	//this->f12.write, ->f12.timeout: never called
	this->f12.read_fd = fd;
	return this;
}
#endif

//FIXME: lost wakeup race. If SIGCHLD arrives after ioloop_run() checked
//for pending timers but before it went to sleep in poll, the kick
//(ioloop_set_timer(conn, 0)) is not acted upon until some unrelated
//fd activity or timeout wakes it up.
//Usually harmless: shell exit also makes the pty master readable (EIO),
//but with -K and the pty slave still held open by a background process,
//the session can stay open indefinitely.
//Fix: self-pipe - the handler writes a byte to a nonblocking pipe,
//its read end is a conn in the ioloop whose read() drains the pipe,
//reaps children and marks conns (this also moves the work out of
//the signal handler: update_utmp_DEAD_PROCESS() is not async-signal-safe).
//Alternatively, block SIGCHLD except while in pselect()/ppoll().
static void handle_sigchld(int sig UNUSED_PARAM)
{
	int save_errno = errno;

	/* Looping: more than one child may have exited */
	while (1) {
		pid_t pid;
		struct telnet_conn *conn;

		pid = wait_any_nohang(NULL);
		if (pid <= 0)
			break;
		update_utmp_DEAD_PROCESS(pid);
		conn = (void*)G.io.conns;
		while (conn) {
			if (conn->shell_pid == pid) {
				/* mark the conn to close soon */
				conn->shell_pid = -1;
			}
			conn = (void*)conn->next;
		}
	}

	errno = save_errno;
}

#if ENABLE_FEATURE_TELNETD_SELFTEST_DEBUG

static char *bin_to_hex(const void *hash_value, unsigned hash_length)
{
	/* xzalloc zero-terminates */
	char *hex_value = xzalloc((hash_length * 2) + 1);
	bin2hex(hex_value, (char*)hash_value, hash_length);
	return auto_string(hex_value);
}

static int test_vhangup(void)
{
	char tty_name[GETPTY_BUFSIZE];
	int master_fd;
	int last_rc = 999;
	int last_errno = 0;
	unsigned long long last_change_ns, base_ns;

	bb_simple_info_msg("selftest: pty vhangup() behavior");

	master_fd = xgetpty(tty_name);
	ndelay_on(master_fd);

	fflush_all();
	if (xfork() == 0) {
		/* Child */
		//int slave_fd;
		int fd;

		/* vhangup() sends SIGHUP to the session, ignore it */
		signal(SIGHUP, SIG_IGN);

		applet_name = "vhangup child";

		close(master_fd);
		setsid();
		/*slave_fd =*/ xopen(tty_name, O_RDWR);

		fd = open("/dev/tty", O_RDWR);
		if (fd >= 0) {
			bb_simple_info_msg("/dev/tty opened OK - we have a ctty");
			close(fd);
		} else {
			bb_simple_perror_msg("/dev/tty");
		}

		bb_simple_info_msg("sleeping 0.2 sec before vhangup()");
		usleep(200*1000);

		bb_simple_info_msg("calling vhangup()");
		vhangup();

		fd = open("/dev/tty", O_RDWR);
		if (fd >= 0) {
			bb_simple_info_msg("/dev/tty opened OK - we still have a ctty");
			close(fd);
		} else {
			bb_simple_perror_msg("/dev/tty");
		}

		bb_simple_info_msg("sleeping 0.2 sec after vhangup()");
		usleep(200*1000);

		bb_simple_error_msg_and_die("exiting");
	}

	/* Parent */
	bb_simple_info_msg("nonblocking read() from pty master in a loop...");
	last_change_ns = monotonic_ns();

	base_ns = monotonic_ns();
	for (;;) {
		int rc;
		char buf[1];
		unsigned long long now_ns;

		errno = 0;
		rc = read(master_fd, buf, 1);
		now_ns = monotonic_ns() - base_ns;

		if (rc != last_rc || errno != last_errno) {
			bb_error_msg("t=%lluns: read()=%d errno=%d(%s)",
				now_ns,
				rc, errno, strerror(errno));
			last_rc = rc;
			last_errno = errno;
			last_change_ns = now_ns;
		}

		/* Exit if no change for a few seconds */
		if ((now_ns - last_change_ns) > 1000*1000*1000) {
			bb_simple_info_msg("no change for 1 second, loop stopped");
			break;
		}

		usleep(100); /* 100us polling - fast enough to catch transitions */
	}

	close(master_fd);
	waitpid(-1, NULL, 0);

	bb_simple_error_msg("vhangup test completed");
	return 0;
}
static int test_net_to_pty_data_integrity(void)
{
	unsigned char *input_data;
	unsigned char *expected_data;
	int input_size;
	int expected_size;
	uint32_t randbits;
	uint8_t expected_hash32[32];
	uint8_t hash_in_pty32[32];
	uint8_t dummy_byte;
	int sock_pair[2];
	char tty_name[GETPTY_BUFSIZE];
	int ptyfd;
	int i;
	int waitstatus, exitcode;

	bb_simple_info_msg("selftest: net_to_pty");

	/* Allocate buffer with paranoia space */
	input_data = xzalloc(TESTDATA_SIZE + 64);

	/* Generate nightmare input data:
	 * - Mostly random bytes
	 * - IAC bytes sprinkled in (1 in 16 probability)
	 * - IAC IAC sequences (1 in 32)
	 * - IAC SB TELOPT_NAWS sequences(1 in 32)
	 * - All sorts of IAC commands with random parameters
	 * - Malformed sequences
	 */
	randbits = 0;
	for (i = 0; i < TESTDATA_SIZE;) {
		unsigned _32possibilities;
		if (randbits == 0)
			randbits = random();
		_32possibilities = (randbits & 0x1f);
		randbits >>= 5;
		if (_32possibilities == 3 && (randbits & 0x7f) == 0) { /* 1 in 32*127=4*1k prob: long run of printables */
			if (i < TESTDATA_SIZE - 4*1024) {
				int end = i + ((4*1024 - 1) & random());
				while (i < end)
					input_data[i++] = (random() & 0x3f) + 0x20;
				continue;
			}
		}
		if (_32possibilities == 3) { /* CR,LF/NUL: 1 in 32 prob */
			input_data[i++] = '\r';
			input_data[i++] = randbits & 1 ? '\n' : '\0';
		} else
		if (_32possibilities == 2) { /* NAWS: 1 in 32 prob */
			input_data[i++] = IAC;
			input_data[i++] = SB;
			input_data[i++] = TELOPT_NAWS;
		} else
		if (_32possibilities == 1) { /* IAC: 1 in 32 prob */
			input_data[i++] = IAC;
			if (random() & 1) /* IAC IAC: 1 in 64 prob */
				input_data[i++] = IAC;
		} else {
			input_data[i++] = random();
		}
	}
	input_size = TESTDATA_SIZE;
	bb_error_msg("generated %d bytes of test data", input_size);
#if SAVE_NET2PTY_INPUT
	{
		int fd = xopen("input.bin", O_WRONLY | O_CREAT | O_TRUNC);
		xwrite(fd, input_data, input_size);
		close(fd);
		bb_error_msg("wrote input.bin");
	}
#endif
	/* Allocate expected output buffer */
	expected_data = xmalloc(TESTDATA_SIZE);

	/* Process input_data simulating net_to_pty transformations:
	 * - IAC IAC -> single IAC
	 * - IAC SB TELOPT_NAWS [4 bytes] IAC SE -> stripped
	 * - Other IAC sequences -> stripped
	 * - \r\n -> \r (skip the \n)
	 * - \r\0 -> \r (skip the \0)
	 */
	memset(input_data + input_size, 0, 64);
	expected_size = 0;
	i = 0;
	while (i < input_size) {
		/* Tail of 64 extra zero bytes allows to safely read beyond the end */
		if (input_data[i] == IAC) {
			if (input_data[i + 1] == IAC) {
				/* IAC IAC -> single IAC */
				expected_data[expected_size++] = IAC;
				i += 2;
				continue;
			}
			if (input_data[i + 1] >= 240 && input_data[i + 1] <= 249) {
				/* 2-byte IAC command (NOP, etc.) - skip */
				i += 2;
				continue;
			}
			if (input_data[i + 1] == SB) {
				/* IAC SB ... skip subnegotiation */
				if (input_data[i + 2] == TELOPT_NAWS) {
					/* IAC SB TELOPT_NAWS [4 IAC-encoded bytes] */
					i += 3; /* skip IAC SB TELOPT_NAWS */
					/* Skip 4 IAC-encoded bytes of window size */
//we _only_ consider IAC+IAC as meaning 'encoded byte 255'
//this is fine, but what about IAC+any_other_byte? It's simply invalid... we just treat it as a single byte 255
//(this matches what our code does elsewhere)
					i += 1 + (input_data[i] == IAC && input_data[i + 1] == IAC);
					i += 1 + (input_data[i] == IAC && input_data[i + 1] == IAC);
					i += 1 + (input_data[i] == IAC && input_data[i + 1] == IAC);
					i += 1 + (input_data[i] == IAC && input_data[i + 1] == IAC);
					continue;
//				} else {
//should do: /* Other subneg, skip to IAC SE */ but that's not what telnetd code is doing yet...
				}
			}
			/* Assumed 3-byte IAC WILL/WONT/DO/DONT - skip */
			i += 3;
			continue;
		}
		if (input_data[i] == '\r') {
			/* Write \r, check if followed by \n or \0 */
			expected_data[expected_size++] = '\r';
			i++;
			if (input_data[i] == '\n' || input_data[i] == '\0')
				i++; /* skip \n or \0 after \r */
			continue;
		}
		/* Regular byte */
		expected_data[expected_size++] = input_data[i++];
	}
	sha256_block(expected_data, expected_size, expected_hash32);
	bb_error_msg("expected %d bytes after net_to_pty processing. hash:%s", expected_size, bin_to_hex(expected_hash32, 32));
#if SAVE_NET2PTY_EXPECTED
	{
		int fd = xopen("expected.bin", O_WRONLY | O_CREAT | O_TRUNC);
		xwrite(fd, expected_data, expected_size);
		close(fd);
		bb_error_msg("wrote expected.bin");
	}
#endif
	free(expected_data);
	expected_data = NULL; /* to catch use-after-free */

	/* Create socketpair for network side */
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sock_pair) < 0)
		bb_simple_perror_msg_and_die("socketpair");

	fflush_all();
	if (xfork() == 0) {
		/* Fork writer child: writes telnet data to socket in random chunks */
		int written = 0;
		close(sock_pair[0]); /* close read end */

		applet_name = "tty input";

		while (written < input_size) {
			int chunk = (random() & 4095) + 1; /* 1 to 4096 bytes */
			if (written + chunk > input_size)
				chunk = input_size - written;

			chunk = safe_write(sock_pair[1], input_data + written, chunk);
			if (chunk > 0)
				written += chunk;

			/* Small random delay to vary timing */
			if ((random() & 0xf) == 0)
				usleep(random() & 0x3ff);
		}
		_exit(0);
	}
	close(sock_pair[1]); /* close write end */

	free(input_data);
	input_data = NULL; /* to catch use-after-free */

	/* Create pty pair */
	ptyfd = xgetpty(tty_name);

	if (xfork() == 0) {
		/* Fork reader child: reads from PTY slave */
		int slave_fd;
		int retry;
		int n;
		unsigned char read_buf[8192];
		int total_read = 0;
		struct termios termbuf;
		sha256_ctx_t ctx;
#if SAVE_NET2PTY_ACTUAL
		int out_fd = xopen("actual.bin", O_WRONLY | O_CREAT | O_TRUNC);
#endif
		applet_name = "pty reader";

		close(sock_pair[0]);
		close(ptyfd);

		slave_fd = xopen(tty_name, O_RDWR);
		setsid(); /* this loses ctty (no tty signals ^C, ^Z, ^\; no SIGHUP on master close (probably?)) */

		tcgetattr(slave_fd, &termbuf);
		cfmakeraw(&termbuf);
		tcsetattr(slave_fd, TCSANOW, &termbuf);
		//bb_error_msg("tty_name:'%s'", tty_name);

		/* Synchronize with master: "raw set, you can start writing" */
		dummy_byte = '!';
		safe_write(slave_fd, &dummy_byte, 1);

		sha256_begin(&ctx);
		/* Retry logic shows how master pty close looks on slave side:
		 * on kernel 5.18.0, I see EIO once, then (if I retry reads),
		 * I see EOFs (zero reads).
		 * What is not visible (but does happen) is that any
		 * unread-by-me buffered data is lost - something that
		 * wouldn't happen on pipes/socketpairs!
		 */
		retry = 0;
		for (;;) {
			n = safe_read(slave_fd, read_buf, sizeof(read_buf));
			if (n == 0) {
				retry++;
				bb_error_msg("EOF on read(%d)", retry);
				if (retry < 3) continue;
				break; /* EOF (parent closed master) - expected */
			}
			if (n < 0) {
				retry++;
				bb_perror_msg("read(%d)", retry);
				if (retry < 3) continue;
				break; /* error (parent closed master) - expected */
			}
			/* If happens, probably kernel bug! */
			if (retry != 0) bb_error_msg_and_die("READ DATA AFTER EOF/ERROR RETRY!!!");
#if SAVE_NET2PTY_ACTUAL
			xwrite(out_fd, read_buf, n);
#endif
			sha256_hash(&ctx, read_buf, n);
			total_read += n;
			// Test premature close on pty read side:
			//if (total_read >= 128*1024) _exit(0);
		}

		sha256_end(&ctx, hash_in_pty32);
		n = memcmp(hash_in_pty32, expected_hash32, 32);
		bb_error_msg("received %d bytes, hash:%s%s", total_read, bin_to_hex(hash_in_pty32, 32), n ? " MISMATCH" : "");
		_exit(!!n);
	}

	/* Parent: run the net_to_pty logic */
	{
		telnet_conn_t *conn;
		ioloop_state_t *io;
		int rc;

		io = new_ioloop_state();
		conn = new_telnet_conn(); /* only NET2PTY flow is used */
		conn->f12.read_fd = sock_pair[0];
		conn->f12.write_fd = ptyfd;
		ioloop_insert_conn(io, (void*)conn);
		ioloop_want_read(conn, NET2PTY, 1); /* initially, can only read */

		/* We must allow the pty child to change its tty to RAW
		 * before we start writing. Otherwise (it was observed),
		 * it can see a few \r -> \n remapped.
		 */
		safe_read(ptyfd, &dummy_byte, 1);

		rc = ioloop_run(io);
		bb_error_msg("ioloop_run:%d", rc);

		/* This should be done inside ioloop. Check where possible: */
		//free_connection(conn);
		if (close(sock_pair[0]) == 0) /* should be EBADF */
			bb_error_msg_and_die("BUG: net read side wasn't closed");
		if (close(ptyfd) == 0)
			bb_error_msg_and_die("BUG: pty write side wasn't closed");

		free_ioloop_state(io);
	}

	/* Wait for all children */
	exitcode = 0;
	while (safe_waitpid(-1, &waitstatus, 0) > 0)
		exitcode |= (waitstatus != 0);

	bb_error_msg("net_to_pty test completed: %d", exitcode);
	return exitcode;
}

static int test_pty_to_net_data_integrity(void)
{
	unsigned char *input_data;
	unsigned char *expected_data;
	int input_size;
	int expected_size;
	uint32_t randbits;
	uint8_t expected_hash32[32];
	uint8_t hash_from_net32[32];
	int sock_pair[2];
	char tty_name[GETPTY_BUFSIZE];
	int ptyfd;
	int i;
	int waitstatus, exitcode;

	bb_simple_info_msg("selftest: pty_to_net");

	/* Allocate buffer */
	input_data = xzalloc(TESTDATA_SIZE);

	/* Generate random data - this time we want lots of 0xFF (IAC) bytes
	 * to test IAC escaping (IAC -> IAC IAC)
	 */
	randbits = 0;
	for (i = 0; i < TESTDATA_SIZE;) {
		unsigned _32possibilities;
		if (randbits == 0)
			randbits = random();
		_32possibilities = (randbits & 0x1f);
		randbits >>= 5;

		if (_32possibilities == 1 && (randbits & 0x7f) == 0) {
			/* Long run of printables (1 in ~4k prob) */
			if (i < TESTDATA_SIZE - 4*1024) {
				int end = i + ((4*1024 - 1) & random());
				while (i < end)
					input_data[i++] = (random() & 0x3f) + 0x20;
				continue;
			}
		}
		if (_32possibilities == 1) {
			/* IAC byte: 1 in 32 prob */
			input_data[i++] = IAC;
		} else {
			input_data[i++] = random();
		}
	}
	input_size = TESTDATA_SIZE;
	bb_error_msg("generated %d bytes of test data", input_size);

	/* Allocate expected output buffer (worst case: all IACs doubled) */
	expected_data = xmalloc(TESTDATA_SIZE * 2);

	/* Process input_data simulating pty_to_net transformations:
	 * - IAC (0xFF) -> IAC IAC (doubled)
	 * - All other bytes pass through unchanged
	 */
	expected_size = 0;
	for (i = 0; i < input_size; i++) {
		if (input_data[i] == IAC) {
			expected_data[expected_size++] = IAC;
			expected_data[expected_size++] = IAC;
		} else {
			expected_data[expected_size++] = input_data[i];
		}
	}

	sha256_block(expected_data, expected_size, expected_hash32);
	bb_error_msg("expected %d bytes after pty_to_net processing. hash:%s",
		expected_size, bin_to_hex(expected_hash32, 32));

#if SAVE_PTY2NET_EXPECTED
	{
		int fd = xopen("expected.bin", O_WRONLY | O_CREAT | O_TRUNC);
		xwrite(fd, expected_data, expected_size);
		close(fd);
		bb_error_msg("wrote expected.bin");
	}
#endif

	free(expected_data);
	expected_data = NULL;

	/* Create socketpair for network side */
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sock_pair) < 0)
		bb_simple_perror_msg_and_die("socketpair");

	/* Create pty pair */
	ptyfd = xgetpty(tty_name);

	fflush_all();
	if (xfork() == 0) {
		/* Fork writer child: writes data to PTY slave */
		int slave_fd;
		int written = 0;
		struct termios termbuf;

		applet_name = "pty writer";

		close(sock_pair[0]);
		close(sock_pair[1]);
		close(ptyfd);

		slave_fd = xopen(tty_name, O_RDWR);
		//setsid(); /* lose ctty */

		/* Put PTY in raw mode */
		tcgetattr(slave_fd, &termbuf);
		cfmakeraw(&termbuf);
		tcsetattr(slave_fd, TCSANOW, &termbuf);

		while (written < input_size) {
			int n = (random() & 4095) + 1; /* 1 to 4096 bytes */
			if (n > input_size - written)
				n = input_size - written;
			n = safe_write(slave_fd, input_data + written, n);
			if (n < 0)
				bb_perror_msg_and_die("%s:%d: write error", __func__, __LINE__);
			written += n;
			/* Small random delay */
			if ((random() & 0xf) == 0)
				usleep(random() & 0x3ff);
		}
		_exit(0);
	}

	free(input_data);
	input_data = NULL;

	if (xfork() == 0) {
		/* Fork reader child: reads from network socket */
		int n;
		unsigned char read_buf[8192];
		int total_read = 0;
		sha256_ctx_t ctx;
#if SAVE_PTY2NET_ACTUAL
		int out_fd = xopen("actual.bin", O_WRONLY | O_CREAT | O_TRUNC);
#endif
		applet_name = "net reader";

		close(sock_pair[1]); /* close write end */
		close(ptyfd);

		sha256_begin(&ctx);
		for (;;) {
			n = safe_read(sock_pair[0], read_buf, sizeof(read_buf));
			if (n <= 0) {
				if (n < 0)
					bb_simple_perror_msg("read");
				break; /* EOF or error */
			}
			// To test what writer sees if we close read end:
			//shutdown(sock_pair[0], SHUT_RD);
			//sleep(2);
			//_exit(1);
#if SAVE_PTY2NET_ACTUAL
			xwrite(out_fd, read_buf, n);
#endif
			sha256_hash(&ctx, read_buf, n);
			total_read += n;
		}

		sha256_end(&ctx, hash_from_net32);
		n = memcmp(hash_from_net32, expected_hash32, 32);
		bb_error_msg("received %d bytes, hash:%s%s",
			total_read, bin_to_hex(hash_from_net32, 32), n ? " MISMATCH" : "");
		_exit(!!n);
	}

	close(sock_pair[0]); /* close read end */

	/* Parent: run the pty_to_net logic */
	{
		telnet_conn_t *conn;
		ioloop_state_t *io;
		int rc;

		io = new_ioloop_state();

		conn = new_telnet_conn(); /* only PTY2NET flow is used */
		conn->f21.read_fd = ptyfd;
		conn->f21.write_fd = sock_pair[1];
		ioloop_insert_conn(io, (void*)conn);
		ioloop_want_read(conn, PTY2NET, 1); /* initially, can only read */

		rc = ioloop_run(io);
		bb_error_msg("ioloop_run:%d", rc);

		/* This should be done inside ioloop. Check where possible: */
		//free_connection(conn);
		if (close(sock_pair[1]) == 0) /* should be EBADF */
			bb_error_msg_and_die("BUG: net write side wasn't closed");
		if (close(ptyfd) == 0)
			bb_error_msg_and_die("BUG: pty read side wasn't closed");

		free_ioloop_state(io);
	}

	/* Wait for all children */
	exitcode = 0;
	while (safe_waitpid(-1, &waitstatus, 0) > 0)
		exitcode |= (waitstatus != 0);

	bb_error_msg("pty_to_net test completed: %d", exitcode);
	return exitcode;
}

static void selftest(void)
{
	int exitcode = 0;
	srandom(12345);
	if (SELFTEST_VHANGUP) exitcode |= test_vhangup();
	if (SELFTEST_NET2PTY) exitcode |= test_net_to_pty_data_integrity();
	if (SELFTEST_PTY2NET) exitcode |= test_pty_to_net_data_integrity();
	bb_error_msg("selftest completed: %d", exitcode);
	_exit(exitcode);
}
#endif

int telnetd_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int telnetd_main(int argc UNUSED_PARAM, char **argv)
{
	unsigned opt;
#if ENABLE_FEATURE_TELNETD_STANDALONE
#define IS_INETD (opt & OPT_INETD)
	char *opt_bindaddr = NULL;
	char *opt_portnbr;
#else
	enum { IS_INETD = 1 };
#endif
	INIT_G();

	/* Even if !STANDALONE, we accept (and ignore) -i, thus people
	 * don't need to guess whether it's ok to pass -i to us */
	opt = getopt32(argv, "^"
			IF_FEATURE_TELNETD_SELFTEST_DEBUG("@")
			"f:l:Ki"
			IF_FEATURE_TELNETD_STANDALONE("p:b:F")
			IF_FEATURE_TELNETD_INETD_WAIT("Sw:+v") /* -w NUM */
			"\0"
			/* -w implies -F. -w and -i don't mix. -v counter */
			IF_FEATURE_TELNETD_INETD_WAIT("wF:i--w:w--i:vv")
			, &G.issuefile, &G.loginpath
			IF_FEATURE_TELNETD_STANDALONE(, &opt_portnbr, &opt_bindaddr)
			IF_FEATURE_TELNETD_INETD_WAIT(, &G.io.max_timeout)
			, &G.verbose
	);

#if ENABLE_FEATURE_TELNETD_SELFTEST_DEBUG
	if (opt & 1) { /* -@ is first option */
		selftest(); /* does not return */
	}
	opt >>= 1; /* Shift away the selftest bit */
#endif
	if (!IS_INETD /*&& !re_execed*/) {
		/* inform that we start in standalone mode?
		 * May be useful when people forget to give -i */
		/*bb_error_msg("listening for connections");*/
		if (!(opt & OPT_FOREGROUND)) {
			/* DAEMON_CHDIR_ROOT was giving inconsistent
			 * behavior with/without -F, -i */
			bb_daemonize_or_rexec(0 /*was DAEMON_CHDIR_ROOT*/, argv);
		}
	}
	/* Redirect log to syslog early, if needed */
	if (IS_INETD || (opt & OPT_SYSLOG) || !(opt & OPT_FOREGROUND)) {
		openlog(applet_name, LOG_PID, LOG_DAEMON);
		logmode = LOGMODE_SYSLOG;
	}

	if (IS_INETD) {
		make_new_session(&G.io, 0);
	}
#if ENABLE_FEATURE_TELNETD_STANDALONE
	else {
		int master_fd = 0;
		/* For -w SEC, listening socket is 0. Otherwise: */
		if (!(opt & OPT_WAIT)) {
			unsigned portnbr = CONFIG_FEATURE_TELNETD_PORT_DEFAULT;
			if (opt & OPT_PORT)
				portnbr = xatou16(opt_portnbr);
			/* If someone would run "telnetd 0>&-", we can get terribly confused. */
			/* Nake sure master_fd, or accept() result fd, etc, cant become 0 or 1: */
			bb_sanitize_stdio();
			master_fd = create_and_bind_stream_or_die(opt_bindaddr, portnbr);
			xlisten(master_fd, 1);
		}
		close_on_exec_on(master_fd);
		{
			struct accept_conn *ac = new_accept_conn(master_fd);
			ioloop_insert_conn(&G.io, (void *)ac);
			ioloop_want_read(ac, IOLOOP_FLOW12, 1); /* always */
		}
	}
#endif
	/* We don't want to die if just one session is broken */
	signal(SIGPIPE, SIG_IGN);

	if (opt & OPT_WATCHCHILD)
		signal(SIGCHLD, handle_sigchld);
	else /* prevent dead children from becoming zombies */
		signal(SIGCHLD, SIG_IGN);

#if ENABLE_FEATURE_TELNETD_INETD_WAIT
	if (G.io.max_timeout > IOLOOP_TIMER_MAX_SEC)
		G.io.max_timeout = IOLOOP_TIMER_MAX_SEC;
	G.io.max_timeout *= 1000000;
#endif
	G.io.flags |= IOLOOP_FLAG_EXIT_IF_TIMEOUT;
	for (;;) {
		int rc = ioloop_run(&G.io);
		if (rc == IOLOOP_NO_CONNS) {
			/* inetd mode (not -w), and it's closed now */
			dbg_close("connection is closed");
			break;
		}
		/* else: timeout */
#if ENABLE_FEATURE_TELNETD_INETD_WAIT
		if (1 /* rc == IOLOOP_TIMEOUT */
		 && (!G.io.conns || !G.io.conns->next) /* only accept conn exists */
		) {
			dbg_close("-w TIMEOUT:%dus", G.io.max_timeout);
			break;
		}
#endif
		dbg("timeout, but sessions exist: continue looping");
	}
	dbg_close("terminating");
	return EXIT_SUCCESS;
}
