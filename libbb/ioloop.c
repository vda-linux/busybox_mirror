/* vi: set sw=4 ts=4: */
/*
 * Copyright (C) 2026 Denys Vlasenko <vda.linux@googlemail.com>
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//kbuild:lib-$(CONFIG_TELNETD) += ioloop.o
//kbuild:lib-$(CONFIG_TELNET) += ioloop.o
//kbuild:lib-$(CONFIG_UHTTPD) += ioloop.o

#include "libbb.h"

#if !ENABLE_FEATURE_IOLOOP_EPOLL
/* select() implementation of ioloop. See ioloop_epoll.c for epoll one */

#define SANITY_CHECK 1

#define DEBUG 0
#define DEBUG_WANT_RD 0
#define DEBUG_WANT_WR 0

#if DEBUG
# define dbg(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg(...) ((void)0)
#endif

#if DEBUG_WANT_RD
# define dbg_wantrd(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg_wantrd(...) ((void)0)
#endif

#if DEBUG_WANT_WR
# define dbg_wantwr(...) bb_error_msg(__VA_ARGS__)
#else
# define dbg_wantwr(...) ((void)0)
#endif

// A conn has two flows of data, f12 and f21. Each flow reads its read_fd
// and writes its write_fd, has its own read(), write() and timeout()
// callbacks, polling status and timer. Flows of one conn can share fds
// (typical: a socket is read by one flow and written by the other).
// Examples:
//  telnetd:   f12: socket -> pty,      f21: pty -> socket
//  telnet:    f12: socket -> stdout,   f21: stdin -> socket
//  CGI relay: f12: socket -> CGI's stdin pipe, f21: CGI's stdout pipe -> socket
//  inetd mode: socket can be read via fd 0 and written via fd 1.
//  One-directional conns (e.g. accept): f21's fds are -1.
// An fd may be used only by one conn.
//
// The conn owns its fds. ioloop_flowNM_drop_read_fd() / _write_fd() say
// "this flow is done with this fd": the fd is closed unless the other flow
// (or the other side of the same flow) still uses it. Thus flows never need
// to know whether the fd is shared, and no "set fd to -1 so that it's not
// closed" tricks are needed. When the conn has no fds left, it can be
// removed and freed.
//
// RULE: a callback may remove/free only its own conn ("this"), never another one.
// ioloop_run() saves conn->next before calling into a conn; if the callback
// frees some other conn which happens to be that "next" one, ioloop_run()
// uses freed memory. To make another conn go away, signal it instead
// (e.g. set a flag in it and set its timer to 0), and let it remove+free
// itself in its own callback. Inserting new conns from callbacks is fine
// (they are inserted at the head, and are first visited on the next iteration).
//
// read(), write(), timeout() return value:
// >= 0: No error (ioloop does not handle 0 specially)
// < 0: I freed the conn (do not use it). Other callbacks of this conn
//      are not called in this iteration.
// A read()/write() callback is called only if its flow still polls the fd
// (e.g. another callback of the same conn may turn its polling off,
// or drop its fd, in this iteration).
//
// Polling: ioloop_want_read/writeNM(conn, 1/0). Redundant calls are
// cheap NOPs, callers don't need to track polling status themselves.
// Turn off polling before changing a flow's fd (ioloop_flow_drop_*()
// do it for you).
//
// Write function, if it performs some processing, needs to account for the possibility
// that any "incomplete data, can't write, wait for more" logic should also check whether
// "more" is even possible: read side may be at EOF.
// Thus a hang: read not reading, write waits for more data.
//
// One-sided close, such as when HTTP/1.x client sends us
// "GET / HTTP/1.1\r\n\r\n" and closes its writing side with shutdown(SHUT_WR):
// when the flow's read() sees EOF, it drops its read_fd (stops reading);
// write() flushes remaining data to write_fd and then signals EOF to it:
// shutdown(SHUT_WR) for sockets, close() for pipes (how to do this for ptys!?)
// or simply drops it.

#define BPL (sizeof(long) * 8)
#define FDBIT_SET(set, fd)   ((set)[(unsigned)(fd) / BPL] |= 1UL << ((unsigned)(fd) % BPL))
#define FDBIT_CLEAR(set, fd) ((set)[(unsigned)(fd) / BPL] &= ~(1UL << ((unsigned)(fd) % BPL)))
#define FDBIT_ISSET(set, fd) (((set)[(unsigned)(fd) / BPL] >> ((unsigned)(fd) % BPL)) & 1)
//^^^^ FDBIT_ISSET can be better optimized (needing only 1 intermediate, not 2)

static NOINLINE unsigned grow_fdsets(ioloop_state_t *io, unsigned fd)
{
	uint8_t *p;
	/* Kernel reads fd_sets in longs: size must be a multiple of sizeof(long)
	 * (this also keeps wrbits aligned) */
	unsigned new = (fd / BPL + 1) * sizeof(long);
	unsigned old = io->fdbytes;

	/* Must preserve bits: we are called in the middle of filling the sets */
	p = xrealloc(io->rdbits, 2 * new);
	io->rdbits = (void*)p;
	/* [old, 2*old) -> [new, new+old) may overlap if new < 2*old */
	memmove(p + new, p + old, old);           /* move wrbits */
	memset(p + new + old, 0, new - old);      /* wrbits tail */
	memset(p + old, 0, new - old);            /* rdbits tail */
	return new; /* bytes */
}

#if SANITY_CHECK
/* Proposed rule (testing whether it's viable): fds can be shared only as
 * "endpoint 1": f12.read_fd == f21.write_fd,
 * "endpoint 2": f21.read_fd == f12.write_fd.
 * A flow never reads and writes the same fd, two flows never both
 * read (or both write) the same fd.
 * If it holds, fd_is_used() can be simpler.
 */
static void check_fd_sharing_rule(connection_t *c)
{
	int r12 = c->f12.read_fd, w12 = c->f12.write_fd;
	int r21 = c->f21.read_fd, w21 = c->f21.write_fd;
	if ((r12 >= 0 && (r12 == w12 || r12 == r21))
	 || (w21 >= 0 && (w21 == r21 || w21 == w12))
	) {
		bb_error_msg_and_die("BUG fd sharing: f12:%d->%d f21:%d->%d", r12, w12, r21, w21);
	}
}
#else
# define check_fd_sharing_rule(c) ((void)0)
#endif

#define WRBITS(io) (unsigned long*) ((char*)(io)->rdbits + (io)->fdbytes)

static void ioloop_want_read_f(connection_t *conn, int on, ioloop_flow_t *f)
{
	ioloop_state_t *io = conn->io;
	int fd;

	on = !!on;
	if (f->polling_for_read == on)
		return;
	f->polling_for_read = on;
	fd = f->read_fd;
#if SANITY_CHECK
	/* Polling status changes: fd must be valid
	 * (turn off polling *before* setting read_fd to -1) */
	if (fd < 0)
		bb_error_msg_and_die("BUG want read(flow:%d,fd:%d,%d)", f == &conn->f21, fd, on);
#endif
	if (on) {
		check_fd_sharing_rule(conn);
		if (fd >= io->fdbytes * 8)
			io->fdbytes = grow_fdsets(io, fd);
		dbg_wantrd("read on: flow:%d fd:%d io->fdbytes*8:%d", f == &conn->f21, fd, io->fdbytes * 8);
		FDBIT_SET(io->rdbits, fd);
	} else {
		dbg_wantrd("read off: flow:%d fd:%d io->fdbytes*8:%d", f == &conn->f21, fd, io->fdbytes * 8);
		/* fd < io->fdbytes * 8 is true: we were polling it */
		FDBIT_CLEAR(io->rdbits, fd);
	}
}
void FAST_FUNC ioloop_want_read12(void *this, int on)
{
	connection_t *conn = this;
	ioloop_want_read_f(conn, on, &conn->f12);
}
void FAST_FUNC ioloop_want_read21(void *this, int on)
{
	connection_t *conn = this;
	ioloop_want_read_f(conn, on, &conn->f21);
}

static void ioloop_want_write_f(connection_t *conn, int on, ioloop_flow_t *f)
{
	ioloop_state_t *io = conn->io;
	int fd;

	on = !!on;
	if (f->polling_for_write == on)
		return;
	f->polling_for_write = on;
	fd = f->write_fd;
#if SANITY_CHECK
	/* Polling status changes: fd must be valid
	 * (turn off polling *before* setting write_fd to -1) */
	if (fd < 0)
		bb_error_msg_and_die("BUG want write(flow:%d,fd:%d,%d)", f == &conn->f21, fd, on);
#endif
	if (on) {
		check_fd_sharing_rule(conn);
		if (fd >= io->fdbytes * 8)
			io->fdbytes = grow_fdsets(io, fd);
		dbg_wantwr("write on: flow:%d fd:%d io->fdbytes*8:%d", f == &conn->f21, fd, io->fdbytes * 8);
		FDBIT_SET(WRBITS(io), fd);
	} else {
		dbg_wantwr("write off: flow:%d fd:%d io->fdbytes*8:%d", f == &conn->f21, fd, io->fdbytes * 8);
		/* fd < io->fdbytes * 8 is true: we were polling it */
		FDBIT_CLEAR(WRBITS(io), fd);
	}
}
void FAST_FUNC ioloop_want_write12(void *this, int on)
{
	connection_t *conn = this;
	ioloop_want_write_f(conn, on, &conn->f12);
}
void FAST_FUNC ioloop_want_write21(void *this, int on)
{
	connection_t *conn = this;
	ioloop_want_write_f(conn, on, &conn->f21);
}

static void ioloop_set_timer_f(connection_t *conn, unsigned usec, ioloop_flow_t *f)
{
	f->deadline_us = monotonic_us() + usec;
	if (!f->has_deadline) {
		f->has_deadline = 1;
		conn->io->flows_with_deadlines++;
	}
}
void FAST_FUNC ioloop_set_timer12(void *this, unsigned usec)
{
	connection_t *conn = this;
	ioloop_set_timer_f(conn, usec, &conn->f12);
}
void FAST_FUNC ioloop_set_timer21(void *this, unsigned usec)
{
	connection_t *conn = this;
	ioloop_set_timer_f(conn, usec, &conn->f21);
}

/* Is fd still used by any of conn's flows? */
static int fd_is_used(connection_t *conn, int fd)
{
	return conn->f12.read_fd == fd || conn->f12.write_fd == fd
	    || conn->f21.read_fd == fd || conn->f21.write_fd == fd;
}

static int conn_has_no_fds(connection_t *conn)
{
	/* All are < 0 if and only if their bitwise AND is < 0
	 * (sign bit survives AND only if it's set in all of them) */
	return (conn->f12.read_fd & conn->f12.write_fd & conn->f21.read_fd & conn->f21.write_fd) < 0;
}

static int release_read_fd(connection_t *conn, ioloop_flow_t *f, int do_close)
{
	int fd = f->read_fd;

	if (fd >= 0) {
		ioloop_want_read_f(conn, 0, f); /* before changing fd */
		f->read_fd = -1;
		if (do_close && !fd_is_used(conn, fd))
			close(fd);
	}
	return conn_has_no_fds(conn);
}

static int release_write_fd(connection_t *conn, ioloop_flow_t *f, int do_close)
{
	int fd = f->write_fd;

	if (fd >= 0) {
		ioloop_want_write_f(conn, 0, f); /* before changing fd */
		f->write_fd = -1;
		if (do_close && !fd_is_used(conn, fd))
			close(fd);
	}
	return conn_has_no_fds(conn);
}

int FAST_FUNC ioloop_flow12_drop_read_fd(void *this)
{
	connection_t *conn = this;
	return release_read_fd(conn, &conn->f12, 1);
}
int FAST_FUNC ioloop_flow21_drop_read_fd(void *this)
{
	connection_t *conn = this;
	return release_read_fd(conn, &conn->f21, 1);
}

int FAST_FUNC ioloop_flow12_drop_write_fd(void *this)
{
	connection_t *conn = this;
	return release_write_fd(conn, &conn->f12, 1);
}
int FAST_FUNC ioloop_flow21_drop_write_fd(void *this)
{
	connection_t *conn = this;
	return release_write_fd(conn, &conn->f21, 1);
}

//int FAST_FUNC ioloop_flow12_forget_read_fd(void *this)
//{
//	connection_t *conn = this;
//	return release_read_fd(conn, &conn->f21, 0);
//}

int FAST_FUNC ioloop_flow21_forget_read_fd(void *this)
{
	connection_t *conn = this;
	return release_read_fd(conn, &conn->f21, 0);
}

int FAST_FUNC ioloop_flow12_forget_write_fd(void *this)
{
	connection_t *conn = this;
	return release_write_fd(conn, &conn->f12, 0);
}

//int FAST_FUNC ioloop_flow21_forget_write_fd(void *this)
//{
//	connection_t *conn = this;
//	return release_write_fd(conn, &conn->f21, 0);
//}

int FAST_FUNC ioloop_flow12_drop_fds(void *this)
{
	ioloop_flow12_drop_read_fd(this);
	return ioloop_flow12_drop_write_fd(this);
}
int FAST_FUNC ioloop_flow21_drop_fds(void *this)
{
	ioloop_flow21_drop_read_fd(this);
	return ioloop_flow21_drop_write_fd(this);
}

void FAST_FUNC ioloop_init_connection(void *this)
{
	connection_t *conn = this;
	conn->f12.read_fd = conn->f12.write_fd = -1;
	conn->f21.read_fd = conn->f21.write_fd = -1;
}

void* FAST_FUNC new_ioloop_connection(unsigned size)
{
	void *this = xzalloc(size);
	ioloop_init_connection(this);
	return this;
}

/* Inserts at the head: if called from a callback during ioloop_run(),
 * the new conn is not visited until the next iteration.
 */
void FAST_FUNC ioloop_insert_conn(ioloop_state_t *io, connection_t *conn)
{
	connection_t *next = io->conns;

	conn->io = io;
	conn->next = next;
	conn->pprev = &io->conns;
	if (next)
		next->pprev = &conn->next;
	io->conns = conn;
}

/* O(1). Must be called only once, only for an inserted conn
 * (removing twice crashes on NULL pprev - better than corrupting the list).
 */
void FAST_FUNC ioloop_remove_conn(ioloop_state_t *io UNUSED_PARAM, connection_t *conn)
{
	connection_t *next;

	if (conn->f12.has_deadline)
		conn->io->flows_with_deadlines--;
	if (conn->f21.has_deadline)
		conn->io->flows_with_deadlines--;

	next = conn->next;
	*conn->pprev = next;
	if (next)
		next->pprev = conn->pprev;
	conn->pprev = NULL;
}

void FAST_FUNC conn_close_fds(connection_t *conn)
{
	/* Each fd is closed once: when the last field referring to it is dropped */
	ioloop_flow12_drop_fds(conn);
	ioloop_flow21_drop_fds(conn);
}

void FAST_FUNC conn_close_fds_remove_and_free(connection_t *conn)
{
	conn_close_fds(conn);
	ioloop_remove_conn(conn->io, conn);
	free_connection(conn);
}

/* If flow's timer expired, run its timeout(). Update poll timeout.
 * Returns < 0 if conn was freed.
 */
static int run_flow_timer(ioloop_state_t *io, connection_t *conn, ioloop_flow_t *f,
		unsigned now, unsigned *poll_timeout_us)
{
	unsigned n;

	if (!f->has_deadline)
		return 0;
	n = f->deadline_us - now;
	if ((int)n <= 0) { /* deadline reached (<=: makes "timer = 0" fire on the next iteration) */
		f->has_deadline = 0;
		io->flows_with_deadlines--;
		if (f->timeout(conn) < 0)
			return -1; /* conn is gone */
		/* timeout() may have re-armed the timer: account for it */
		if (!f->has_deadline)
			return 0;
		n = f->deadline_us - now;
		if ((int)n < 0)
			n = 0;
	}
	if (n < *poll_timeout_us)
		*poll_timeout_us = n;
	return 0;
}

/* Linux select() is not limited to FD_SETSIZE fds, but FD_SET/FD_ISSET are
 * (with _FORTIFY_SOURCE, glibc aborts on fd >= FD_SETSIZE).
 * Use our own bit ops on variable-sized sets.
 */
/* NB: bit ops must stay on longs: on big-endian, fd_set bit order
 * within bytes differs from "byte fd/8, bit fd%8" */

int FAST_FUNC ioloop_run(ioloop_state_t *io)
{
	connection_t *conn;
	unsigned long *rdbits = NULL;
	unsigned long *wrbits;
	unsigned poll_timeout_us;
	int count;
	unsigned n;
	struct timeval tv;
	struct timeval *tv_ptr;

 again:
	conn = io->conns;
	if (!conn) {
		free(rdbits);
		return IOLOOP_NO_CONNS;
	}

	poll_timeout_us = io->max_timeout ? io->max_timeout : UINT_MAX;
	if (io->flows_with_deadlines != 0) {
		unsigned now = monotonic_us();
		while (conn) {
			connection_t *next = conn->next; /* in case conn is freed */
			if (run_flow_timer(io, conn, &conn->f12, now, &poll_timeout_us) >= 0)
				run_flow_timer(io, conn, &conn->f21, now, &poll_timeout_us);
			if (io->flows_with_deadlines == 0)
				break;
			conn = next;
		}
	}
	if (!io->conns) {
		free(rdbits);
		return IOLOOP_NO_CONNS; /* all conns removed themselves before we reached polling */
	}

	dbg("poll_timeout_us:%d", poll_timeout_us);
	tv_ptr = NULL; /* infinite timeout */
	if (poll_timeout_us != UINT_MAX) {
		tv.tv_sec = poll_timeout_us / 1000000;
		tv.tv_usec = poll_timeout_us % 1000000;
		tv_ptr = &tv;
	}

	/* Okay, let's poll for the ready fds! */
	n = io->fdbytes;
	rdbits = xrealloc(rdbits, n * 2);
	memcpy(rdbits, io->rdbits, n * 2);
	wrbits = (void*) ((char*)rdbits + n);
	n *= 8; /* how many bits in sets, same as number of fds, same as maxfd+1 */
	count = select(n, (void*)rdbits, (void*)wrbits, NULL, tv_ptr);
	dbg("select:%d", count);
	if (count <= 0) {
		/* 0: timeout */
		if (count == 0 && (io->flags & IOLOOP_FLAG_EXIT_IF_TIMEOUT)) {
			free(rdbits);
			return IOLOOP_TIMEOUT;
		}
		/* < 0: EINTR or ENOMEM */
		if (count < 0 && (io->flags & IOLOOP_FLAG_EXIT_IF_EINTR) && errno == EINTR) {
			free(rdbits);
			return IOLOOP_EINTR;
		}
		goto again;
	}

	/* Process what we found */
	conn = io->conns;
	while (conn) {
		connection_t *next = conn->next; /* in case conn freed */
		int fd;

		/* Callback is called only if the flow still polls its fd:
		 * a callback may turn off polling (or drop an fd) of another flow
		 * of the same conn after select() returned.
		 * (If polling is on, fd >= 0.)
		 * fd < maxfd+1 check: conns inserted after sets
		 * were filled may have fds beyond the sets' size.
		 * Writes first: they free buffer space for reads.
		 * Any callback returning < 0 means conn is gone.
		 */
#define READY(polling, set, fd) ((polling) && (fd) < n && FDBIT_ISSET(set, fd))
		fd = conn->f12.write_fd;
		if (READY(conn->f12.polling_for_write, wrbits, fd)) {
			dbg("f12 write_fd:%d ready", fd);
			if (conn->f12.write(conn) < 0)
				goto next1;
			if (--count == 0)
				break;
		}
		fd = conn->f21.write_fd;
		if (READY(conn->f21.polling_for_write, wrbits, fd)) {
			dbg("f21 write_fd:%d ready", fd);
			if (conn->f21.write(conn) < 0)
				goto next1;
			if (--count == 0)
				break;
		}
		fd = conn->f12.read_fd;
		if (READY(conn->f12.polling_for_read, rdbits, fd)) {
			dbg("f12 read_fd:%d ready", fd);
			if (conn->f12.read(conn) < 0)
				goto next1;
			if (--count == 0)
				break;
		}
		fd = conn->f21.read_fd;
		if (READY(conn->f21.polling_for_read, rdbits, fd)) {
			dbg("f21 read_fd:%d ready", fd);
			if (conn->f21.read(conn) < 0)
				goto next1;
			if (--count == 0)
				break;
		}
#undef READY
 next1:
		conn = next;
	}
	goto again;
}
#endif
