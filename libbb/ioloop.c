/* vi: set sw=4 ts=4: */
/*
 * Copyright (C) 2026 Denys Vlasenko <vda.linux@googlemail.com>
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//kbuild:lib-$(CONFIG_TELNETD) += ioloop.o
//kbuild:lib-$(CONFIG_TELNET) += ioloop.o

#include "libbb.h"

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

/* Redundant calls (polling status does not change) are cheap NOPs:
 * callers don't need to track polling status themselves.
 */
void FAST_FUNC ioloop_want_read(void *this, int on)
{
	connection_t *conn = this;
	ioloop_state_t *io = conn->io;
	int fd;

	on = !!on;
	if (conn->polling_for_read == on)
		return;
	conn->polling_for_read = on;
	fd = conn->read_fd;
#if SANITY_CHECK
	/* Polling status changes: fd must be valid
	 * (turn off polling *before* setting read_fd to -1) */
	if (fd < 0)
		bb_error_msg_and_die("BUG want read(%d,%d)", fd, on);
#endif
	if (on) {
		if (fd >= io->fdbytes * 8)
			io->fdbytes = grow_fdsets(io, fd);
		dbg_wantrd("read on: fd:%d io->fdbytes*8:%d", fd, io->fdbytes * 8);
		FDBIT_SET(io->rdbits, fd);
	} else {
		dbg_wantrd("read off: fd:%d io->fdbytes*8:%d", fd, io->fdbytes * 8);
		/* fd < io->fdbytes * 8 is true: we were polling it */
		FDBIT_CLEAR(io->rdbits, fd);
	}
}

#define WRBITS(io) (unsigned long*) ((char*)(io)->rdbits + (io)->fdbytes)
void FAST_FUNC ioloop_want_write(void *this, int on)
{
	connection_t *conn = this;
	ioloop_state_t *io = conn->io;
	int fd;

	on = !!on;
	if (conn->polling_for_write == on)
		return;
	conn->polling_for_write = on;
	fd = conn->write_fd;
#if SANITY_CHECK
	/* Polling status changes: fd must be valid
	 * (turn off polling *before* setting write_fd to -1) */
	if (fd < 0)
		bb_error_msg_and_die("BUG want write(%d,%d)", fd, on);
#endif
	if (on) {
		if (fd >= io->fdbytes * 8)
			io->fdbytes = grow_fdsets(io, fd);
		dbg_wantwr("write on: fd:%d io->fdbytes*8:%d", fd, io->fdbytes * 8);
		FDBIT_SET(WRBITS(io), fd);
	} else {
		dbg_wantwr("write off: fd:%d io->fdbytes*8:%d", fd, io->fdbytes * 8);
		/* fd < io->fdbytes * 8 is true: we were polling it */
		FDBIT_CLEAR(WRBITS(io), fd);
	}
}

void FAST_FUNC ioloop_set_timer(void *this, unsigned usec)
{
	connection_t *conn = this;
	conn->conn_deadline_us = monotonic_us() + usec;
	if (!conn->has_deadline) {
		conn->has_deadline = 1;
		conn->io->conns_with_deadlines++;
	}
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

	if (conn->has_deadline)
		conn->io->conns_with_deadlines--;

	next = conn->next;
	*conn->pprev = next;
	if (next)
		next->pprev = conn->pprev;
	conn->pprev = NULL;
}

void FAST_FUNC conn_close_fds(connection_t *conn)
{
	/* Before close: don't poll closed fds (NOPs if not polling) */
	ioloop_want_read(conn, 0);
	ioloop_want_write(conn, 0);
	if (conn->read_fd >= 0)
		close(conn->read_fd);
	if (conn->write_fd >= 0 && conn->write_fd != conn->read_fd)
		close(conn->write_fd);
	conn->write_fd = -1;
	conn->read_fd = -1;
}

void FAST_FUNC conn_close_fds_remove_and_free(connection_t *conn)
{
	conn_close_fds(conn);
	ioloop_remove_conn(conn->io, conn);
	free_connection(conn);
}

#ifdef UNUSED
void FAST_FUNC ioloop_close_fd_in_all_conns(ioloop_state_t *io, int fd)
{
	connection_t *conn;

	close(fd);
	conn = io->conns;
	while (conn) {
		if (conn->read_fd == fd)
			conn->read_fd = -1;
		if (conn->write_fd == fd)
			conn->write_fd = -1;
		conn = conn->next;
	}
}
#endif

// RULE: a callback may remove/free only its own conn ("this"), never another one.
// ioloop_run() saves conn->next before calling into a conn; if the callback
// frees some other conn which happens to be that "next" one, ioloop_run()
// uses freed memory. To make a sibling conn go away, signal it instead
// (e.g. set its read_fd/write_fd to -1, or set a flag), and let it
// remove+free itself in its own should_poll_*() call on the next iteration.
// (telnetd's net_to_pty/pty_to_net pair is an example.)
// Inserting new conns from callbacks is fine (they are inserted at the head,
// and are first visited on the next iteration).
//
// write() - Perform write
// Even if poll shows that write_fd become ready, the method will not be called if conn->write_fd become < 0.
// However, changing it to another fd >= 0 is a bug.
// >= 0: No error (ioloop() does not handle 0 specially)
// < 0: Error occurred, I probably freed myself (do not use my structure)
//
// Error returns from read() and write() will skip the opposite op.
// (Which one happens first depends on ioloop_run() code, as I write this, write()
// is done first - therefore read() can't skip write()).
// IOW: if you "remove(this)" in either of them you MUST return < 0.
//
// Write function, if it performs some processing, needs to account for the possibility
// that any "incomplete data, can't write, wait for more" logic should also check whether
// "more" is even possible: your other code may know that the read side is at EOF,
// and arrange for it to not be polled. Thus a hang: read not reading, write waits for more data.
//
// read() - Perform read
// Will not be called if read_fd become < 0.
// >= 0: No error (0 is EOF, ioloop() does not handle 0 specially)
// < 0: Error occurred, I probably freed myself (do not use my structure)
//
// Putting "this connection is dead, close+remove+free" code into read function
// is often inconvenient: if you got EOF/error on read, you still want to poll write side
// and try to write out the buffered data to it. Which means read() can't "remove+free".
// Instead, you can remember EOF/error and make future should_poll_read_fd() respond 0.
// One way is to close (if possible) read_fd, set it to -1 and use as a flag.
//
// If need to support one-sided close, such as when HTTP/1.x client sends us
// "GET / HTTP/1.1\r\n\r\n" and closes its writing side with shutdown(SHUT_WR),
// the idiom is that when read() sees EOF, it sets conn->read_fd to -1
// and subsequently should_poll_read_fd() always return 0 (no more attempts to read);
// write() flushes all remaining data to conn->write_fd and then signals EOF
// to write_fd: shutdown(SHUT_WR) for sockets, close() for pipes
// (how to do this for ptys!?).
// After this, should_poll_write_fd() can return 0 if fd has to stay open (socket)
// or can return -1 and free itself if fd is closed.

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
	if (io->conns_with_deadlines != 0) {
		unsigned now = monotonic_us();
		while (conn) {
			connection_t *next;
			next = conn->next; /* in case conn is freed */
			if (!conn->has_deadline)
				goto next;
			n = conn->conn_deadline_us - now;
			if ((int)n >= 0) {
				if (n < poll_timeout_us)
					poll_timeout_us = n;
				goto next;
			}
			conn->has_deadline = 0;
			io->conns_with_deadlines--;
			conn->timeout(conn); // how to use return value?!
			/* NB: can re-arm its deadline! (has_deadline can be 1 again here) */
			if (io->conns_with_deadlines == 0)
				break;
 next:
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
		int rcw;
		int fd;

		/* We do check for valid fd >=0: this means that conns
		 * may prevent I/O of other conns by setting fds to -1.
		 * fd < maxfd+1 check: conns inserted after sets
		 * were filled may have fds beyond the sets' size.
		 */
		fd = conn->write_fd;
		dbg("conn->write_fd:%d ?", fd);
		if (fd >= 0 && fd < n && FDBIT_ISSET(wrbits, fd)) {
			dbg("conn->write_fd:%d ready", fd);
			rcw = conn->write(conn);
			dbg("conn->write_fd:%d returned %d", fd, rcw);
			if (rcw < 0) {
				/* often indicates that conn is gone (freed), do not use it anymore */
				goto next1;
			}
			if (--count == 0)
				break;
		}
		fd = conn->read_fd;
		dbg("conn->read_fd:%d ?", fd);
		if (fd >= 0 && fd < n && FDBIT_ISSET(rdbits, fd)) {
			dbg("conn->read_fd:%d ready", fd);
			conn->read(conn);
			if (--count == 0)
				break;
		}
 next1:
		conn = next;
	}
	goto again;
}
