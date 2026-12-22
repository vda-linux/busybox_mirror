/* vi: set sw=4 ts=4: */
/*
 * Copyright (C) 2026 Denys Vlasenko <vda.linux@googlemail.com>
 *
 * Licensed under GPLv2, see file LICENSE in this source tree.
 */
//kbuild:lib-$(CONFIG_TELNETD) += ioloop_epoll.o
//kbuild:lib-$(CONFIG_TELNET) += ioloop_epoll.o
//kbuild:lib-$(CONFIG_UHTTPD) += ioloop_epoll.o

#include "libbb.h"

#if ENABLE_FEATURE_IOLOOP_EPOLL
/* epoll implementation of ioloop. See ioloop.c for select() one */
#include <sys/epoll.h>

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
// An fd may be used only by one conn: its epoll state
// can then be computed from this conn's flows alone.
//
// The conn owns its fds. ioloop_flowNM_drop_read_fd() / _write_fd() say
// "this flow is done with this fd": the fd is closed unless the other flow
// still uses it. Thus flows never need to know whether the fd is shared,
// and no "set fd to -1 so that it's not closed" tricks are needed.
// When the conn has no fds left, it can be removed and freed.
//
// A callback may remove/free only its own conn ("this"), never another one.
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
// Polling: ioloop_want_read/writeNM(conn, flow, 1/0). Redundant calls are
// cheap NOPs, callers don't need to track polling status themselves.
// Turn off polling before changing a flow's fd (ioloop_flow_drop_*()
// do it for you).
//
// Write function, if it performs some processing, needs to account for
// the possibility that any "incomplete data, can't write, wait for more"
// logic should also check whether "more" is even possible: read side may
// be at EOF. Thus a hang: read not reading, write waits for more data.
//
// One-sided close, such as when HTTP/1.x client sends us
// "GET / HTTP/1.1\r\n\r\n" and closes its writing side with shutdown(SHUT_WR):
// when the flow's read() sees EOF, it drops its read_fd (stops reading);
// write() flushes remaining data to write_fd and then signals EOF to it:
// shutdown(SHUT_WR) for sockets, close() for pipes (how to do this for ptys!?)
// or simply drops it.

#if SANITY_CHECK
// fds can be shared only as
// "endpoint 1": f12.read_fd == f21.write_fd,
// "endpoint 2": f21.read_fd == f12.write_fd.
// A flow never reads and writes the same fd, two flows never both
// read (or both write) the same fd.
// epoll code relies on it (see SLOT_xxx).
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

/* If flow's timer expired, run its timeout(). Update poll timeout.
 * Returns < 0 if conn was freed.
 */
static int run_flow_timer(connection_t *conn, ioloop_flow_t *f,
		unsigned now, unsigned *poll_timeout_us)
{
	unsigned n;

	if (!f->has_deadline)
		return 0;
	n = f->deadline_us - now;
	if ((int)n <= 0) { /* deadline reached (<=: makes "timer = 0" fire on the next iteration) */
		f->has_deadline = 0;
		conn->io->flows_with_deadlines--;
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

/* Run expired timers of all conns, compute poll timeout (UINT_MAX: none) */
static unsigned run_timers(ioloop_state_t *io)
{
	unsigned poll_timeout_us = io->max_timeout ? io->max_timeout : UINT_MAX;

	if (io->flows_with_deadlines != 0) {
		unsigned now = monotonic_us();
		connection_t *conn = io->conns;
		while (conn) {
			connection_t *next = conn->next; /* in case conn is freed */
			if (run_flow_timer(conn, &conn->f12, now, &poll_timeout_us) >= 0)
				run_flow_timer(conn, &conn->f21, now, &poll_timeout_us);
			if (io->flows_with_deadlines == 0)
				break;
			conn = next;
		}
	}
	return poll_timeout_us;
}

// No fd -> conn tables are needed:
// an fd is used by only one conn, and within a conn, only as
// "endpoint 1": f12.read_fd == f21.write_fd (if they are the same fd), or
// "endpoint 2": f21.read_fd == f12.write_fd.
// Thus an fd is polled for reading by at most one flow, and for writing
// by at most one flow (the other flow of the same conn): epoll events
// for an fd are derived from these two flows' polling status.
//
// epoll_event.data is the conn pointer, with low 2 bits telling which
// fd field (SLOT_xxx) the event is about. If the same fd is in two fields,
// the "read" field is used. (conns are aligned to at least 4 bytes).
//
// If a callback frees its conn, events for it later in the current batch
// are dropped (forget_conn_events()). If an fd is closed and reused for
// another conn, stale events for it have the old conn's pointer:
// its fd field is already -1, or it no longer polls: nothing is called.

enum {
	SLOT_R12 = 0, /* f12.read_fd */
	SLOT_W12 = 1, /* f12.write_fd */
	SLOT_R21 = 2, /* f21.read_fd */
	SLOT_W21 = 3, /* f21.write_fd */
	SLOT_MASK = 3,
};

static int *slot_fd(connection_t *c, unsigned slot)
{
	switch (slot) {
	case SLOT_R12: return &c->f12.read_fd;
	case SLOT_W12: return &c->f12.write_fd;
	case SLOT_R21: return &c->f21.read_fd;
	}
	return &c->f21.write_fd;
}

static int get_epoll_fd(ioloop_state_t *io)
{
	if (!io->epoll_fd) {
		/* Not in new_ioloop_state(): some users have ioloop_state_t
		 * in their globals. Created on first use: after uhttpd's fork,
		 * every worker has its own epoll set.
		 * CLOEXEC: e.g. telnetd's login children don't need it */
		io->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
		/* Getting fd 0 here is a coding bug: the caller must guarantee
		 * that fd 0 is busy (bb_sanitize_stdio(), or inetd mode),
		 * thus epoll_create1() can't return it */
		if (io->epoll_fd <= 0)
			bb_simple_perror_msg_and_die("epoll_create1");
	}
	return io->epoll_fd;
}

void FAST_FUNC free_ioloop_state(ioloop_state_t *io)
{
	if (io->epoll_fd)
		close(io->epoll_fd);
	free(io);
}

//TODO: coalesce epoll_ctl() calls. Today every polling change is
// applied at once: e.g. uhttpd's switch from reading the request to
// writing the response does want_read(off) (mask 0 -> EPOLL_CTL_DEL),
// then want_write(on) (-> EPOLL_CTL_ADD): 2 syscalls, and the reverse
// switch is 2 more, where one EPOLL_CTL_MOD each would do.
// Better: want_read/write() only record the new mask and put conn on
// a "dirty" list in io; ioloop_run() applies changes right before
// epoll_pwait(), and only where the final mask differs from what's
// registered (needs a registered mask per fd: 4 slots per conn).
// ioloop_remove_conn() must unlink conn from the dirty list.
// Catch: a pending DEL must NOT be deferred past close(fd). If the fd
// was dup'ed (e.g. inherited by a child), its registration survives
// close() and stale events would point to a freed conn. So
// release_read/write_fd() must apply the fd's pending change at once.
// Cheaper first step: when the mask becomes 0, EPOLL_CTL_MOD to 0
// instead of DEL (no epitem free + realloc), DEL only on fd release.

// Polling status of one direction of fd changes from "old" to "new".
// "shared": fd is also polled in the other direction (by the other flow).
static void update_epoll(connection_t *conn, int fd, unsigned slot,
		unsigned old_ev, unsigned new_ev, unsigned shared_ev, unsigned excl)
{
	struct epoll_event ev;
	int op;

	old_ev |= shared_ev;
	new_ev |= shared_ev;
	op = EPOLL_CTL_MOD;
	if (!old_ev)
		op = EPOLL_CTL_ADD;
	if (!new_ev)
		op = EPOLL_CTL_DEL;
	ev.events = new_ev;
	if (op == EPOLL_CTL_ADD)
		ev.events |= excl;
	ev.data.u64 = (uintptr_t)conn | slot;
	dbg("epoll_ctl(%d,fd:%d,ev:%x)", op, fd, ev.events);
	if (epoll_ctl(get_epoll_fd(conn->io), op, fd, &ev) != 0) {
		/* E.g. fd was closed while polled, or it is a regular file
		 * (can't be polled by epoll), or we MODed an EPOLLEXCLUSIVE fd.
		 * Be loud about it */
		bb_perror_msg_and_die("BUG? epoll_ctl(%d,fd:%d,ev:%x)", op, fd, ev.events);
	}
}

static void ioloop_want_read_f(connection_t *conn, int on, ioloop_flow_t *f)
{
	ioloop_flow_t *other;
	unsigned excl, shared_ev;
	int fd;

	excl = (on > 1) ? EPOLLEXCLUSIVE : 0;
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
	if (on)
		check_fd_sharing_rule(conn);
#endif
	dbg_wantrd("read %s: flow:%d fd:%d", on ? "on" : "off", f == &conn->f21, fd);
	/* The other flow may write to the same fd ("endpoint" fd) */
	other = (f == &conn->f12) ? &conn->f21 : &conn->f12;
	shared_ev = (other->write_fd == fd && other->polling_for_write) ? EPOLLOUT : 0;
	update_epoll(conn, fd,
		(f == &conn->f12) ? SLOT_R12 : SLOT_R21,
		on ? 0 : EPOLLIN, /* old */
		on ? EPOLLIN : 0, /* new */
		shared_ev, excl
	);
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

static void ioloop_want_write_f(void *this, int on, ioloop_flow_t *f)
{
	connection_t *conn = this;
	ioloop_flow_t *other;
	unsigned slot, shared_ev;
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
	if (on)
		check_fd_sharing_rule(conn);
#endif
	dbg_wantwr("write %s: flow:%d fd:%d", on ? "on" : "off", f == &conn->f21, fd);
	/* The other flow may read the same fd ("endpoint" fd).
	 * Then the event is tagged with the other flow's read slot */
	other = (f == &conn->f12) ? &conn->f21 : &conn->f12;
	shared_ev = 0;
	slot = (f == &conn->f12) ? SLOT_W12 : SLOT_W21;
	if (other->read_fd == fd) {
		slot = (f == &conn->f12) ? SLOT_R21 : SLOT_R12;
		if (other->polling_for_read)
			shared_ev = EPOLLIN;
	}
	update_epoll(conn, fd, slot,
		on ? 0 : EPOLLOUT, /* old */
		on ? EPOLLOUT : 0, /* new */
		shared_ev, 0
	);
}
void FAST_FUNC ioloop_want_write12(void *this, int on)
{
	connection_t *conn = this;
	ioloop_want_write_f(this, on, &conn->f12);
}
void FAST_FUNC ioloop_want_write21(void *this, int on)
{
	connection_t *conn = this;
	ioloop_want_write_f(this, on, &conn->f21);
}

/* conn is being removed (and freed): drop its events in the current batch */
static void forget_conn_events(ioloop_state_t *io, connection_t *conn)
{
	struct epoll_event *ev = io->batch;
	int i;

	for (i = 0; i < io->batch_cnt; i++) {
		if ((ev[i].data.u64 & ~(uint64_t)SLOT_MASK) == (uintptr_t)conn)
			ev[i].data.u64 = 0;
	}
}

/* Call callbacks for one event.
 * A callback returning < 0 has freed conn: call no more callbacks.
 */
static void dispatch_event(struct epoll_event *ev)
{
	connection_t *conn = (void*)(uintptr_t)(ev->data.u64 & ~(uint64_t)SLOT_MASK);
	unsigned e = ev->events;
	int fd;

	if (!conn) /* conn was freed */
		return;
	fd = *slot_fd(conn, ev->data.u64 & SLOT_MASK);
	if (fd < 0) /* fd was dropped */
		return;
	/* As with select(), error/hangup makes fd readable/writable:
	 * I/O on it will see the error.
	 * Callback is called only if the flow still polls the fd:
	 * a callback may turn off polling (or drop an fd) of another flow
	 * of the same conn after epoll_wait() returned.
	 * Writes first: they might free buffer space for reads.
	 */
	if (e & (EPOLLOUT | EPOLLERR | EPOLLHUP)) {
		if (conn->f12.write_fd == fd && conn->f12.polling_for_write) {
			dbg("f12 write_fd:%d ready", fd);
			if (conn->f12.write(conn) < 0)
				return;
		}
		if (conn->f21.write_fd == fd && conn->f21.polling_for_write) {
			dbg("f21 write_fd:%d ready", fd);
			if (conn->f21.write(conn) < 0)
				return;
		}
	}
	if (e & (EPOLLIN | EPOLLERR | EPOLLHUP)) {
		if (conn->f12.read_fd == fd && conn->f12.polling_for_read) {
			dbg("f12 read_fd:%d ready", fd);
			if (conn->f12.read(conn) < 0)
				return;
		}
		if (conn->f21.read_fd == fd && conn->f21.polling_for_read) {
			dbg("f21 read_fd:%d ready", fd);
			if (conn->f21.read(conn) < 0)
				return;
		}
	}
}

static void ioloop_set_timer_f(void *this, unsigned usec, ioloop_flow_t *f)
{
	connection_t *conn = this;
	f->deadline_us = monotonic_us() + usec;
	if (!f->has_deadline) {
		f->has_deadline = 1;
		conn->io->flows_with_deadlines++;
	}
}
void FAST_FUNC ioloop_set_timer12(void *this, unsigned usec)
{
	connection_t *conn = this;
	ioloop_set_timer_f(this, usec, &conn->f12);
}
void FAST_FUNC ioloop_set_timer21(void *this, unsigned usec)
{
	connection_t *conn = this;
	ioloop_set_timer_f(this, usec, &conn->f21);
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

static int release_read_fd(connection_t *conn, int do_close, ioloop_flow_t *f)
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

static int release_write_fd(connection_t *conn, int do_close, ioloop_flow_t *f)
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
	return release_read_fd(conn, /*close:*/ 1, &conn->f12);
}
int FAST_FUNC ioloop_flow21_drop_read_fd(void *this)
{
	connection_t *conn = this;
	return release_read_fd(conn, /*close:*/ 1, &conn->f21);
}

int FAST_FUNC ioloop_flow12_drop_write_fd(void *this)
{
	connection_t *conn = this;
	return release_write_fd(conn, /*close:*/ 1, &conn->f12);
}
int FAST_FUNC ioloop_flow21_drop_write_fd(void *this)
{
	connection_t *conn = this;
	return release_write_fd(conn, /*close:*/ 1, &conn->f21);
}

//int FAST_FUNC ioloop_flow12_forget_read_fd(void *this)
//{
//	connection_t *conn = this;
//	return release_read_fd(conn, /*close:*/ 0, &conn->f12);
//}
int FAST_FUNC ioloop_flow21_forget_read_fd(void *this)
{
	connection_t *conn = this;
	return release_read_fd(conn, /*close:*/ 0, &conn->f21);
}

int FAST_FUNC ioloop_flow12_forget_write_fd(void *this)
{
	connection_t *conn = this;
	return release_write_fd(conn, /*close:*/ 0, &conn->f12);
}
//int FAST_FUNC ioloop_flow21_forget_write_fd(void *this)
//{
//	connection_t *conn = this;
//	return release_write_fd(conn, /*close:*/ 0, &conn->f21);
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
	/* We may be in a callback called by ioloop_run(), which may have
	 * more events for this conn: it's going to be freed, forget them */
	forget_conn_events(conn->io, conn);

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

int FAST_FUNC ioloop_run(ioloop_state_t *io)
{
	struct epoll_event evs[64];

	for (;;) {
		unsigned poll_timeout_us;
		int timeout_ms;
		int count, i;

		if (!io->conns)
			return IOLOOP_NO_CONNS;
		poll_timeout_us = run_timers(io);
		if (!io->conns)
			return IOLOOP_NO_CONNS; /* all conns removed themselves before we reached polling */

		timeout_ms = -1; /* infinite timeout */
		if (poll_timeout_us != UINT_MAX) {
			/* Round up: waking up before the deadline would just
			 * cause another (very short) wait */
			timeout_ms = (poll_timeout_us + 999) / 1000;
		}
		/* epoll_pwait(..., NULL) is the same as epoll_wait(). Some libcs
		 * (musl) implement epoll_wait() via epoll_pwait(): calling it
		 * directly avoids linking in both */
		count = epoll_pwait(get_epoll_fd(io), evs, ARRAY_SIZE(evs), timeout_ms, NULL);
		dbg("epoll_wait(%d):%d", timeout_ms, count);
		if (count <= 0) {
			/* 0: timeout */
			if (count == 0 && (io->flags & IOLOOP_FLAG_EXIT_IF_TIMEOUT))
				return IOLOOP_TIMEOUT;
			/* < 0: EINTR */
			if (count < 0 && (io->flags & IOLOOP_FLAG_EXIT_IF_EINTR) && errno == EINTR)
				return IOLOOP_EINTR;
			continue;
		}

		/* (If more fds are ready than evs[] has room for,
		 * epoll is level-triggered: we'll get the rest next time) */
		// ioloop_remove_conn() needs to be able to inspect evs[]
		io->batch = evs;
		io->batch_cnt = count;
		for (i = 0; i < count; i++)
			dispatch_event(&evs[i]);
		/* Removals outside of ioloop_run() must see no batch */
		io->batch_cnt = 0;
		//io->batch = NULL; - not necessary, batch_cnt = 0 is enough
	}
}
#endif
