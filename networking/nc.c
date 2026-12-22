/* vi: set sw=4 ts=4: */
/*
 * nc: mini-netcat - built from the ground up for LRP
 *
 * Copyright (C) 1998, 1999  Charles P. Wright
 * Copyright (C) 1998  Dave Cinege
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
//config:config NC
//config:	bool "nc (11 kb)"
//config:	default y
//config:	help
//config:	A simple Unix utility which reads and writes data across network
//config:	connections. In minimal configuration has no options,
//config:	just "nc HOST PORT".
//config:
//config:config NETCAT
//config:	bool "netcat (11 kb)"
//config:	default n
//config:	help
//config:	Alias to nc.
//config:
//config:config NC_SERVER
//config:	bool "Netcat server options (-l)"
//config:	default y
//config:	depends on NC || NETCAT
//config:	help
//config:	Allow netcat to act as a server.
//config:
//config:config NC_EXTRA
//config:	bool "Netcat extensions (-iw, -f FILE, -e PROG)"
//config:	default y
//config:	depends on NC || NETCAT
//config:	help
//config:	Add -e (support for executing the rest of the command line after
//config:	making or receiving a successful connection), -i (delay interval for
//config:	lines sent), -w (timeout for initial connection).
//config:
//config:config NC_110_COMPAT
//config:	bool "Netcat 1.10 compatibility (+2.5k)"
//config:	default y
//config:	depends on NC || NETCAT
//config:	help
//config:	This option makes nc closely follow original nc-1.10.
//config:	The code is about 2.5k bigger.
//config:	The logic is much more correct, it has a proper bidirectional
//config:	non-deadlocking loop.
//config:	This enables -s ADDR, -n, -u, -v, -o FILE, -z options
//config:	but loses busybox-specific -f FILE extension.

//applet:IF_NC(APPLET(nc, BB_DIR_USR_BIN, BB_SUID_DROP))
//                 APPLET_ODDNAME:name    main location        suid_type     help
//applet:IF_NETCAT(APPLET_ODDNAME(netcat, nc,  BB_DIR_USR_BIN, BB_SUID_DROP, nc))

//kbuild:lib-$(CONFIG_NC) += nc.o
//kbuild:lib-$(CONFIG_NETCAT) += nc.o

#include "libbb.h"
#include <netinet/tcp.h>
#include "common_bufsiz.h"
#if ENABLE_NC_110_COMPAT
# include "nc_bloaty.c"
#else

//usage:#if !ENABLE_NC_110_COMPAT
//usage:
//usage:#if ENABLE_NC_SERVER || ENABLE_NC_EXTRA
//usage:#define NC_OPTIONS_STR "\n"
//usage:#else
//usage:#define NC_OPTIONS_STR
//usage:#endif
//usage:
//usage:#define nc_trivial_usage
//usage:	IF_NC_EXTRA("[-i SEC] [-w SEC] ")
//usage:	IF_NC_SERVER("{ -l"IF_NC_EXTRA("[l]")" [-p LPORT] | ")
//usage:		IF_NC_EXTRA("-f FILE | ")"IPADDR PORT"
//usage:	IF_NC_SERVER(" }")
//usage:	IF_NC_EXTRA(" [-e PROG]")
//usage:#define nc_full_usage "\n\n"
//usage:       "Connect to HOST:PORT"IF_NC_EXTRA(" or FILE")
//usage:       IF_NC_SERVER(", or accept connection on LPORT, ")
//usage:       "then copy data"
//usage:	NC_OPTIONS_STR
//usage:	IF_NC_SERVER(
//usage:     "\n	-l	Listen mode, for inbound connects"
//usage:	IF_NC_EXTRA(
//usage:     "\n		(use -ll with -e for persistent server)"
//usage:	)
//usage:     "\n	-p PORT	Local port"
//usage:	)
//usage:	IF_NC_EXTRA(
//usage:     "\n	-w SEC	Connect timeout"
//usage:     "\n	-i SEC	Delay interval for lines sent"
//usage:     "\n	-f FILE	Use file (ala /dev/ttyS0) instead of network"
//usage:     "\n	-e PROG	Run PROG after connect"
//usage:	)
//usage:
//usage:#define nc_notes_usage ""
//usage:	IF_NC_EXTRA(
//usage:       "To use netcat as a terminal emulator on a serial port:\n\n"
//usage:       "$ stty 115200 -F /dev/ttyS0\n"
//usage:       "$ stty raw -echo -ctlecho && nc -f /dev/ttyS0\n"
//usage:	)
//usage:
//usage:#define nc_example_usage
//usage:       "$ nc foobar.somedomain.com 25\n"
//usage:       "220 foobar ESMTP Exim 3.12 #1 Sat, 15 Apr 2000 00:03:02 -0600\n"
//usage:       "help\n"
//usage:       "214-Commands supported:\n"
//usage:       "214-    HELO EHLO MAIL RCPT DATA AUTH\n"
//usage:       "214     NOOP QUIT RSET HELP\n"
//usage:       "quit\n"
//usage:       "221 foobar closing connection\n"
//usage:
//usage:#endif

/* Lots of small differences in features
 * when compared to "standard" nc
 */

static void timeout(int signum UNUSED_PARAM)
{
	bb_simple_error_msg_and_die("timed out");
}

int nc_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int nc_main(int argc, char **argv)
{
	/* sfd sits _here_ only because of "repeat" option (-l -l). */
	int sfd = sfd; /* for gcc */
	int cfd = 0;
	unsigned lport = 0;
	IF_NOT_NC_SERVER(const) unsigned do_listen = 0;
	IF_NOT_NC_EXTRA (const) unsigned wsecs = 0;
	IF_NOT_NC_EXTRA (const) unsigned delay = 0;
	IF_NOT_NC_EXTRA (const int execparam = 0;)
	IF_NC_EXTRA     (char **execparam = NULL;)
	struct pollfd pfds[3];
	smallint wr_err;
	int opt; /* must be signed (getopt returns -1) */

	if (ENABLE_NC_SERVER || ENABLE_NC_EXTRA) {
		/* getopt32 is _almost_ usable:
		** it cannot handle "... -e PROG -PROG-OPT" */
		while ((opt = getopt(argc, argv,
			"" IF_NC_SERVER("lp:") IF_NC_EXTRA("w:i:f:e:v") )) > 0
		) {
			if (ENABLE_NC_SERVER && opt == 'l')
				IF_NC_SERVER(do_listen++);
			else if (ENABLE_NC_SERVER && opt == 'p')
				IF_NC_SERVER(lport = bb_lookup_port(optarg, "tcp", 0));
			else if (ENABLE_NC_EXTRA && opt == 'w')
				IF_NC_EXTRA( wsecs = xatou(optarg));
			else if (ENABLE_NC_EXTRA && opt == 'i')
				IF_NC_EXTRA( delay = xatou(optarg));
			else if (ENABLE_NC_EXTRA && opt == 'f')
				IF_NC_EXTRA( cfd = xopen(optarg, O_RDWR));
			else if (ENABLE_NC_EXTRA && opt == 'v')
				; // -v is accepted and ignored (compat)
			else if (ENABLE_NC_EXTRA && opt == 'e' && optind <= argc) {
				/* We cannot just 'break'. We should let getopt finish.
				** Or else we won't be able to find where
				** HOST and PORT params are
				** (think "nc -w 60 HOST PORT -e PROG"). */
				IF_NC_EXTRA(
					char **p;
					// +2: one for progname (optarg) and one for NULL
					execparam = xzalloc(sizeof(char*) * (argc - optind + 2));
					p = execparam;
					*p++ = optarg;
					while (optind < argc) {
						*p++ = argv[optind++];
					}
				)
				/* optind points to argv[argc] (NULL) now.
				** FIXME: we assume that getopt will not count options
				** possibly present on "-e PROG ARGS" and will not
				** include them into final value of optind
				** which is to be used ...  */
			} else bb_show_usage();
		}
		argv += optind; /* ... here! */
		argc -= optind;
		// -l and -f don't mix
		if (do_listen && cfd) bb_show_usage();
		// File mode needs zero arguments, listen mode needs zero or one,
		// client mode needs one or two
		if (cfd) {
			if (argc) bb_show_usage();
		} else if (do_listen) {
			if (argc > 1) bb_show_usage();
		} else {
			if (!argc || argc > 2) bb_show_usage();
		}
	} else {
		// Bare-bones config has no options - just HOST PORT
		if (argc != 3) bb_show_usage();
		argc--;
		argv++;
	}

	/* -w in effect during listening (waiting for connect) or connect - same as NC_110_COMPAT */
	if (wsecs) {
		signal(SIGALRM, timeout);
		alarm(wsecs);
	}

	if (!cfd) {
		if (do_listen) {
			sfd = create_and_bind_stream_or_die(argv[0], lport);
			xlisten(sfd, do_listen); /* can be > 1 */
#if 0  /* nc-1.10 does not do this (without -v) */
			/* If we didn't specify a port number,
			 * query and print it after listen() */
			if (!lport) {
				len_and_sockaddr lsa;
				lsa.len = LSA_SIZEOF_SA;
				getsockname(sfd, &lsa.u.sa, &lsa.len);
				lport = get_nport(&lsa.u.sa);
				fdprintf(2, "%d\n", ntohs(lport));
			}
#endif
			close_on_exec_on(sfd);
 accept_again:
			cfd = accept(sfd, NULL, NULL);
			if (cfd < 0)
				bb_simple_perror_msg_and_die("accept");
			if (!execparam || do_listen <= 1) {
				close(sfd); /* not going to accept_again */
				//if (wsecs)
				//	alarm(wsecs);
				//^^^ would be needed if -l waiting for connects was excluded from -w
			}
		} else {
			//if (wsecs) /* -w in effect during connection attempt too */
			//	alarm(wsecs);
			//^^^ would be needed if -l waiting for connects was excluded from -w
			cfd = create_and_connect_stream_or_die(argv[0],
				bb_lookup_port(argv[1], "tcp", 0));
		}
	}

	if (wsecs) /* -w is off after connect or accept */
		alarm(0);

	/* -e given? */
	if (execparam) {
		/* With more than one -l, repeatedly act as server */
		if (do_listen > 1) {
			pid_t pid;
			/* prevent zombies */
			signal(SIGCHLD, SIG_IGN);
			pid = xvfork();
			if (pid != 0) {
				/* parent */
				close(cfd);
				if (wsecs) /* same as NC_110: every next accept() has restarted timeout */
					alarm(wsecs);
				goto accept_again;
			}
			/* child */
			signal(SIGCHLD, SIG_DFL);
			/* Non-ignored signals revert to SIG_DFL on exec anyway */
			/*signal(SIGALRM, SIG_DFL);*/
		}
		/* child, or main thread if only one -l / no -l */
		xmove_fd(cfd, 0);
		xdup2(0, 1);
		/*xdup2(0, 2); - original nc 1.10 does this, we don't */
		IF_NC_EXTRA(BB_EXECVP(execparam[0], execparam);)
		IF_NC_EXTRA(bb_perror_msg_and_die("can't execute '%s'", execparam[0]);)
	}

	/* nc-1.10 compat: no premature SIGPIPE deaths if one side stops accepting writes */
	signal(SIGPIPE, SIG_IGN);

	/* Loop copying stdin to cfd, and cfd to stdout */
	/* The "primitive, incorrect wrt write blocking, tiny" kind */
	pfds[0].fd = STDIN_FILENO;
	pfds[0].events = POLLIN;
	pfds[1].fd = cfd;
	pfds[1].events = POLLIN;
	pfds[2].fd = cfd;
	pfds[2].events = 0; // polling for POLLHUP/POLLERR only (POLLNVAL should be impossible modulo bugs)
	// can reuse [1] for POLLHUP/POLLERR check instead of having separate [2], but it complicates code a bit?

	wr_err = 0;

#define iobuf bb_common_bufsiz1
	setup_common_bufsiz();
	for (;;) {
		int r;
		int fdidx;

		r = safe_poll(pfds, 3, wsecs ? wsecs * 1000 : -1);
		if (r < 0)
			bb_simple_perror_msg_and_die("poll");
		if (r == 0)
			return 0; // exit on -w idle timeout

		/* Iterate twice (read+write in both directions) */
		fdidx = 0;
		for (;;) {
			if (pfds[fdidx].revents) {
				int nread;
				int ofd;

				nread = safe_read(pfds[fdidx].fd, iobuf, COMMON_BUFSIZE);
				if (fdidx == 0) {
					ofd = cfd;
				} else {
					ofd = STDOUT_FILENO;
				}
				if (nread < 1) {
					/* Can at least one direction still be polled for read? */
					if (pfds[fdidx ^ 1].fd == - 1)
						return 0; /* no */
					/* In some use cases, our stdin=stdout and is _also_ a socket
					 * connection (we just don't know it).
					 * In cases like this, closing "write side" (stdout)
					 * does not send an EOF. shutdown(SHUT_WR) does.
					 */
					shutdown(ofd, SHUT_WR);
					if (fdidx != 0) {
						close(STDOUT_FILENO);
// TCP bug. When we get read EOF from TCP, we _don't know_
// whether writing to network is possible.
// TCP does NOT tell us. It sends FIN to indicate _it won't write to us_,
// whether _we can write to it_ is not communicated (!!!).
// The workaround: at least probe for it:
						if (setsockopt_keepalive(cfd) == 0) { // I want keepalives (TCP packets with zero data bytes) to be sent
							setsockopt_int(cfd, IPPROTO_TCP, TCP_KEEPIDLE, 5); // start sending after N idle seconds (linux default is hours: must decrease)
							setsockopt_int(cfd, IPPROTO_TCP, TCP_KEEPINTVL, 5); // send every N seconds (linux default 75 seconds)
							//setsockopt_int(cfd, IPPROTO_TCP, TCP_KEEPCNT, 2); // start returning write errors and POLLERR to poll after N probes not answered (linux default 9)
							// don't need to set KEEPCNT: peer's RST is acted upon at once, no N retries needed for it to have effect
						}
// Unfortunately, this makes poll() see POLLERR in pfds[2].revents
// only after net.ipv4.tcp_fin_timeout (default 60s) expires on the remote machine
// and it responds to a keepalive with a RST packet!
// Use "nc -w SEC" to deal with this.
					}
					pfds[fdidx].fd = -1;
				} else {
					if (!(wr_err & (fdidx+1))) {
						/* Does writing still work? */
						if (full_write(ofd, iobuf, nread) != nread) {
							wr_err |= fdidx + 1;
							/* Are both write sides closed? */
							if (wr_err == 3)
								return 0; /* yes */
							if (fdidx != 0) {
								close(STDOUT_FILENO);
							}
							/* Don't read opposite read side */
							pfds[fdidx].fd = -1;
						}
						if (delay > 0)
							sleep(delay);
					}
				}
			}
			if (fdidx == 1)
				break;
			fdidx = 1;
		}

		// Does network report full close, not just one-sided?
		// It's a mess: when remote is not writable ("fully closed"),
		// TCP reports POLLHUP+POLLERR,
		// AF_UNIX reports POLLHUP only.
		// "Standards? Consistency? What are those things?"
		if (pfds[2].revents /*& (POLLHUP|POLLERR) - these are the only bits which are expected to occur*/) {
			return 0; /* yes */
		}

		/* There are cases where no more useful work can be done
		 * even though one read side is still open, and one write side is open too:
		 * printf 'GET /request HTTP/1.1\r\n\r\n' | nc SERVER 80 | true
		 * In the example, stdin is closed after we sent the request.
		 * If server does not close its read end, and writes a long response,
		 * we pipe it into a EPIPE error on stdout. When we get the first error,
		 * we stop writing. One read side is open (from server), and one write side
		 * is open (to server), so the loop would not exit.
		 * Let's check for this:
		 */
		if (wr_err == 2 /* stdout closed */
		 && pfds[0].fd == -1 /* stdin EOF */
		)
			return 0; // exit

		/* Another example: bare command on command line:
		 * nc SERVER_WHICH_CLOSES_AT_ONCE 80
		 * We get EOF from network. We stop polling for network input.
		 * One read side is open (stdin), and one write side
		 * is open (to stdout).
		 */
		//if (pfds[1].fd == -1) /* network read EOF */
		//	if (wr_err == 1) /* network closed for writes */
		//		exit_SUCCESS();
		//^^^ this is covered by "if (pfds[2].revents & (POLLHUP|POLLERR))" check above
	}
}
#endif
