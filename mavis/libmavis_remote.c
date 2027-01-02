/*
 * libmavis_remote.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#define MAVIS_name "remote"

#include "misc/sysconf.h"

#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <dlfcn.h>
#include <limits.h>

#include "misc/memops.h"
#include "misc/io.h"
#include "debug.h"
#include "misc/crc32.h"
#include "log.h"
#include "misc/rb.h"
#include "misc/net.h"
#include "misc/strops.h"

struct remote_addr_s;

#define MAVIS_CTX_PRIVATE			\
	int sock;				\
	int tries;				\
	int timeout;				\
	int rebalance;				\
	int request_count;			\
	sockaddr_union *local_addr;		\
	struct remote_addr_s *remote_addr;	\
	rb_tree_t *retransmit;			\
	rb_tree_t *retransmit_by_app_ctx;	\
	rb_tree_t *outgoing;			\
	time_t lastdump;			\
	time_t startup_time;			\
	int dtls;				\
	unsigned long long dtls_gen;

#include "mavis.h"
#include "av_send.h"
#include "av_dtls.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

struct remote_addr_s {
    sockaddr_union sa;
    struct blowfish_ctx *blowfish;
#ifdef AV_DTLS
    struct av_dtls_conf *dtls;	// NULL: no DTLS
    char *dtls_name;		// the address text, for the name check of the server certificate
    struct remote_assoc *active;	// NULL, or the association for new requests, in its handshake or up
    struct remote_assoc *retiring;	// a list of the associations that take no requests, and can still get answers
    long long hs_start;		// microseconds: the start of the last handshake
    unsigned long long hs_count, hs_ok, hs_failed, retired;
#endif
    u_long backlog;
    u_long backlog_max;
    u_long backlog_max_p;
    unsigned long long count_s;
    unsigned long long count_s_p;
    unsigned long long count_r;
    unsigned long long count_r_p;
    struct remote_addr_s *next;
};

struct query {
    mavis_ctx *mcx;
    struct remote_addr_s *ra;
    av_ctx *ac;
    int tries;
    int last;			// the next timer tick ends the request, for each value of "tries"
    int counted;		// the backlog of ra counts the request: the send of the last copy did not fail
    int result;
    u_int serial_crc;
    int ever_sent;		// a copy went out
    int waiting;		// DTLS: no copy at the last send step, the request waits for a handshake
    unsigned long long gen;	// DTLS: the association of the last copy
    long long sent_at;		// DTLS: microseconds, the time of the last copy
};

static int udp_bind(sockaddr_union * sa)
{
    int s;
#ifdef DEBUG
    char buf[INET6_ADDRSTRLEN];
#endif

    Debug((DEBUG_MAVIS, "+ %s (%s:%u)\n", __func__, su_ntoa(sa, buf, (int) sizeof(buf)), (unsigned) su_get_port(sa)));

    if ((s = su_socket(sa->sa.sa_family, SOCK_DGRAM, 0)) < 0) {
	Debug((DEBUG_MAVIS, "- %s: socket() failed\n", __func__));
	return -1;
    }
    fcntl(s, F_SETFD, fcntl(s, F_GETFD, 0) | FD_CLOEXEC);
    // not su_bind(): with its SO_REUSEADDR, Linux can give this socket the port of another such socket, and its replies
    if (bind(s, &sa->sa, su_len(sa)) < 0) {
	close(s);
	Debug((DEBUG_MAVIS, "- %s: bind() failed\n", __func__));
	return -1;
    }

    DebugOut(DEBUG_MAVIS);
    return s;
}

// *bad: the datagram is not whole attribute lines (av_char_to_array() would skip a part of it)
static struct remote_addr_s *av_recv(mavis_ctx * mcx, av_ctx * ac, int sock, sockaddr_union * sa, int *bad)
{
    ssize_t buflen;
    socklen_t salen = (socklen_t) sizeof(sockaddr_union);
    struct remote_addr_s *ra = NULL;
    a_char av_buffer[BUFSIZE_MAVIS / sizeof(a_char) + 1];

    DebugIn(DEBUG_MAVIS);

    av_clear(ac);
    av_buffer->s[0] = 0;

    buflen = Recvfrom(sock, av_buffer->s, BUFSIZE_MAVIS - 1, 0, &sa->sa, &salen);

    if (buflen > 0) {
	for (ra = mcx->remote_addr; ra && !su_equal(&ra->sa, sa); ra = ra->next);

	if (ra) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-bounds"
	    av_buffer->s[buflen] = 0;
#pragma GCC diagnostic pop
	    if (ra->blowfish)
		blowfish_dec(ra->blowfish, av_buffer, buflen);
	    size_t len = (size_t) buflen;
	    if (ra->blowfish) {
		// av_send() encrypts the text and its NUL: a longer datagram has more text after a NUL, and is malformed
		size_t t = strnlen(av_buffer->s, len);
		if (t < len && blowfish_len(t + 1) == len)
		    len = t;
	    }
	    *bad = av_wire_to_array(ac, av_buffer->s, len);
	}
	// the answer can hold a password
	memwipe(av_buffer, (size_t) buflen);
    }
    DebugOut(DEBUG_MAVIS);
    return ra;
}

static int compare_serial(const void *v1, const void *v2)
{
    if (((struct query *) v1)->serial_crc < ((struct query *) v2)->serial_crc)
	return -1;
    if (((struct query *) v1)->serial_crc > ((struct query *) v2)->serial_crc)
	return +1;
    return strcmp(((struct query *) v1)->ac->arr[AV_A_SERIAL], ((struct query *) v2)->ac->arr[AV_A_SERIAL]);
}

static int compare_app_ctx(const void *v1, const void *v2)
{
    if (((struct query *) v1)->ac->app_ctx < ((struct query *) v2)->ac->app_ctx)
	return -1;
    if (((struct query *) v1)->ac->app_ctx > ((struct query *) v2)->ac->app_ctx)
	return +1;
    return 0;
}

static void free_payload(void *p)
{
    av_free(((struct query *) p)->ac);
    free(p);
}

// SO_ERROR clears a socket error; without one, io_poll() could not watch the socket: the next send opens a new one
static void udp_error(mavis_ctx * mcx, int cur)
{
    int sockerr = 0;
    socklen_t sockerrlen = (socklen_t) sizeof(sockerr);
    if (!getsockopt(cur, SOL_SOCKET, SO_ERROR, (char *) &sockerr, &sockerrlen) && sockerr)
	return;
    logmsg("Warning: %s: no events for socket %d, the next request opens a new one", MAVIS_name, cur);
    io_close(mcx->io, cur);
    mcx->sock = -1;
#ifdef AF_UNIX
    if (mcx->local_addr->sa.sa_family == AF_UNIX && mcx->local_addr->sun.sun_path[0])	// udp_open() binds the path again
	unlink(mcx->local_addr->sun.sun_path);
#endif
}

static void mavis_io(mavis_ctx *, int);

static void udp_open(mavis_ctx * mcx)
{
    mcx->sock = udp_bind(mcx->local_addr);

    Debug((DEBUG_PROC, "bound to socket %d\n", mcx->sock));
    if (mcx->io && mcx->sock > -1) {
	io_register(mcx->io, mcx->sock, mcx);
	io_set_cb_i(mcx->io, mcx->sock, (void *) mavis_io);
	io_clr_o(mcx->io, mcx->sock);
	io_set_cb_e(mcx->io, mcx->sock, (void *) udp_error);
	io_set_cb_h(mcx->io, mcx->sock, (void *) udp_error);
	io_set_i(mcx->io, mcx->sock);
    }
}

// the socket, a new one after udp_error() closed the last one
static int udp_sock(mavis_ctx * mcx)
{
    if (mcx->sock < 0)
	udp_open(mcx);
    return mcx->sock;
}

#define HAVE_mavis_init_in
static int mavis_init_in(mavis_ctx * mcx)
{
    int result = MAVIS_INIT_OK;
    DebugIn(DEBUG_MAVIS);

    mcx->lastdump = mcx->startup_time = io_now.tv_sec;

    // also without a server: mavis_cancel_in() and mavis_recv_in() search them
    mcx->retransmit = RB_tree_new(compare_serial, NULL);
    mcx->retransmit_by_app_ctx = RB_tree_new(compare_app_ctx, NULL);
    mcx->outgoing = RB_tree_new(compare_app_ctx, free_payload);

    if (!mcx->remote_addr) {
	logmsg("FATAL: no valid remote address specified");
	Debug((DEBUG_MAVIS, "- %s: no valid remote address\n", __func__));
	return MAVIS_INIT_OK;
    }

    if (mcx->dtls) {		// each DTLS association has its own socket
	Debug((DEBUG_MAVIS, "- %s (DTLS)\n", __func__));
	return result;
    }

    if (!mcx->local_addr) {
	mcx->local_addr = Xcalloc(1, sizeof(sockaddr_union));
	mcx->local_addr->sa.sa_family = mcx->remote_addr->sa.sa.sa_family;
    }

    if (mcx->sock > -1)
	close(mcx->sock);

    udp_open(mcx);

    Debug((DEBUG_MAVIS, "- %s = %d\n", __func__, mcx->sock));
    return result;
}

struct socket_info {
    struct blowfish_ctx *blowfish;
    mavis_ctx *mcx;
    struct av_dtls_conf *dtls;
    char *address;
};

static int add_ra(sockaddr_union * su, void *data)
{
    mavis_ctx *mcx = ((struct socket_info *) data)->mcx;
    struct remote_addr_s *ra = Xcalloc(1, sizeof(struct remote_addr_s));
    ra->next = mcx->remote_addr;
    ra->blowfish = ((struct socket_info *) data)->blowfish;
#ifdef AV_DTLS
    ra->dtls = ((struct socket_info *) data)->dtls;
    if (ra->dtls)
	ra->dtls_name = Xstrdup(((struct socket_info *) data)->address);
    ((struct socket_info *) data)->dtls = NULL;
#endif
    memcpy(&ra->sa, su, sizeof(sockaddr_union));
    mcx->remote_addr = ra;
    return 0;

}

//local address =...
//  rebalance = <n >
//   dst = { path =...address =...port =...blowfish(key | file) =... }
//timeout =...tries =...
#define HAVE_mavis_parse_in
static int mavis_parse_in(mavis_ctx * mcx, struct sym *sym)
{
    char *ad = NULL, *po = NULL;
    struct socket_info si;
    char blowfish_key[73];
    ssize_t blowfish_key_len = 0;
    int fn, blowfish_seen = 0;
    struct av_dtls_conf *dtls = NULL;
    while (1) {
	switch (sym->code) {
	case S_script:
	    mavis_script_parse(mcx, NULL, sym);
	    continue;
	case S_local:
	    sym_get(sym);
	    parse(sym, S_address);
	    parse(sym, S_equal);
	    if (!mcx->local_addr)
		mcx->local_addr = Xcalloc(1, sizeof(sockaddr_union));
	    if (su_pton(mcx->local_addr, sym->buf))
		parse_error(sym, "Expected a local address, but got '%s'", sym->buf);
	    sym_get(sym);
	    continue;
	case S_rebalance:
	    sym_get(sym);
	    parse(sym, S_equal);
	    mcx->rebalance = parse_int(sym);
	    continue;
	case S_timeout:
	    sym_get(sym);
	    parse(sym, S_equal);
	    mcx->timeout = parse_int(sym);
	    continue;
	case S_tries:
	    sym_get(sym);
	    parse(sym, S_equal);
	    mcx->tries = parse_int(sym);
	    continue;
	case S_server:
	case S_dst:{
		ad = NULL, po = NULL;
		blowfish_key_len = 0;
		blowfish_seen = 0;
		dtls = NULL;

		sym_get(sym);
		if (sym->code == S_equal)
		    sym_get(sym);
		parse(sym, S_openbra);
		while (sym->code != S_closebra && sym->code != S_eof) {
		    switch (sym->code) {
		    case S_path:
		    case S_address:
			sym_get(sym);
			parse(sym, S_equal);
			strset(&ad, sym->buf);
			sym_get(sym);
			continue;
		    case S_port:
			sym_get(sym);
			parse(sym, S_equal);
			strset(&po, sym->buf);
			sym_get(sym);
			continue;
		    case S_blowfish:
			blowfish_seen = 1;
			sym_get(sym);
			switch (sym->code) {
			case S_key:
			    sym_get(sym);
			    parse_secret(sym, S_equal);
			    strncpy(blowfish_key, sym->buf, 72);
			    blowfish_key[72] = 0;
			    blowfish_key_len = strlen(blowfish_key);
			    sym_get(sym);
			    continue;
			case S_keyfile:
			    sym_get(sym);
			    parse(sym, S_equal);
			    fn = open(sym->buf, O_RDONLY);
			    if (fn > -1) {
				blowfish_key_len = Read(fn, blowfish_key, 72);
				close(fn);
				if (blowfish_key_len < 0)
				    blowfish_key_len = 0;
			    } else
				logerr("FATAL: open %s", sym->buf);
			    sym_get(sym);
			    continue;
			default:
			    parse_error_expect(sym, S_key, S_keyfile, S_unknown);
			}
			continue;
		    case S_tls:
			av_dtls_parse(sym, &dtls);
			continue;
		    default:
			parse_error_expect(sym, S_path, S_address, S_port, S_blowfish, S_tls, S_unknown);
		    }
		}
		if (dtls && blowfish_seen)
		    parse_error(sym, "tls and blowfish in one server block");
#ifdef AV_DTLS
		if (dtls) {
		    if (!ad)
			parse_error(sym, "tls needs an address");
		    av_dtls_setup(sym, dtls, 0);
		}
		si.dtls = dtls;
		si.address = ad;
#endif
		if (blowfish_key_len > 0)
		    si.blowfish = blowfish_init(blowfish_key, blowfish_key_len);
		else
		    si.blowfish = NULL;
		si.mcx = mcx;
		if (su_addrinfo(ad ? ad : "0.0.0.0", po ? po : "9001", SOCK_DGRAM, PF_UNSPEC, 0, &si, add_ra) && !dtls)
		    logerr("FATAL: address or port unparsable");
#ifdef AV_DTLS
		if (si.dtls)	// add_ra() did not take it
		    parse_error(sym, "tls: address or port unparsable");
#ifdef AF_UNIX
		if (dtls && mcx->remote_addr->sa.sa.sa_family == AF_UNIX)
		    parse_error(sym, "tls needs an IP address, not a path");
#endif
#endif
		Xfree(&ad);
		Xfree(&po);
		parse(sym, S_closebra);
		continue;
	case S_eof:
	case S_closebra:
#ifdef AV_DTLS
		{
		    int with = 0, without = 0;
		    for (struct remote_addr_s * ra = mcx->remote_addr; ra; ra = ra->next)
			ra->dtls ? with++ : without++;
		    if (with && without)
			parse_error(sym, "tls in one server block of a remote module needs tls in each server block");
		    mcx->dtls = with > 0;
		}
#endif
		return MAVIS_CONF_OK;
	case S_action:
		mavis_module_parse_action(mcx, sym);
		continue;
	default:
		parse_error_expect(sym, S_script, S_userid, S_groupid, S_path, S_mode, S_action, S_closebra, S_unknown);
	    }
	}
    }
}

#ifdef AV_DTLS
// A DTLS association with a server. The active one takes new requests; a retiring one only takes answers.
struct remote_assoc {
    mavis_ctx *mcx;
    struct remote_addr_s *ra;
    struct av_dtls *dtls;
    int fd;
    unsigned long long gen;	// the requests whose last copy went on this association have this value
    long long start;		// microseconds: the end of the handshake
    long long last_rx;		// microseconds: the last authenticated record
    int busy;			// assoc_read() runs: assoc_free() only marks it
    int dead;
    int notify;
    struct remote_assoc *next;	// the next retiring association of ra
};

static void answer_in(mavis_ctx *, av_ctx *, int);

static long long now_us(void)
{
    return (long long) io_now.tv_sec * 1000000 + io_now.tv_usec;
}

static long long timeout_us(mavis_ctx * mcx)
{
    return (long long) mcx->timeout * 1000000;
}

static const char *ra_text(struct remote_addr_s *ra, char *buf, size_t len)
{
    char a[INET6_ADDRSTRLEN];
    snprintf(buf, len, "%s:%u", su_ntoa(&ra->sa, a, (socklen_t) sizeof(a)) ? a : "?", (u_int) su_get_port(&ra->sa));
    return buf;
}

static void assoc_release(struct remote_assoc *a)
{
    mavis_ctx *mcx = a->mcx;
    av_dtls_close(a->dtls, a->notify);	// before the close of the socket: close_notify goes out on it
    if (mcx->io) {
	io_sched_drop(mcx->io, a);
	io_close(mcx->io, a->fd);
    } else
	close(a->fd);
    free(a);
}

static void assoc_free(struct remote_assoc *a, int notify)
{
    if (a->ra->active == a)
	a->ra->active = NULL;
    for (struct remote_assoc ** p = &a->ra->retiring; *p; p = &(*p)->next)
	if (*p == a) {
	    *p = a->next;
	    break;
	}
    a->notify = notify;
    if (a->busy)
	a->dead = 1;
    else
	assoc_release(a);
}

// a request has its last copy on a
static int assoc_in_use(struct remote_assoc *a)
{
    for (rb_node_t * rb = RB_first(a->mcx->retransmit); rb; rb = RB_next(rb)) {
	struct query *q = RB_payload(rb, struct query *);
	if (q->ever_sent && q->gen == a->gen)
	    return 1;
    }
    return 0;
}

// each retiring association of ra that no request uses ends
static void retiring_check(struct remote_addr_s *ra)
{
    for (struct remote_assoc * a = ra->retiring, *next; a; a = next) {
	next = a->next;
	if (!assoc_in_use(a))
	    assoc_free(a, 1);
    }
}

static int retiring_count(struct remote_addr_s *ra)
{
    int n = 0;
    for (struct remote_assoc * a = ra->retiring; a; a = a->next)
	n++;
    return n;
}

static void retiring_check_all(mavis_ctx * mcx)
{
    for (struct remote_addr_s * ra = mcx->remote_addr; ra; ra = ra->next)
	retiring_check(ra);
}

// the active association of its server takes no new requests; it stays for the answers to its requests
static void assoc_retire(struct remote_assoc *a)
{
    struct remote_addr_s *ra = a->ra;
    ra->active = NULL;
    a->next = ra->retiring;
    ra->retiring = a;
    ra->retired++;
    retiring_check(ra);
}

static void hs_fail(struct remote_assoc *a, const char *reason)
{
    struct remote_addr_s *ra = a->ra;
    char buf[INET6_ADDRSTRLEN + 8];
    ra->hs_failed++;
    logmsg("%s: DTLS handshake with %s failed: %s", MAVIS_name, ra_text(ra, buf, sizeof(buf)), reason);
    if (av_dtls_only12(a->dtls))
	logmsg("Warning: %s: %s answered with DTLS 1.2, but tls version of its server block is DTLSv1.3: the server has "
	       "DTLS 1.2 only (set the same tls version on both sides, or on neither), or its table of waiting handshakes "
	       "is full.", MAVIS_name, buf);
    assoc_free(a, 0);
}

static void hs_limit(struct remote_assoc *a)
{
    char reason[160];
    snprintf(reason, sizeof(reason), "no handshake in %d seconds%s", a->mcx->timeout,
	     av_dtls_psk12(a->dtls) ? " (with DTLS 1.2, a wrong PSK gives no alert: check the PSK on both sides)" : "");
    hs_fail(a, reason);
}

// an error on the socket of a; a retiring association stays until no request uses it
static void assoc_sockerr(struct remote_assoc *a, int err)
{
    if (!av_dtls_up(a->dtls))
	hs_fail(a, strerror(err));
    else if (a->ra->active == a)
	assoc_retire(a);
}

// a copy of q on the active association a; only a written copy is the last copy of q
static void dtls_copy(struct remote_assoc *a, struct query *q, long long now)
{
    int result = av_dtls_send(a->dtls, q->ac);
    int err = errno;
    q->waiting = 0;
    if (result == MAVIS_DEFERRED) {
	q->gen = a->gen;
	q->sent_at = now;
	q->ever_sent = 1;
    } else if (err != EAGAIN && err != EWOULDBLOCK && err != ENOBUFS && err != EINTR)
	assoc_sockerr(a, err);
}

// the earliest time that the timer of a must see, or LLONG_MAX
static long long assoc_due(struct remote_assoc *a)
{
    long long due = LLONG_MAX;
    struct timeval left;
    if (av_dtls_timer(a->dtls, &left))
	due = now_us() + (long long) left.tv_sec * 1000000 + left.tv_usec;
    if (a->ra->active == a && !av_dtls_up(a->dtls)) {
	long long end = a->ra->hs_start + timeout_us(a->mcx);
	if (end < due)
	    due = end;
    }
    return due;
}

// the DTLS timer and the handshake time limit of a. 0: a is freed.
static int assoc_tick(struct remote_assoc *a)
{
    struct timeval left;
    if (a->ra->active == a && !av_dtls_up(a->dtls) && now_us() >= a->ra->hs_start + timeout_us(a->mcx)) {
	hs_limit(a);
	return 0;
    }
    if (av_dtls_timer(a->dtls, &left) && !left.tv_sec && !left.tv_usec && av_dtls_timeout(a->dtls) < 0) {
	if (av_dtls_up(a->dtls))
	    assoc_free(a, 0);
	else
	    hs_fail(a, av_dtls_reason(a->dtls));
	return 0;
    }
    return 1;
}

static void assoc_timer(struct remote_assoc *, int);

static void assoc_arm(struct remote_assoc *a)
{
    io_sched_del(a->mcx->io, a, (void *) assoc_timer);
    long long due = assoc_due(a);
    if (due == LLONG_MAX)
	return;
    long long wait = due - now_us();
    if (wait < 0)
	wait = 0;
    io_sched_add(a->mcx->io, a, (void *) assoc_timer, (time_t) (wait / 1000000), (suseconds_t) (wait % 1000000));
}

static void assoc_timer(struct remote_assoc *a, int cur __attribute__((unused)))
{
    io_sched_pop(a->mcx->io, a);
    if (assoc_tick(a))
	assoc_arm(a);
}

// the handshake of the active association a is complete: the copies of the waiting requests
static void hs_complete(struct remote_assoc *a)
{
    struct remote_addr_s *ra = a->ra;
    long long now = now_us();
    a->start = a->last_rx = now;
    ra->hs_ok++;
    for (rb_node_t * rb = RB_first(a->mcx->retransmit); rb && ra->active == a; rb = RB_next(rb)) {
	struct query *q = RB_payload(rb, struct query *);
	if (q->ra == ra && q->waiting && !q->last)
	    dtls_copy(a, q, now);
    }
    retiring_check(ra);
}

// A datagram of a, or none: the start of the handshake. 0: a ended.
static int assoc_input(struct remote_assoc *a, u_char *dgram, size_t len)
{
    int up = av_dtls_up(a->dtls);
    char *msg;
    size_t msg_len;
    int r = av_dtls_input(a->dtls, dgram, len, &msg, &msg_len);
    for (;;) {
	if (r == AV_DTLS_END) {
	    if (up)
		assoc_free(a, 0);
	    else
		hs_fail(a, av_dtls_reason(a->dtls));
	    return 0;
	}
	if (!up && av_dtls_up(a->dtls)) {
	    up = 1;
	    hs_complete(a);
	    if (a->dead)
		return 0;
	}
	if (r == AV_DTLS_NONE)
	    return 1;
	a->last_rx = now_us();
	if (r == AV_DTLS_RECORD)
	    return 1;
	av_ctx *ac = av_new(NULL, NULL);
	int bad = av_wire_to_array(ac, msg, msg_len);
	answer_in(a->mcx, ac, bad);
	av_free(ac);
	if (a->dead)
	    return 0;
	r = av_dtls_input(a->dtls, NULL, 0, &msg, &msg_len);
    }
}

// The datagrams on the socket of a. 0: a is freed.
static int assoc_read(struct remote_assoc *a)
{
    u_char buf[BUFSIZE_MAVIS + 1];
    a->busy = 1;
    while (!a->dead) {
	ssize_t n = recv(a->fd, buf, sizeof(buf), 0);
	if (n < 0) {
	    if (errno == EINTR)
		continue;
	    if (errno != EAGAIN && errno != EWOULDBLOCK)
		assoc_sockerr(a, errno);
	    break;
	}
	if (n > 0 && !assoc_input(a, buf, (size_t) n))
	    break;
    }
    a->busy = 0;
    if (a->dead) {
	assoc_release(a);
	return 0;
    }
    return 1;
}

static void assoc_io(struct remote_assoc *a, int cur __attribute__((unused)))
{
    mavis_ctx *mcx = a->mcx;
    if (assoc_read(a))
	assoc_arm(a);
    retiring_check_all(mcx);
}

static void assoc_error(struct remote_assoc *a, int cur)
{
    int sockerr = 0;
    socklen_t sockerrlen = (socklen_t) sizeof(sockerr);
    if (getsockopt(cur, SOL_SOCKET, SO_ERROR, (char *) &sockerr, &sockerrlen) || !sockerr)
	sockerr = EIO;
    assoc_sockerr(a, sockerr);
}

static int assoc_socket(mavis_ctx * mcx, struct remote_addr_s *ra)
{
    int rcvbuf = 256 * 1024;
    int s = su_socket(ra->sa.sa.sa_family, SOCK_DGRAM, 0);
    if (s < 0)
	return -1;
    fcntl(s, F_SETFD, fcntl(s, F_GETFD, 0) | FD_CLOEXEC);
    fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *) &rcvbuf, (socklen_t) sizeof(rcvbuf));
    if (mcx->local_addr) {	// a new port for each association
	sockaddr_union la = *mcx->local_addr;
	su_set_port(&la, 0);
	if (bind(s, &la.sa, su_len(&la)) < 0) {
	    int e = errno;
	    close(s);
	    errno = e;
	    return -1;
	}
    }
    if (connect(s, &ra->sa.sa, su_len(&ra->sa)) < 0) {
	int e = errno;
	close(s);
	errno = e;
	return -1;
    }
    return s;
}

// a new active association for ra, and its first handshake flight
static void assoc_new(mavis_ctx * mcx, struct remote_addr_s *ra, long long now)
{
    char buf[INET6_ADDRSTRLEN + 8];
    ra->hs_start = now;
    ra->hs_count++;
    int fd = assoc_socket(mcx, ra);
    struct av_dtls *d = fd < 0 ? NULL : av_dtls_connect(ra->dtls, fd, &ra->sa, ra->dtls_name);
    if (!d) {
	ra->hs_failed++;
	logmsg("%s: DTLS handshake with %s failed: %s", MAVIS_name, ra_text(ra, buf, sizeof(buf)), fd < 0 ? strerror(errno) : "no SSL object");
	if (fd > -1)
	    close(fd);
	return;
    }
    struct remote_assoc *a = Xcalloc(1, sizeof(struct remote_assoc));
    a->mcx = mcx;
    a->ra = ra;
    a->dtls = d;
    a->fd = fd;
    a->gen = ++mcx->dtls_gen;
    ra->active = a;
    if (mcx->io) {
	io_register(mcx->io, fd, a);
	io_set_cb_i(mcx->io, fd, (void *) assoc_io);
	io_clr_o(mcx->io, fd);
	io_set_cb_e(mcx->io, fd, (void *) assoc_error);
	io_set_cb_h(mcx->io, fd, (void *) assoc_error);
	io_set_i(mcx->io, fd);
    }
    a->busy = 1;
    int alive = assoc_input(a, NULL, 0);
    a->busy = 0;
    if (a->dead)
	assoc_release(a);
    else if (alive && mcx->io)
	assoc_arm(a);
}

// The send step for a DTLS server: a copy on its active association, or the request waits for a handshake.
static int dtls_send(mavis_ctx * mcx, struct remote_addr_s *ra, struct query *q)
{
    long long now = now_us();
    struct remote_assoc *a = ra->active;
    if (av_array_to_char_len(q->ac) > BUFSIZE_MAVIS - 1)	// as av_send()
	return MAVIS_IGNORE;
    if (a && !av_dtls_up(a->dtls) && now >= ra->hs_start + timeout_us(mcx)) {
	hs_limit(a);
	a = NULL;
    }
    // a new handshake can start now: a retires with its requests
    if (a && av_dtls_up(a->dtls) && now >= ra->hs_start + timeout_us(mcx)
	&& av_dtls_client_should_refresh((time_t) (now / 1000000), (time_t) (a->last_rx / 1000000), (time_t) (a->start / 1000000))) {
	assoc_retire(a);
	a = NULL;
    }
    if (a && av_dtls_up(a->dtls)) {
	dtls_copy(a, q, now);
	return MAVIS_DEFERRED;
    }
    q->waiting = 1;
    if (!ra->active && now >= ra->hs_start + timeout_us(mcx))
	assoc_new(mcx, ra, now);
    return MAVIS_DEFERRED;
}

// At a query timer: its last copy went on the active association, and no record came on it in one timeout period
static void dtls_check_lost(struct query *q)
{
    struct remote_assoc *a = q->ra ? q->ra->active : NULL;
    if (a && av_dtls_up(a->dtls) && q->ever_sent && !q->waiting && q->gen == a->gen
	&& now_us() >= q->sent_at + timeout_us(q->mcx) && a->last_rx <= q->sent_at)
	assoc_retire(a);
}

static struct remote_assoc *assoc_by_fd(mavis_ctx * mcx, int fd)
{
    for (struct remote_addr_s * ra = mcx->remote_addr; ra; ra = ra->next) {
	if (ra->active && ra->active->fd == fd)
	    return ra->active;
	for (struct remote_assoc * a = ra->retiring; a; a = a->next)
	    if (a->fd == fd)
		return a;
    }
    return NULL;
}

// the socket of a in pfd[*n], and the earliest time that its timer must see in *due
static void sync_poll_add(struct pollfd *pfd, int *n, struct remote_assoc *a, long long *due)
{
    long long d = assoc_due(a);
    pfd[*n].fd = a->fd;
    pfd[*n].events = POLLIN;
    pfd[(*n)++].revents = 0;
    if (d < *due)
	*due = d;
}

// Without an event loop: the datagrams and timers of all associations, until the answer of q or the deadline
static void dtls_sync_wait(mavis_ctx * mcx, struct query *q, long long deadline)
{
    int max = 1;		// no handshake starts in this loop: the number of associations does not grow
    for (struct remote_addr_s * ra = mcx->remote_addr; ra; ra = ra->next)
	max += (ra->active != NULL) + retiring_count(ra);
    struct pollfd *pfd = Xcalloc((size_t) max, sizeof(struct pollfd));
    while (q->result == MAVIS_TIMEOUT && now_us() < deadline) {
	int n = 0;
	long long due = deadline;
	for (struct remote_addr_s * ra = mcx->remote_addr; ra; ra = ra->next) {
	    if (ra->active)
		sync_poll_add(pfd, &n, ra->active, &due);
	    for (struct remote_assoc * a = ra->retiring; a; a = a->next)
		sync_poll_add(pfd, &n, a, &due);
	}
	long long wait = due - now_us();
	if (poll(pfd, (nfds_t) n, wait > 0 ? (int) ((wait + 999) / 1000) : 0) < 0 && errno != EINTR)
	    break;
	gettimeofday(&io_now, NULL);
	for (int i = 0; i < n && q->result == MAVIS_TIMEOUT; i++) {
	    struct remote_assoc *a = pfd[i].revents ? assoc_by_fd(mcx, pfd[i].fd) : NULL;
	    if (a)
		assoc_read(a);
	}
	for (struct remote_addr_s * ra = mcx->remote_addr; ra; ra = ra->next) {
	    if (ra->active)
		assoc_tick(ra->active);
	    for (struct remote_assoc * a = ra->retiring, *next; a; a = next) {
		next = a->next;
		assoc_tick(a);
	    }
	}
    }
    free(pfd);
}

// A request without an event loop to DTLS servers
static int dtls_sync(mavis_ctx * mcx, av_ctx ** ac)
{
    int tries = mcx->tries, result;
    char *serial = av_get(*ac, AV_A_SERIAL);
    struct query *q = Xcalloc(1, sizeof(struct query));
    q->mcx = mcx;
    q->ac = *ac;
    q->serial_crc = crc32_update(INITCRC32, (u_char *) serial, strlen(serial));
    q->result = MAVIS_TIMEOUT;	// answer_in() sets MAVIS_FINAL
    RB_insert(mcx->retransmit, q);
    while (q->result == MAVIS_TIMEOUT && (tries || !mcx->tries)) {
	struct remote_addr_s *ra, *rat;
	tries--;
	gettimeofday(&io_now, NULL);
	for (ra = rat = mcx->remote_addr; rat; rat = rat->next)
	    if (ra->backlog > rat->backlog)
		ra = rat;
	q->ra = ra;
	ra->backlog++;
	if (dtls_send(mcx, ra, q) != MAVIS_DEFERRED)
	    break;
	dtls_sync_wait(mcx, q, now_us() + timeout_us(mcx));
	if (q->result == MAVIS_TIMEOUT)
	    dtls_check_lost(q);
    }
    if (q->result == MAVIS_TIMEOUT)
	RB_search_and_delete(mcx->retransmit, q);
    for (struct remote_addr_s * ra = mcx->remote_addr; ra; ra = ra->next)
	if (ra->active && !av_dtls_up(ra->active->dtls))
	    assoc_free(ra->active, 0);
    retiring_check_all(mcx);
    result = q->result;
    free(q);
    if (result == MAVIS_FINAL)
	return MAVIS_FINAL;
    av_set(*ac, AV_A_RESULT, AV_V_RESULT_ERROR);
    av_set(*ac, AV_A_COMMENT, "timed out");
    return MAVIS_TIMEOUT;
}
#endif

// the send step: a copy of the request q to ra
static int remote_send(mavis_ctx * mcx, struct remote_addr_s *ra, struct query *q)
{
#ifdef AV_DTLS
    if (ra->dtls)
	return dtls_send(mcx, ra, q);
#endif
    int result = av_send(q->ac, udp_sock(mcx), &ra->sa, ra->blowfish);
    if (result == MAVIS_DEFERRED)
	q->ever_sent = 1;
    return result;
}

#define HAVE_mavis_drop_in
static void mavis_drop_in(mavis_ctx * mcx)
{
    struct remote_addr_s *ra, *rat;
#ifdef AV_DTLS
    for (ra = mcx->remote_addr; ra; ra = ra->next) {
	if (ra->active)
	    assoc_free(ra->active, 1);
	while (ra->retiring)
	    assoc_free(ra->retiring, 1);
    }
#endif
    if (mcx->io)
	io_close(mcx->io, mcx->sock);
    else if (mcx->sock > -1)
	close(mcx->sock);
    for (ra = mcx->remote_addr; ra; ra = rat) {
	rat = ra->next;
	if (ra->blowfish)
	    free(ra->blowfish);
#ifdef AV_DTLS
	av_dtls_conf_free(ra->dtls);
	free(ra->dtls_name);
#endif
	free(ra);
    }

    mcx->remote_addr = NULL;
    Xfree(&mcx->local_addr);
    RB_tree_delete(mcx->retransmit_by_app_ctx);
    for (rb_node_t *rbn, *rb = RB_first(mcx->retransmit); rb; rb = rbn) {
	struct query *q = RB_payload(rb, struct query *);
	rbn = RB_next(rb);
	io_sched_pop(mcx->io, q);
	free_payload(q);
    }

    RB_tree_delete(mcx->retransmit);
    RB_tree_delete(mcx->outgoing);
}

static void uncount(struct query *);

// A sent request gets no new copy: it ends with the reply to the last copy, or with a timeout. A request without a
// copy (it waits for a DTLS handshake) ends here.
int Mavis_unqueue(mavis_ctx *mcx, void *app_ctx)
{
    struct query q = {.ac = av_new(NULL, app_ctx) };
    int result = MAVIS_DOWN;
    rb_node_t *r = RB_search(mcx->retransmit_by_app_ctx, &q);
    if (r) {
	struct query *qp = RB_payload(r, struct query *);
	if (qp->ever_sent)
	    qp->last = 1;
	else {
	    io_sched_pop(mcx->io, qp);
	    uncount(qp);
	    RB_search_and_delete(mcx->retransmit, qp);
	    RB_delete(mcx->retransmit_by_app_ctx, r);
	    free_payload(qp);
	    result = MAVIS_FINAL;
	}
    }
    av_free(q.ac);
    return result;
}

static void uncount(struct query *q)
{
    if (q->counted && q->ra->backlog > 0)
	q->ra->backlog--;
    q->counted = 0;
}

#define HAVE_mavis_cancel_in
static int mavis_cancel_in(mavis_ctx * mcx, void
			   *app_ctx)
{
    struct query q;
    rb_node_t *r;
    int result = MAVIS_FINAL;
    q.ac = av_new(NULL, app_ctx);
    r = RB_search(mcx->retransmit_by_app_ctx, &q);
    if (r) {
	struct query *qp = RB_payload(r, struct query *);
	io_sched_pop(mcx->io, qp);
	uncount(qp);
	RB_search_and_delete(mcx->retransmit, qp);
	RB_delete(mcx->retransmit_by_app_ctx, r);
	free_payload(qp);
    } else if ((r = RB_search(mcx->outgoing, &q)))
	RB_delete(mcx->outgoing, r);
    else			// a module below this one can hold the request
	result = MAVIS_DOWN;
    av_free(q.ac);
#ifdef AV_DTLS
    retiring_check_all(mcx);
#endif
    return result;
}

static void retransmit(struct query *q, int fd __attribute__((unused)))
{
    struct remote_addr_s *rat, *ra;
    mavis_ctx *mcx = q->mcx;
    uncount(q);
#ifdef AV_DTLS
    dtls_check_lost(q);
#endif
    Debug((DEBUG_PROC, "retransmit-counter is at %d\n", q->tries + 1));
    Debug((DEBUG_PROC, "               max is at %d\n", q->mcx->tries));
    if (++q->tries == q->mcx->tries || q->last) {
	rb_node_t *r;
	if ((r = RB_search(q->mcx->retransmit, q))) {
	    rb_tree_t *out;
	    struct query *qp = RB_payload(r, struct query *);
	    // the decrement above already counts the end of the last copy
	    io_sched_pop(qp->mcx->io, qp);
	    RB_search_and_delete(q->mcx->retransmit_by_app_ctx, qp);
	    RB_delete(qp->mcx->retransmit, r);
	    q->result = MAVIS_TIMEOUT;
	    out = qp->mcx->outgoing;
	    RB_insert(out, qp);
	    while ((r = RB_first(out))) {
		qp = RB_payload(r, struct query *);
		((void (*)(void *)) qp->ac->app_cb) (qp->ac->app_ctx);
	    }
	}
    } else {
	io_sched_renew(q->mcx->io, q);
	for (ra = rat = q->mcx->remote_addr; rat; rat = rat->next)
	    if (ra->backlog > rat->backlog)
		ra = rat;
	q->ra = ra;
	ra->count_s++, ra->count_s_p++;
	if (MAVIS_DEFERRED == remote_send(q->mcx, ra, q))
	    ra->backlog++, q->counted = 1;
    }
#ifdef AV_DTLS
    retiring_check_all(mcx);
#else
    (void) mcx;
#endif
}

#define HAVE_mavis_send_in
static int mavis_send_in(mavis_ctx * mcx, av_ctx ** ac)
{
    struct remote_addr_s *ra, *rat;
    DebugIn(DEBUG_MAVIS);
    char *t = av_get(*ac, AV_A_TYPE);
    if (t && !strcasecmp(t, AV_V_TYPE_LOGSTATS)) {
	unsigned long long count_s = 0;
	unsigned long long count_r = 0;
	unsigned long long count_s_p = 0;
	unsigned long long count_r_p = 0;
	u_long backlog_max = 0;
	u_long backlog_max_p = 0;
	for (rat = mcx->remote_addr; rat; rat = rat->next) {
	    char buf[INET6_ADDRSTRLEN];
	    su_ntoa(&rat->sa, buf, (socklen_t) sizeof(buf));
	    logmsg
		("STAT %s: [%s]:%d O=%llu I=%llu B=%lu "
		 "o=%llu i=%llu b=%lu", MAVIS_name, buf,
		 su_get_port(&rat->sa), rat->count_s, rat->count_r, rat->backlog_max, rat->count_s_p, rat->count_r_p, rat->backlog_max_p);
#ifdef AV_DTLS
	    if (rat->dtls)
		logmsg("STAT %s: DTLS [%s]:%d: handshakes=%llu ok=%llu failed=%llu retired=%llu active=%s retiring=%d", MAVIS_name, buf,
		       su_get_port(&rat->sa), rat->hs_count, rat->hs_ok, rat->hs_failed, rat->retired,
		       !rat->active ? "none" : av_dtls_up(rat->active->dtls) ? av_dtls_version(rat->active->dtls) : "handshake",
		       retiring_count(rat));
#endif
	    count_s += rat->count_s;
	    count_r += rat->count_r;
	    backlog_max += rat->backlog_max;
	    count_s_p += rat->count_s_p;
	    count_r_p += rat->count_r_p;
	    backlog_max_p += rat->backlog_max_p;
	    rat->backlog_max_p = rat->backlog;
	}

	logmsg
	    ("STAT %s:  O=%llu I=%llu B=%lu T=%lld o=%lld i=%llu b=%lu t=%lld",
	     MAVIS_name, count_s, count_r,
	     backlog_max, (long long) (io_now.tv_sec - mcx->startup_time), count_s_p, count_r_p, backlog_max_p, (long long) (io_now.tv_sec - mcx->lastdump));
	mcx->lastdump = time(NULL);
	return MAVIS_DOWN;
    }

/*
 * Periodically try to rebalance (and reactivate) peers by resetting
 * all backlog values to 0.
 */
    if (mcx->rebalance && ++mcx->request_count > mcx->rebalance)
	for (mcx->request_count = 0, rat = mcx->remote_addr; rat; rat = rat->next)
	    rat->backlog = 0;
    if (mcx->io) {
	int result;
	for (ra = rat = mcx->remote_addr; rat; rat = rat->next)
	    if (ra->backlog > rat->backlog)
		ra = rat;
	if (ra) {
	    struct query *q = Xcalloc(1, sizeof(struct query));
	    q->mcx = mcx;
	    q->ra = ra;
	    q->ac = *ac;
	    ra->count_s++, ra->count_s_p++;
	    result = remote_send(mcx, ra, q);
	    if (result != MAVIS_DEFERRED)
		free(q);
	    else {
		char *serial = av_get(*ac, AV_A_SERIAL);
		*ac = NULL;
		q->serial_crc = crc32_update(INITCRC32, (u_char *) serial, strlen(serial));
		io_sched_add(mcx->io, q, (void *) retransmit, mcx->timeout, 0);
		RB_insert(mcx->retransmit, q);
		RB_insert(mcx->retransmit_by_app_ctx, q);
		ra->backlog++, q->counted = 1;
		if (ra->backlog_max < ra->backlog)
		    ra->backlog_max = ra->backlog;
		if (ra->backlog_max_p < ra->backlog)
		    ra->backlog_max_p = ra->backlog;
	    }
	} else {
	    logmsg("Warning: no remote connection endpoint available");
	    result = MAVIS_IGNORE;
	}

	Debug((DEBUG_MAVIS, "- %s = %d (async)\n", __func__, result));
	return result;
    } else {
#ifdef AV_DTLS
	if (mcx->dtls)
	    return dtls_sync(mcx, ac);
#endif
	int tries = mcx->tries;
	char *v = NULL;
	struct pollfd ufds[1];
	char *serial = av_get(*ac, AV_A_SERIAL);
	av_ctx *avc = av_new(NULL, NULL);
	int bad = 0;
	ufds[0].fd = mcx->sock;
	ufds[0].events = POLLIN;
	do {
	    sockaddr_union sa;
	    for (ra = rat = mcx->remote_addr; rat; rat = rat->next)
		if (ra->backlog > rat->backlog)
		    ra = rat;
	    // av_send() gives MAVIS_DEFERRED for a sent request: a request it did not send gets no reply
	    if ((!tries && mcx->tries)
		|| (ra->backlog++, MAVIS_DEFERRED != av_send(*ac, mcx->sock, &ra->sa, ra->blowfish))) {
		av_set(*ac, AV_A_RESULT, AV_V_RESULT_ERROR);
		av_set(*ac, AV_A_COMMENT, "timed out");
		Debug((DEBUG_MAVIS, "- %s = 0 (sync)\n", __func__));
		return MAVIS_TIMEOUT;
	    }

	    tries--;
	    v = NULL;		// av_recv() frees the attributes of avc
	    if ((1 != poll(ufds, 1, mcx->timeout * 1000))
		|| (!(ufds[0].revents & POLLIN))
		|| (ra != av_recv(mcx, avc, mcx->sock, &sa, &bad))
		|| (!(v = av_get(avc, AV_A_SERIAL))))
		continue;
	    if (ra) {
		if (ra->backlog > 0)
		    ra->backlog--;
		ra->count_r++, ra->count_r_p++;
	    }
	}
	while (!v || strcmp(serial, v)
	       || (!bad && !av_get(avc, AV_A_RESULT)));
	if (bad) {
	    logmsg("Alert: malformed reply for serial %s", serial);
	    av_list_set_malformed(*ac, AV_A_MEMBEROF, mcx->identifier);
	} else
	    av_move(*ac, avc);
	av_free(avc);
	Debug((DEBUG_MAVIS, "- %s = 0 (sync)\n", __func__));
	return MAVIS_FINAL;
    }
}

// The answer ac (bad: malformed) for the request of its serial
static void answer_in(mavis_ctx * mcx, av_ctx * ac, int bad)
{
    struct query q;
    char *serial;
    if ((serial = av_get(ac, AV_A_SERIAL))) {
	rb_node_t *r;
	q.serial_crc = crc32_update(INITCRC32, (u_char *) serial, strlen(serial));
	q.ac = ac;
	r = RB_search(mcx->retransmit, &q);
	q.ac = NULL;
	if (r) {
	    struct query *qp = RB_payload(r, struct query *);
	    if (mcx->io)
		io_sched_pop(mcx->io, qp);
	    RB_search_and_delete(mcx->retransmit_by_app_ctx, qp);
	    RB_delete(mcx->retransmit, r);
	    if (bad) {
		logmsg("Alert: malformed reply for serial %s", serial);
		av_list_set_malformed(qp->ac, AV_A_MEMBEROF, mcx->identifier);
	    } else if (!mavis_av_valid(ac)) {
		// mavis_send_answer() would refuse the answer: the request gets a backend error
		logmsg("Alert: invalid reply for serial %s", serial);
		av_set(qp->ac, AV_A_RESULT, AV_V_RESULT_ERROR);
	    } else
		av_move(qp->ac, ac);
	    qp->result = MAVIS_FINAL;
	    if (!mcx->io) {	// dtls_sync() has the request
		if (qp->ra->backlog > 0)
		    qp->ra->backlog--;
		qp->ra->count_r++, qp->ra->count_r_p++;
		return;
	    }
	    RB_insert(mcx->outgoing, qp);
	    // the server of the last copy counts the request, also when a server of an earlier copy replies
	    uncount(qp);
	    Debug((DEBUG_MAVIS, "%s:%d\n", __FILE__, __LINE__));
	    while ((r = RB_first(mcx->outgoing))) {
		qp = RB_payload(r, struct query *);
		((void (*)(void *)) qp->ac->app_cb) (qp->ac->app_ctx);
	    }
	}
    }
}

static void mavis_io(mavis_ctx * mcx, int cur __attribute__((unused)))
{
    struct remote_addr_s *ra;
    sockaddr_union sa;
    av_ctx *ac = av_new(NULL, NULL);
    int bad = 0;
    DebugIn(DEBUG_MAVIS);
    if ((ra = av_recv(mcx, ac, mcx->sock, &sa, &bad)))
	answer_in(mcx, ac, bad);
    else {
	char buf[INET6_ADDRSTRLEN];
	logmsg("Alert: reply from unknown peer %s:%u", su_ntoa(&sa, buf, (socklen_t) sizeof(buf)), (u_int) su_get_port(&sa));
    }
    av_free(ac);
    DebugOut(DEBUG_MAVIS);
}

#define HAVE_mavis_recv_in
static int mavis_recv_in(mavis_ctx * mcx, av_ctx ** ac, void *app_ctx)
{
    struct query q;
    rb_node_t *r;
    int result = MAVIS_DOWN;
    DebugIn(DEBUG_MAVIS);
    q.ac = av_new(NULL, app_ctx);
    r = RB_search(mcx->outgoing, &q);
    av_free(q.ac);
    if (r) {
	struct query *qp = RB_payload(r, struct query *);
	result = qp->result;
	mcx->last_result = result;
	*ac = qp->ac;
	av_set(*ac, AV_A_CURRENT_MODULE, mcx->identifier);
	RB_delete_but_keep_data(mcx->outgoing, r);
	free(qp);
	result = mavis_send_answer(mcx, ac);
	if (result == MAVIS_FINAL)
	    result = MAVIS_FINAL_DEFERRED;
    }

    DebugOut(DEBUG_MAVIS);
    return result;
}

#define HAVE_mavis_new
static void mavis_new(mavis_ctx * mcx)
{
    mcx->sock = -1;
    mcx->timeout = 5;
    mcx->tries = 6;
}

#include "mavis_glue.c"
