/*
 * scm.c
 *
 * UNIX domain socket interface for spawnd compliant applications
 * (C)2000-2011 Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */

#define __SCM_C__
#include "misc/sysconf.h"
#include "misc/memops.h"
#include "log.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <errno.h>

#include "mavis/mavis.h"
#include "misc/io_sched.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

int scm_send_msg(int sock, struct scm_data *sd, int fd)
{
    struct iovec vector = {.iov_base = sd };
    switch (sd->type) {
    case SCM_ACCEPT:
	vector.iov_len = sizeof(struct scm_data_accept);
	break;
    case SCM_UDPDATA:
	vector.iov_len = sizeof(struct scm_data_udp) + ((struct scm_data_udp *) sd)->data_len;
	break;
    case SCM_UDPRETURN:
	vector.iov_len = sizeof(struct scm_data_udpreturn) + ((struct scm_data_udpreturn *) sd)->data_len;
	break;
    default:
	vector.iov_len = sizeof(struct scm_data);
    }

    struct msghdr msg = {.msg_iov = &vector,.msg_iovlen = 1 };

    char buf[CMSG_SPACE(sizeof(int))] __attribute__((aligned(8))) = { 0 };
    if (fd > -1) {
	msg.msg_control = (caddr_t) buf;
	msg.msg_controllen = sizeof(buf);
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
	msg.msg_controllen = cmsg->cmsg_len;
    }
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif				/* MSG_NOSIGNAL */

    errno = 0;
    int res = sendmsg(sock, &msg, MSG_NOSIGNAL);
    if (res < 0) {
	int e = errno;		// the caller reads it
	logmsg("scm_send_msg: sendmsg: %s", strerror(errno));
	errno = e;
    }
    return (res != (ssize_t) vector.iov_len);
}

// SCM_DONE and SCM_DYING that found the socket to spawnd full. spawnd counts the users of a worker by them.
static struct {
    int sock;
    int done;			// users that ended, at most the users of this worker
    int dying;
    int dying_sent;		// spawnd has dropped this worker and its users: send no more SCM_DONE
    int scheduled;		// retry_waiting() runs each RETRY_SECONDS
    int closed;			// scm_spawnd_closed(): the descriptor can be in use for something else
} waiting = {.sock = -1 };

#define RETRY_SECONDS 1

static int is_full(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS;
}

// 0: all sent, or the socket is full. -1: spawnd is gone.
static int send_waiting(void)
{
    // spawnd drops all users of a worker at SCM_DYING: the SCM_DONE count is then of no use
    struct scm_data sd = {.type = waiting.dying ? SCM_DYING : SCM_DONE,.count = waiting.dying ? 0 : waiting.done };
    if ((waiting.done || waiting.dying) && common_data.scm_send_msg(waiting.sock, &sd, -1))
	return is_full() ? 0 : -1;
    waiting.dying_sent |= waiting.dying;
    waiting.done = waiting.dying = 0;
    return 0;
}

static void forget_waiting(void)
{
    waiting.done = waiting.dying = 0;
    waiting.sock = -1;
}

// Only retry_waiting() removes the timer: a callback that removes another event can break io_sched_exec().
void scm_spawnd_closed(void)
{
    forget_waiting();
    waiting.closed = 1;
}

static void retry_waiting(void *key, int cur __attribute__((unused)))
{
    if (waiting.sock < 0 || send_waiting() || !(waiting.done || waiting.dying)) {
	forget_waiting();
	io_sched_pop(common_data.io, key);
	waiting.scheduled = 0;
    } else
	io_sched_renew_proc(common_data.io, key, (void *) retry_waiting);
}

static int send_counted(int sock, int done, int dying)
{
    if (waiting.closed)
	return -1;
    if (waiting.dying_sent)
	return 0;
    waiting.sock = sock;
    waiting.done += done;
    waiting.dying |= dying;
    if (send_waiting()) {
	forget_waiting();
	return -1;
    }
    if ((waiting.done || waiting.dying) && !waiting.scheduled) {
	io_sched_add(common_data.io, &waiting, (void *) retry_waiting, RETRY_SECONDS, 0);
	waiting.scheduled = 1;
    }
    return 0;
}

int scm_send_keepalive(int sock)
{
    if (waiting.closed)
	return -1;
    struct scm_data sd = {.type = SCM_KEEPALIVE };
    return (common_data.scm_send_msg(sock, &sd, -1) && !is_full()) ? -1 : 0;
}

int scm_send_done(int sock)
{
    return send_counted(sock, 1, 0);
}

int scm_send_dying(int sock)
{
    return send_counted(sock, 0, 1);
}

int scm_send_after_waiting(int sock, struct scm_data *sd)
{
    if (waiting.closed || waiting.dying || waiting.dying_sent)
	return -1;
    if (waiting.done && send_waiting()) {
	forget_waiting();
	return -1;
    }
    if (waiting.done)
	return -1;
    return common_data.scm_send_msg(sock, sd, -1) ? -1 : 0;
}

int scm_dying(void)
{
    return !waiting.closed && (waiting.dying || waiting.dying_sent);
}

int scm_unread(int sock)
{
    char c;
    return recv(sock, &c, 1, MSG_PEEK) > 0;
}

// The first descriptor that msg brought; the others are closed.
static int first_fd(struct msghdr *msg)
{
    int fd = -1;
    for (struct cmsghdr * c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c))
	if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len >= CMSG_LEN(0))
	    for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++) {
		int f;
		memcpy(&f, CMSG_DATA(c) + i * sizeof(int), sizeof(int));
		if (fd < 0)
		    fd = f;
		else
		    close(f);
	    }
    return fd;
}

int scm_recv_msg(int sock, struct scm_data_accept *sd, size_t sd_len, int *fd)
{
    if (fd)
	*fd = -1;

    struct iovec vector = {.iov_base = sd,.iov_len = sd_len };
    char buf[CMSG_SPACE(sizeof(int))] __attribute__((aligned(8)));
    struct cmsghdr *cmsg = (struct cmsghdr *) buf;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    struct msghdr msg = {.msg_iov = &vector,.msg_iovlen = 1,.msg_controllen = CMSG_SPACE(sizeof(int)),.msg_control = (caddr_t) cmsg };
    size_t len = 0;

    int res = Recvmsg(sock, &msg, MSG_PEEK);
    if (res < 1) {
	logmsg("scm_recv_msg: recvmsg: EoF");
	return -1;
    }

    size_t header = 0;
    if (sd->type == SCM_UDPDATA)
	header = sizeof(struct scm_data_udp);
    else if (sd->type == SCM_UDPRETURN)
	header = sizeof(struct scm_data_udpreturn);
    if (header) {		// (size_t) -1 without a complete header or with a negative length: refused below
	short data_len = -1;
	if (sd_len >= header && res >= (int) header)
	    data_len = (sd->type == SCM_UDPDATA) ? ((struct scm_data_udp *) sd)->data_len : ((struct scm_data_udpreturn *) sd)->data_len;
	len = (data_len < 0) ? (size_t) -1 : header + (size_t) data_len;
    }
    if (len && len <= sd_len)
	vector.iov_len = len;
    // MSG_PEEK apparently accepts the file descriptor. This is unexpected, and implementations may vary.
    int fd_peek = first_fd(&msg);

    errno = 0;
    msg.msg_controllen = CMSG_SPACE(sizeof(int));
    res = Recvmsg(sock, &msg, 0);

    if (len && (len > sd_len || res < 1 || (size_t) res != len || (msg.msg_flags & MSG_TRUNC))) {
	logmsg("scm_recv_msg: recvmsg: %ld bytes, %ld expected, buffer %lu", (long) res, (long) len, sd_len);
	int fd_read = (res > 0) ? first_fd(&msg) : -1;
	if (fd_read > -1)
	    close(fd_read);
	if (fd_peek > -1 && fd_peek != fd_read)
	    close(fd_peek);
	return -1;
    }
    if (0 < res) {
	int fd_read = first_fd(&msg);
	if (fd_read > -1 && fd_peek > -1 && fd_read != fd_peek) {
	    close(fd_peek);
	    fd_peek = -1;
	} else if (fd_read < 0)
	    fd_read = fd_peek;
	if (fd && (sd->type == SCM_ACCEPT || sd->type == SCM_UDPDATA))
	    *fd = fd_read;
	else if (fd_read > -1)	// a message that has no descriptor
	    close(fd_read);
	return 0;
    }
    if (res < 0)
	logmsg("scm_recv_msg: recvmsg: %s", strerror(errno));
    if (fd_peek > -1)
	close(fd_peek);
    return -1;
}

int fakescm_send_msg(int sock __attribute__((unused)), struct scm_data *sd, int fd)
{
    switch (sd->type) {
    case SCM_ACCEPT:
	common_data.scm_accept(fd, (struct scm_data_accept *) sd);
	break;
    case SCM_UDPDATA:
	if (common_data.scm_udpdata)
	    common_data.scm_udpdata(fd, (struct scm_data_udp *) sd);
	break;
    case SCM_UDPRETURN:{
	    static int depth = 0;	// a return inside a return is dropped: a client that keeps sending can not make the stack grow
	    if (common_data.scm_udpreturn && !depth++)
		common_data.scm_udpreturn((struct scm_data_udpreturn *) sd);
	    depth--;
	    break;
	}
    case SCM_MAX:
	common_data.users_max = common_data.users_max_total = ((struct scm_data *) sd)->count;
	break;
    default:
	;
    }
    return 0;
}

int fakescm_recv_msg(int sock
		     __attribute__((unused)), struct scm_data_accept *sd
		     __attribute__((unused)), size_t sd_len __attribute__((unused)), int *fd __attribute__((unused)))
{
    return 0;
}

void scm_fatal(void)
{
    struct scm_data sd = {.type = SCM_BAD_CFG };
    common_data.scm_send_msg(0, &sd, -1);
    exit(EX_CONFIG);

}
