/*
 * av_send.c
 *
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id$
 *
 */

#include "misc/sysconf.h"
#include "av_send.h"
#include "mavis.h"
#include "debug.h"
#include "blowfish.h"
#include "misc/io.h"
#include <sys/types.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>

static const char rcsid[] __attribute__((used)) = "$Id$";

// salen: the length of the address in sa, as recvfrom() gave it (an autobind address is shorter than su_len())
int av_send(av_ctx * ac, int sock, sockaddr_union * sa, socklen_t salen, struct blowfish_ctx *blowfish)
{
    DebugIn(DEBUG_MAVIS);

    a_char av_buffer[BUFSIZE_MAVIS / sizeof(a_char) + 1];

    // the text can hold a password: erase the buffer before the return
    ssize_t buflen = av_array_to_char(ac, av_buffer->s, BUFSIZE_MAVIS - 1, NULL);
    if (buflen < 0) {
	memwipe(av_buffer, sizeof(av_buffer));
	return MAVIS_IGNORE;
    }
    av_buffer->s[buflen] = 0;

    if (blowfish) {
	// the padded datagram of the text and its NUL must fit the buffers of the receivers
	size_t len = blowfish_len((size_t) buflen + 1);
	if (len > AV_DATAGRAM_MAX) {
	    memwipe(av_buffer, (size_t) buflen);
	    return MAVIS_IGNORE;
	}
	// the padding goes into the datagram: zero bytes, not old stack contents
	memset(av_buffer->s + buflen + 1, 0, len - (size_t) buflen - 1);
	buflen = blowfish_enc(blowfish, av_buffer, buflen + 1);
    }

#ifdef AF_UNIX
    // Linux: recvfrom() gives a path that fills sun_path one byte more, and sendto() refuses that length
    if (sa->sa.sa_family == AF_UNIX && salen > (socklen_t) sizeof(struct sockaddr_un))
	salen = (socklen_t) sizeof(struct sockaddr_un);
#endif				/* AF_UNIX */
    ssize_t result = Sendto(sock, av_buffer->s, buflen, 0, &sa->sa, salen);
    memwipe(av_buffer, (size_t) buflen);

    Debug((DEBUG_MAVIS, "- %s = %ld\n", __func__, (long) result));
    return (result == buflen) ? MAVIS_DEFERRED : MAVIS_IGNORE;
}

// a datagram for av_datagram_to_array(): its length, AV_DATAGRAM_MAX + 1 for a longer one; *salen: the length of *sa
ssize_t av_recv_datagram(int sock, av_datagram buf, sockaddr_union * sa, socklen_t *salen)
{
    memset(sa, 0, sizeof(sockaddr_union));
    *salen = (socklen_t) sizeof(sockaddr_union);
    return Recvfrom(sock, buf->s, AV_DATAGRAM_MAX + 1, 0, &sa->sa, salen);
}

// The attributes of a datagram of len bytes, as av_send() makes it. -1: the datagram is longer than AV_DATAGRAM_MAX
// or is not whole attribute lines (see av_wire_to_array()); ac can then hold its serial.
int av_datagram_to_array(av_ctx * ac, av_datagram buf, size_t len, struct blowfish_ctx *blowfish)
{
    int bad = len > AV_DATAGRAM_MAX;
    if (bad)
	len = AV_DATAGRAM_MAX;
    if (blowfish) {
	blowfish_dec(blowfish, buf, len);
	// av_send() encrypts the text and its NUL: a longer datagram has more text after a NUL, and is malformed
	size_t t = strnlen(buf->s, len);
	if (t < len && blowfish_len(t + 1) == len)
	    len = t;
    }
    return (av_wire_to_array(ac, buf->s, len) || bad) ? -1 : 0;
}
