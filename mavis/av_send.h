/*
 * av_send.h
 * (C)1998-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id: av_send.h,v 1.7 2011/07/17 19:12:19 marc Exp $
 *
 */

#ifndef __AV_SEND_H__
#define __AV_SEND_H__

#include <sys/types.h>
#include "mavis/mavis.h"
#include "mavis/blowfish.h"
#include "misc/net.h"

// the largest datagram: the receivers read at most this number of bytes
#define AV_DATAGRAM_MAX (BUFSIZE_MAVIS - 1)

// a receive buffer for a datagram: AV_DATAGRAM_MAX bytes, one more to see a longer datagram, and a NUL
typedef a_char av_datagram[(AV_DATAGRAM_MAX + 1) / sizeof(a_char) + 1];

int av_send(av_ctx *, int, sockaddr_union *, socklen_t, struct blowfish_ctx *);
ssize_t av_recv_datagram(int, av_datagram, sockaddr_union *, socklen_t *);
int av_datagram_to_array(av_ctx *, av_datagram, size_t, struct blowfish_ctx *);

#endif				/* __AV_SEND_H__ */
