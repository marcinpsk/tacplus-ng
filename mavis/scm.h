/*
 * smc.h
 *
 * (C)2000-2011 Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 *
 * $Id: scm.h,v 1.2 2011/08/21 13:04:50 marc Exp marc $
 *
 */

#ifndef __SCM_H__
#define __SCM_H__

#include "misc/net.h"

enum scm_token { SCM_DONE = 0, SCM_KEEPALIVE, SCM_MAY_DIE, SCM_DYING, SCM_BAD_CFG, SCM_MAX,
    SCM_ACCEPT, SCM_UDPDATA, SCM_UDPRETURN,
};

struct scm_data {
    enum scm_token type;
    int count;
};

struct scm_data_accept {
    enum scm_token type;
    u_int tls_versions;
    int aaa_protocol;
#define SCM_FLAG_HAPROXY 1
#define SCM_FLAG_RADACCT 2
#define SCM_FLAG_TLSPSK  4
#define SCM_FLAG_TLSAUTO  8
    u_int flags;
#define SCM_REALM_SIZE 16
    char realm[SCM_REALM_SIZE];
    int socktype;		// SOCK_STREAM, SOCK_SEQPACKET; SOCK_DGRAM
    int protocol;		// AF_INET, AF_INET6, ...
};

struct scm_data_udp {
    enum scm_token type;
    u_int tls_versions;
    int aaa_protocol;
    u_int flags;
    char realm[SCM_REALM_SIZE];
    short data_len;
    u_char data[] __attribute__((aligned(8)));
};

#define SCM_UDP_DATA_MAX 4096	// the largest datagram that spawnd passes

#define SCM_SECRET "SPAWND_SECRET"	// environment of a worker: the random secret of its spawnd, in hex
#define SCM_SECRET_LEN 32

// To spawnd: a datagram of another client that the socket of a UDP client got (spawnd_udp_return()).
struct scm_data_udpreturn {
    enum scm_token type;
    sockaddr_union peer;	// the client that sent it
    sockaddr_union local;	// the address and port that it came to
    short data_len;
    u_char data[] __attribute__((aligned(8)));
};

int scm_send_msg(int, struct scm_data *, int);
int scm_recv_msg(int, struct scm_data_accept *, size_t, int *);
int fakescm_send_msg(int, struct scm_data *, int);
int fakescm_recv_msg(int, struct scm_data_accept *, size_t, int *);
void scm_main(int, char **, char **);
void scm_fatal(void);

#endif				/* __SCM_H__ */
