/* av_dtls.h: DTLS 1.2 and 1.3 between the MAVIS remote module and mavisd */

#ifndef __AV_DTLS_H__
#define __AV_DTLS_H__
#include "misc/sysconf.h"
#include <sys/types.h>
#include <sys/time.h>
#include <stdint.h>
#include <time.h>
#include "mavis/mavis.h"
#include "misc/net.h"
#ifdef WITH_SSL
#include "misc/dtls.h"
#ifdef DTLS_RBIO_DGRAM
#define AV_DTLS			// OpenSSL 3.2 or later: BIO_s_dgram_mem() keeps the datagrams apart
#endif
#endif

struct av_dtls_conf;

// At S_tls: one "tls" statement of a remote "server" block or a mavisd "listen" block into *conf (new at the first
// statement). A build without AV_DTLS gives a parse error.
void av_dtls_parse(struct sym *, struct av_dtls_conf **);

#ifdef AV_DTLS
// the results of av_dtls_input() and av_dtls_listener_input()
#define AV_DTLS_END -1		// the association ended: av_dtls_reason()
#define AV_DTLS_NONE 0		// nothing for the caller
#define AV_DTLS_RECORD 1	// an authenticated record, and no whole message
#define AV_DTLS_MESSAGE 2	// a whole message (NUL after its end): call again without a datagram for the next one

// At the end of the block: the checks of the "tls" statements, and the SSL_CTX. Errors are parse errors.
void av_dtls_setup(struct sym *, struct av_dtls_conf *, int server);
void av_dtls_conf_free(struct av_dtls_conf *);

// The association of a client on its connected socket fd. name: the server name that its certificate must have
// (without "tls peer name"). av_dtls_input() without a datagram starts the handshake.
struct av_dtls;
struct av_dtls *av_dtls_connect(struct av_dtls_conf *, int fd, sockaddr_union *peer, const char *name);
int av_dtls_input(struct av_dtls *, u_char *dgram, size_t len, char **msg, size_t *msg_len);
int av_dtls_up(struct av_dtls *);
int av_dtls_send(struct av_dtls *, av_ctx *);	// MAVIS_DEFERRED: each chunk is written; else errno of the failed write
int av_dtls_timer(struct av_dtls *, struct timeval *left);	// 1: a DTLS timer runs, and ends after *left
int av_dtls_timeout(struct av_dtls *);	// the DTLS timer ended: -1, the handshake failed
void av_dtls_close(struct av_dtls *, int notify);
const char *av_dtls_reason(struct av_dtls *);
int av_dtls_only12(struct av_dtls *);	// the handshake failed: the block has no DTLS 1.2, and the server answered in DTLS 1.2
int av_dtls_psk12(struct av_dtls *);	// a DTLS 1.2 PSK handshake after the ServerHello: a wrong PSK gives no alert
const char *av_dtls_version(struct av_dtls *);

// time decisions, in seconds
int av_dtls_client_should_refresh(time_t now, time_t last_rx, time_t start);
int av_dtls_server_should_expire(time_t now, time_t last_rx, time_t start);

// The listener of mavisd on its socket fd with the address local: the associations of its clients, with their limits
// and timers. next_due: the time of the next av_dtls_listener_tick() call.
struct av_dtls_listener;
struct av_dtls_listener *av_dtls_listener_new(struct av_dtls_conf *, int fd, sockaddr_union *local);
int av_dtls_listener_input(struct av_dtls_listener *, sockaddr_union *peer, u_char *dgram, size_t len, struct timeval *now,
			   struct timeval *next_due, uint64_t *id, char **msg, size_t *msg_len);
int av_dtls_listener_send(struct av_dtls_listener *, sockaddr_union *peer, uint64_t id, av_ctx *);	// only to the association id
void av_dtls_listener_tick(struct av_dtls_listener *, struct timeval *now, struct timeval *next_due);
void av_dtls_listener_stats(struct av_dtls_listener *);
#endif
#endif				/* __AV_DTLS_H__ */
