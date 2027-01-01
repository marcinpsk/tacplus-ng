/* av_dtls.c: DTLS 1.2 and 1.3 between the MAVIS remote module and mavisd: the "tls" statements of a block, the
 * association of a client, the associations of a mavisd listener, and the chunks of a message */

#include "misc/sysconf.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <arpa/inet.h>
#include "mavis/av_dtls.h"
#include "mavis/log.h"
#include "misc/memops.h"
#include "misc/strops.h"

#ifndef AV_DTLS
void av_dtls_parse(struct sym *sym, struct av_dtls_conf **conf __attribute__((unused)))
{
#ifdef WITH_SSL
    parse_error(sym, "tls needs a build with OpenSSL 3.2 or later");
#else
    parse_error(sym, "tls needs a build with OpenSSL");
#endif
}
#else
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include "misc/tls_load.h"
#include "misc/rb.h"

#define AV_DTLS_MTU 1232	// no IP fragments on a path with the IPv6 minimum MTU
#define AV_DTLS_CERT_LIST_MAX 16384	// the longest certificate chain of a peer
#define AV_DTLS_PSK_ID_MAX 128		// the client callback needs room for the NUL
#define AV_DTLS_CHUNK_HEADER 8	// version, index, count, zero, message id
#define AV_DTLS_CHUNK_DATA 1024
#define AV_DTLS_CHUNKS_MAX 64
#define AV_DTLS_MESSAGE_MAX 65534	// as BUFSIZE_MAVIS - 1 of the other transports
#define AV_DTLS_RECORD_MAX 16384
#define AV_DTLS_PARTIALS 2	// messages of an association that wait for chunks
#define AV_DTLS_PARTIAL_SECONDS 5
#define AV_DTLS_BUDGET (16 << 20)	// the bytes of the messages that wait for chunks, for each listener
#define AV_DTLS_HANDSHAKE_MAX 256
#define AV_DTLS_HANDSHAKE_SECONDS 30
#define AV_DTLS_UP_MAX 1024
#define AV_DTLS_IDLE 300
#define AV_DTLS_AGE 3900
#define AV_DTLS_REFRESH_IDLE 60
#define AV_DTLS_REFRESH_AGE 3600
#define AV_DTLS_TICK 10		// seconds between two checks of a listener at most
#define AV_DTLS_LOG_SECONDS 10	// one handshake failure line for each listener in this time

#define AV_DTLS_PSK_CIPHERS "ECDHE-PSK-CHACHA20-POLY1305"	// no FFDHE in DTLS 1.2 (RFC 10015 3)
#define AV_DTLS_PSK_SUITES "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"	// the legacy callbacks give a SHA-256 PSK
#define AV_DTLS_CERT_CIPHERS "ECDHE+AESGCM:ECDHE+CHACHA20"

struct av_dtls_psk {
    struct av_dtls_psk *next;
    char *id;
    size_t key_len;		// 0: no "tls psk key" yet
#ifndef OPENSSL_NO_PSK
    u_char key[PSK_MAX_PSK_LEN];
#endif
};

struct av_dtls_conf {
    struct av_dtls_psk *psk;
    struct av_dtls_psk *psk_last;
    char *cert;
    char *key;
    char *chain;
    char *ca;
    char *pass;
    char *crldir;
    char *peer_name;
    u_int versions;		// as dtls_default_versions(); 0: no "tls version"
    SSL_CTX *ctx;
};

static int has_version(u_int versions, int v)
{
    for (; versions; versions >>= 8)
	if ((int) (versions & 0xff) == (v & 0xff))
	    return 1;
    return 0;
}

static void parse_file(struct sym *sym, char **v)
{
    sym_get(sym);
    parse(sym, S_equal);
    if (text_has_pkcs11_uri(sym->buf))
	parse_error(sym, "a PKCS#11 URI is not possible here");
    strset(v, sym->buf);
    sym_get(sym);
}

#ifndef OPENSSL_NO_PSK
static void psk_decode(struct sym *sym, struct av_dtls_psk *p, const char *hex)
{
    char *error = tls_psk_hex_decode(hex, p->key, &p->key_len);
    if (error)
	parse_error(sym, "tls psk key: %s", error);
}

// the key of the last "tls psk id"
static struct av_dtls_psk *psk_for_key(struct sym *sym, struct av_dtls_conf *c)
{
    if (!c->psk_last)
	parse_error(sym, "tls psk key: no tls psk id before it");
    if (c->psk_last->key_len)
	parse_error(sym, "tls psk id \"%s\" has a key already", c->psk_last->id);
    return c->psk_last;
}

static void parse_psk_keyfile(struct sym *sym, struct av_dtls_psk *p)
{
    char buf[2 * PSK_MAX_PSK_LEN + 3];
    int fd = open(sym->buf, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
	parse_error(sym, "tls psk keyfile \"%s\": %s", sym->buf, strerror(errno));
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    int e = errno;
    close(fd);
    if (n < 0) {
	parse_error(sym, "tls psk keyfile \"%s\": %s", sym->buf, strerror(e));
	return;
    }
    buf[n] = 0;
    if (n && buf[n - 1] == '\n')
	buf[--n] = 0;
    if (memchr(buf, '\n', (size_t) n) || strlen(buf) != (size_t) n) {
	memwipe(buf, sizeof(buf));
	parse_error(sym, "tls psk keyfile \"%s\": the file must have one line with the key in hex", sym->buf);
    }
    psk_decode(sym, p, buf);
    memwipe(buf, sizeof(buf));
}
#endif

static void parse_psk(struct sym *sym, struct av_dtls_conf *c)
{
#ifdef OPENSSL_NO_PSK
    (void) c;
    parse_error(sym, "tls psk needs a build with TLS PSK");
#else
    struct av_dtls_psk *p;
    sym_get(sym);
    switch (sym->code) {
    case S_id:
	sym_get(sym);
	parse(sym, S_equal);
	if (c->psk_last && !c->psk_last->key_len)
	    parse_error(sym, "tls psk id \"%s\" has no tls psk key", c->psk_last->id);
	if (strlen(sym->buf) > AV_DTLS_PSK_ID_MAX || !*sym->buf)
	    parse_error(sym, "tls psk id: 1 to %d characters", AV_DTLS_PSK_ID_MAX);
	for (p = c->psk; p; p = p->next)
	    if (!strcmp(p->id, sym->buf))
		parse_error(sym, "tls psk id \"%s\" twice", sym->buf);
	p = Xcalloc(1, sizeof(struct av_dtls_psk));
	p->id = Xstrdup(sym->buf);
	if (c->psk_last)
	    c->psk_last->next = p;
	else
	    c->psk = p;
	c->psk_last = p;
	sym_get(sym);
	return;
    case S_key:
	p = psk_for_key(sym, c);
	sym_get(sym);
	parse_secret(sym, S_equal);
	if (sym->code == S_hex)
	    sym_get_secret(sym);
	psk_decode(sym, p, sym->buf);
	sym_get(sym);
	return;
    case S_keyfile:
	p = psk_for_key(sym, c);
	sym_get(sym);
	parse(sym, S_equal);
	parse_psk_keyfile(sym, p);
	sym_get(sym);
	return;
    default:
	parse_error_expect(sym, S_id, S_key, S_keyfile, S_unknown);
    }
#endif
}

static void parse_version(struct sym *sym, struct av_dtls_conf *c)
{
    if (c->versions)
	parse_error(sym, "tls version: one in each block");
    sym_get(sym);
    parse(sym, S_equal);
    do {
	int v = 0;
	switch (sym->code) {
	case S_DTLS1_2:
	    v = DTLS1_2_VERSION & 0xff;
	    break;
	case S_DTLS1_3:
#ifdef DTLS_PENDING
	    v = DTLS1_3_VERSION & 0xff;
	    break;
#else
	    parse_error(sym, "DTLSv1.3 needs a build with DTLS 1.3 (OpenSSL 4.1 or later)");
#endif
	default:
	    parse_error_expect(sym, S_DTLS1_2, S_DTLS1_3, S_unknown);
	}
	if (has_version(c->versions, v))
	    parse_error(sym, "tls version: '%s' twice", sym->buf);
	c->versions = c->versions << 8 | (u_int) v;
	sym_get(sym);
    } while (parse_comma(sym));
}

void av_dtls_parse(struct sym *sym, struct av_dtls_conf **cp)
{
    if (!*cp)
	*cp = Xcalloc(1, sizeof(struct av_dtls_conf));
    struct av_dtls_conf *c = *cp;
    sym_get(sym);
    switch (sym->code) {
    case S_psk:
	parse_psk(sym, c);
	return;
    case S_cert_file:
	parse_file(sym, &c->cert);
	return;
    case S_key_file:
	parse_file(sym, &c->key);
	return;
    case S_cert_chain:
	parse_file(sym, &c->chain);
	return;
    case S_cafile:
	parse_file(sym, &c->ca);
	return;
    case S_passphrase:
	sym_get(sym);
	parse_secret(sym, S_equal);
	if (c->pass)
	    memwipe(c->pass, strlen(c->pass));
	strset(&c->pass, sym->buf);
	sym_get(sym);
	return;
    case S_crldir:{
	    struct stat st;
	    parse_file(sym, &c->crldir);
	    // the check of a peer certificate refuses it if a file of the directory cannot be read
	    if (stat(c->crldir, &st) || access(c->crldir, R_OK | X_OK))
		parse_error(sym, "tls crl-dir \"%s\": %s", c->crldir, strerror(errno));
	    if (!S_ISDIR(st.st_mode))
		parse_error(sym, "tls crl-dir \"%s\": %s", c->crldir, strerror(ENOTDIR));
	    return;
	}
    case S_peer:
	sym_get(sym);
	parse(sym, S_name);
	parse(sym, S_equal);
	strset(&c->peer_name, sym->buf);
	sym_get(sym);
	return;
    case S_version:
	parse_version(sym, c);
	return;
    default:
	parse_error_expect(sym, S_psk, S_cert_file, S_key_file, S_cert_chain, S_cafile, S_passphrase, S_crldir, S_peer, S_version,
			   S_unknown);
    }
}

#ifndef OPENSSL_NO_PSK
static unsigned int psk_client_cb(SSL *ssl, const char *hint __attribute__((unused)), char *identity, unsigned int max_identity_len,
				  unsigned char *psk, unsigned int max_psk_len)
{
    struct av_dtls_conf *c = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    size_t id_len = strlen(c->psk->id);
    if (id_len + 1 > max_identity_len || c->psk->key_len > max_psk_len)
	return 0;
    memcpy(identity, c->psk->id, id_len + 1);
    memcpy(psk, c->psk->key, c->psk->key_len);
    return (unsigned int) c->psk->key_len;
}

static unsigned int psk_server_cb(SSL *ssl, const char *identity, unsigned char *psk, unsigned int max_psk_len)
{
    struct av_dtls_conf *c = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    for (struct av_dtls_psk * p = c->psk; identity && p; p = p->next)
	if (!strcmp(p->id, identity)) {
	    if (p->key_len > max_psk_len)
		return 0;
	    memcpy(psk, p->key, p->key_len);
	    return (unsigned int) p->key_len;
	}
    return 0;
}
#endif

static int pass_cb(char *buf, int size, int rwflag __attribute__((unused)), void *userdata)
{
    int len = (int) strlen((char *) userdata);
    if (len >= size)
	return 0;
    memcpy(buf, userdata, (size_t) len + 1);
    return len;
}

static void crldir_debug(void *arg __attribute__((unused)), const char *label __attribute__((unused)),
			 const char *value __attribute__((unused)))
{
}

static void crldir_lookup_error(void *arg __attribute__((unused)), const char *file, int err)
{
    logmsg("DTLS revocation check: %s: %s", file, strerror(err));
}

// "tls crl-dir": the verified chain, at the last call (depth 0)
static int verify_cb(int ok, X509_STORE_CTX *xs)
{
    if (!ok || X509_STORE_CTX_get_error_depth(xs))
	return ok;
    SSL *ssl = X509_STORE_CTX_get_ex_data(xs, SSL_get_ex_data_X509_STORE_CTX_idx());
    struct av_dtls_conf *c = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    switch (tls_crldir_check(c->crldir, X509_STORE_CTX_get_current_cert(xs), X509_STORE_CTX_get0_chain(xs), crldir_debug, 0,
			     crldir_lookup_error, NULL)) {
    case TLS_CRLDIR_ABSENT:
	return 1;
    case TLS_CRLDIR_REVOKED_PEER:
    case TLS_CRLDIR_REVOKED_CA:
	X509_STORE_CTX_set_error(xs, X509_V_ERR_CERT_REVOKED);
	return 0;
    default:			// no check: the certificate is not accepted
	X509_STORE_CTX_set_error(xs, X509_V_ERR_UNABLE_TO_GET_CRL);
	return 0;
    }
}

static void load_error(void *arg, const char *text)
{
    parse_error((struct sym *) arg, "%s", text);
}

static int cookie_generate(SSL *, unsigned char *, unsigned int *);
static int cookie_verify(SSL *, const unsigned char *, unsigned int);

void av_dtls_setup(struct sym *sym, struct av_dtls_conf *c, int server)
{
    int certs = c->cert || c->key || c->chain || c->ca || c->pass || c->crldir || c->peer_name;
    if (c->psk && certs)
	parse_error(sym, "tls: PSK and certificate statements in one block");
    if (c->psk) {
	if (!c->psk_last->key_len)
	    parse_error(sym, "tls psk id \"%s\" has no tls psk key", c->psk_last->id);
	if (!server && c->psk->next)
	    parse_error(sym, "tls psk id: one in each server block");
    } else if (!c->cert || !c->ca)
	parse_error(sym, "tls needs tls psk id and tls psk key, or tls cert-file and tls ca-file");
    if (!c->versions)
	c->versions = dtls_default_versions();

    SSL_CTX *ctx = c->ctx = SSL_CTX_new(DTLS_method());
    if (!ctx)
	parse_error(sym, "tls: SSL_CTX_new: %s", tls_error());
    int min, max;
    dtls_version_range(c->versions, &min, &max);
    if (!SSL_CTX_set_min_proto_version(ctx, min) || !SSL_CTX_set_max_proto_version(ctx, max))
	parse_error(sym, "tls version: %s", tls_error());
    SSL_CTX_set_app_data(ctx, c);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_QUERY_MTU);
    SSL_CTX_set_num_tickets(ctx, 0);
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_max_cert_list(ctx, AV_DTLS_CERT_LIST_MAX);
#ifndef OPENSSL_NO_PSK
    if (c->psk) {
	if (!SSL_CTX_set_cipher_list(ctx, AV_DTLS_PSK_CIPHERS) || !SSL_CTX_set_ciphersuites(ctx, AV_DTLS_PSK_SUITES))
	    parse_error(sym, "tls psk: %s", tls_error());
	if (server)
	    SSL_CTX_set_psk_server_callback(ctx, psk_server_cb);
	else {
	    SSL_CTX_set_psk_client_callback(ctx, psk_client_cb);
	    // without a CA, the handshake fails if the server sends a certificate (DTLS 1.3 without the PSK)
	    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	}
    } else
#endif
    {
	if (!SSL_CTX_set_cipher_list(ctx, AV_DTLS_CERT_CIPHERS))
	    parse_error(sym, "tls: %s", tls_error());
	SSL_CTX_set_security_level(ctx, 2);
	if (c->pass) {
	    SSL_CTX_set_default_passwd_cb(ctx, pass_cb);
	    SSL_CTX_set_default_passwd_cb_userdata(ctx, c->pass);
	}
	struct tls_files f = {.cert = c->cert,.key = c->key ? c->key : c->cert,.cert_chain = c->chain,.cafile = c->ca };
	tls_ctx_load(ctx, &f, NULL, NULL, NULL, load_error, sym);
	SSL_CTX_set_verify(ctx, server ? SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT : SSL_VERIFY_PEER, c->crldir ? verify_cb : NULL);
    }
    if (server) {
	SSL_CTX_set_cookie_generate_cb(ctx, cookie_generate);
	SSL_CTX_set_cookie_verify_cb(ctx, cookie_verify);
    }
}

void av_dtls_conf_free(struct av_dtls_conf *c)
{
    if (!c)
	return;
    SSL_CTX_free(c->ctx);
    for (struct av_dtls_psk * p = c->psk, *next; p; p = next) {
	next = p->next;
#ifndef OPENSSL_NO_PSK
	memwipe(p->key, sizeof(p->key));
#endif
	free(p->id);
	free(p);
    }
    if (c->pass)
	memwipe(c->pass, strlen(c->pass));
    free(c->pass);
    free(c->cert);
    free(c->key);
    free(c->chain);
    free(c->ca);
    free(c->crldir);
    free(c->peer_name);
    free(c);
}

// The name check of a peer certificate: an IP address or a DNS name
static int set_peer_name(SSL *ssl, const char *name)
{
#if OPENSSL_VERSION_NUMBER < 0x40000000
    return SSL_set1_host(ssl, name);
#else
    u_char a[16];
    if (inet_pton(AF_INET, name, a) == 1 || inet_pton(AF_INET6, name, a) == 1)
	return SSL_set1_ipaddr(ssl, name);
    return SSL_set1_dnsname(ssl, name);
#endif
}

// A message that waits for its chunks
struct av_dtls_partial {
    u_char *buf;		// count * AV_DTLS_CHUNK_DATA + 1 bytes
    size_t size;
    uint32_t id;
    u_int count;
    uint64_t have;		// the chunks that came
    size_t len;			// the length of the message, from its last chunk
    time_t start;		// the CLOCK_MONOTONIC second of its first chunk
};

struct av_dtls_rx {
    struct av_dtls_partial p[AV_DTLS_PARTIALS];
    struct av_dtls_partial done;	// the last whole message, until the next input
    size_t *budget;		// NULL, or the bytes that the partial messages of all associations can still take
};

// The DTLS part of an association, for both sides
struct av_dtls_engine {
    SSL *ssl;
    BIO *rbio;
    int up;
    uint32_t tx_id;
    struct av_dtls_rx rx;
    int hvr;			// a HelloVerifyRequest came
    int server_hello;		// a ServerHello came
    char reason[240];
};

static void partial_free(struct av_dtls_rx *rx, struct av_dtls_partial *p)
{
    if (p->buf) {
	memwipe(p->buf, p->size);
	free(p->buf);
	if (rx->budget)
	    *rx->budget += p->size;
    }
    memset(p, 0, sizeof(struct av_dtls_partial));
}

static void rx_free(struct av_dtls_rx *rx)
{
    for (int i = 0; i < AV_DTLS_PARTIALS; i++)
	partial_free(rx, &rx->p[i]);
    partial_free(rx, &rx->done);
}

static void rx_expire(struct av_dtls_rx *rx, time_t now)
{
    for (int i = 0; i < AV_DTLS_PARTIALS; i++)
	if (rx->p[i].buf && now >= rx->p[i].start + AV_DTLS_PARTIAL_SECONDS)
	    partial_free(rx, &rx->p[i]);
}

// A chunk of a message. 1: the message is whole, in rx->done.
static int rx_chunk(struct av_dtls_rx *rx, const u_char *c, size_t n)
{
    if (n <= AV_DTLS_CHUNK_HEADER || n > AV_DTLS_CHUNK_HEADER + AV_DTLS_CHUNK_DATA || c[0] != 1 || c[3])
	return 0;
    u_int index = c[1], count = c[2];
    size_t len = n - AV_DTLS_CHUNK_HEADER;
    if (!count || count > AV_DTLS_CHUNKS_MAX || index >= count || (index + 1 < count && len != AV_DTLS_CHUNK_DATA))
	return 0;
    uint32_t id = (uint32_t) c[4] << 24 | (uint32_t) c[5] << 16 | (uint32_t) c[6] << 8 | c[7];
    time_t now = dtls_cookie_now();
    rx_expire(rx, now);
    struct av_dtls_partial *p = NULL;
    for (int i = 0; i < AV_DTLS_PARTIALS && !p; i++)
	if (rx->p[i].buf && rx->p[i].id == id)
	    p = &rx->p[i];
    if (p && p->count != count) {	// not the chunk of this message: the message is lost
	partial_free(rx, p);
	return 0;
    }
    if (!p) {
	for (int i = 0; i < AV_DTLS_PARTIALS; i++)
	    if (!p || !rx->p[i].buf || (p->buf && rx->p[i].start < p->start))
		p = &rx->p[i];
	partial_free(rx, p);	// the oldest message, if both slots wait
	size_t size = (size_t) count * AV_DTLS_CHUNK_DATA + 1;
	if (rx->budget) {
	    if (*rx->budget < size)
		return 0;
	    *rx->budget -= size;
	}
	p->buf = Xcalloc(1, size);
	p->size = size;
	p->id = id;
	p->count = count;
	p->start = now;
    }
    uint64_t bit = (uint64_t) 1 << index;
    if (p->have & bit)
	return 0;
    if (index + 1 == count) {
	p->len = (size_t) index * AV_DTLS_CHUNK_DATA + len;
	if (p->len > AV_DTLS_MESSAGE_MAX) {
	    partial_free(rx, p);
	    return 0;
	}
    }
    memcpy(p->buf + (size_t) index * AV_DTLS_CHUNK_DATA, c + AV_DTLS_CHUNK_HEADER, len);
    p->have |= bit;
    if (p->have != (count == 64 ? ~(uint64_t) 0 : ((uint64_t) 1 << count) - 1))
	return 0;
    partial_free(rx, &rx->done);
    rx->done = *p;
    rx->done.buf[rx->done.len] = 0;
    memset(p, 0, sizeof(struct av_dtls_partial));
    return 1;
}

static void reason_set(struct av_dtls_engine *e, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void reason_set(struct av_dtls_engine *e, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->reason, sizeof(e->reason), fmt, ap);
    va_end(ap);
}

// the reason of a failed SSL call that returned r
static void reason_ssl(struct av_dtls_engine *e, int r)
{
    int err = SSL_get_error(e->ssl, r);
    int sys = errno;
    unsigned long code = ERR_peek_last_error();
    long v = SSL_get_verify_result(e->ssl);
    if (err == SSL_ERROR_ZERO_RETURN)
	reason_set(e, "closed by the peer");
    else if (code) {
	const char *t = ERR_reason_error_string(code);
	if (!t)
	    t = ERR_error_string(code, NULL);
	if (ERR_GET_REASON(code) == SSL_R_CERTIFICATE_VERIFY_FAILED && v != X509_V_OK)
	    reason_set(e, "%s: %s", t, X509_verify_cert_error_string(v));
	else
	    reason_set(e, "%s", t);
    } else if (err == SSL_ERROR_SYSCALL && sys)
	reason_set(e, "%s", strerror(sys));
    else
	reason_set(e, "SSL error %d", err);
    ERR_clear_error();
}

static void msg_cb(int write_p, int version __attribute__((unused)), int content_type, const void *buf, size_t len,
		   SSL *ssl __attribute__((unused)), void *arg)
{
    if (!write_p && content_type == SSL3_RT_HANDSHAKE && len) {
	if (*(const u_char *) buf == DTLS1_MT_HELLO_VERIFY_REQUEST)
	    ((struct av_dtls_engine *) arg)->hvr = 1;
	else if (*(const u_char *) buf == SSL3_MT_SERVER_HELLO)
	    ((struct av_dtls_engine *) arg)->server_hello = 1;
    }
}

// The records of the datagrams in the read BIO: chunks
static int read_records(struct av_dtls_engine *e, char **msg, size_t *msg_len)
{
    int authenticated = 0;
    u_char rec[AV_DTLS_RECORD_MAX];
    for (;;) {
	size_t n = 0;
	ERR_clear_error();
	int r = SSL_read_ex(e->ssl, rec, sizeof(rec), &n);
	if (r) {
	    authenticated = 1;
	    int whole = rx_chunk(&e->rx, rec, n);
	    memwipe(rec, n);
	    if (whole) {
		*msg = (char *) e->rx.done.buf;
		*msg_len = e->rx.done.len;
		return AV_DTLS_MESSAGE;
	    }
	    continue;
	}
	switch (SSL_get_error(e->ssl, r)) {
	case SSL_ERROR_WANT_READ:
	case SSL_ERROR_WANT_WRITE:
	    ERR_clear_error();
	    return authenticated ? AV_DTLS_RECORD : AV_DTLS_NONE;
	default:
	    reason_ssl(e, r);
	    return AV_DTLS_END;
	}
    }
}

// The text of ac in chunks, each in one record. It stops at the first chunk that is not written.
static int send_message(struct av_dtls_engine *e, av_ctx *ac)
{
    char buf[BUFSIZE_MAVIS];
    int len = av_array_to_char(ac, buf, BUFSIZE_MAVIS - 1, NULL);
    int result = MAVIS_DEFERRED;
    if (len < 1) {
	memwipe(buf, sizeof(buf));
	errno = EMSGSIZE;
	return MAVIS_IGNORE;
    }
    u_int count = ((u_int) len + AV_DTLS_CHUNK_DATA - 1) / AV_DTLS_CHUNK_DATA;
    uint32_t id = e->tx_id++;
    for (u_int i = 0; i < count && result == MAVIS_DEFERRED; i++) {
	u_char c[AV_DTLS_CHUNK_HEADER + AV_DTLS_CHUNK_DATA];
	size_t n = i + 1 < count ? AV_DTLS_CHUNK_DATA : (size_t) len - (size_t) i * AV_DTLS_CHUNK_DATA;
	c[0] = 1;
	c[1] = (u_char) i;
	c[2] = (u_char) count;
	c[3] = 0;
	c[4] = (u_char) (id >> 24);
	c[5] = (u_char) (id >> 16);
	c[6] = (u_char) (id >> 8);
	c[7] = (u_char) id;
	memcpy(c + AV_DTLS_CHUNK_HEADER, buf + (size_t) i * AV_DTLS_CHUNK_DATA, n);
	size_t written = 0;
	errno = 0;
	ERR_clear_error();
	if (!SSL_write_ex(e->ssl, c, AV_DTLS_CHUNK_HEADER + n, &written)) {
	    int sys = errno;
	    reason_ssl(e, 0);
	    errno = sys ? sys : EIO;
	    result = MAVIS_IGNORE;
	}
	memwipe(c, sizeof(c));
    }
    memwipe(buf, (size_t) len);
    return result;
}

static int engine_init(struct av_dtls_engine *e, SSL_CTX *ctx, BIO *wbio)
{
    e->ssl = SSL_new(ctx);
    e->rbio = dtls_rbio_new();
    if (!e->ssl || !e->rbio || !wbio) {
	SSL_free(e->ssl);
	BIO_free(e->rbio);
	BIO_free(wbio);
	e->ssl = NULL;
	return 0;
    }
    SSL_set_bio(e->ssl, e->rbio, wbio);
    SSL_set_options(e->ssl, SSL_OP_NO_QUERY_MTU);
    SSL_set_mtu(e->ssl, AV_DTLS_MTU);
    SSL_set_msg_callback(e->ssl, msg_cb);
    SSL_set_msg_callback_arg(e->ssl, e);
    return 1;
}

static void engine_free(struct av_dtls_engine *e, int notify)
{
    if (e->ssl) {
	if (notify && e->up)
	    SSL_shutdown(e->ssl);	// close_notify
	SSL_free(e->ssl);
	ERR_clear_error();
    }
    rx_free(&e->rx);
}

struct av_dtls {
    struct av_dtls_engine e;
    struct av_dtls_conf *conf;
    int only12;
};

struct av_dtls *av_dtls_connect(struct av_dtls_conf *c, int fd, sockaddr_union *peer, const char *name)
{
    struct av_dtls *a = Xcalloc(1, sizeof(struct av_dtls));
    BIO *wbio = BIO_new_dgram(fd, BIO_NOCLOSE);
    a->conf = c;
    if (wbio)
	BIO_ctrl(wbio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, peer);
    if (!engine_init(&a->e, c->ctx, wbio) || (!c->psk && !set_peer_name(a->e.ssl, c->peer_name ? c->peer_name : name))) {
	logmsg("DTLS: no SSL object: %s", tls_error());
	engine_free(&a->e, 0);
	free(a);
	return NULL;
    }
    SSL_set_connect_state(a->e.ssl);
    return a;
}

int av_dtls_input(struct av_dtls *a, u_char *dgram, size_t len, char **msg, size_t *msg_len)
{
    struct av_dtls_engine *e = &a->e;
    partial_free(&e->rx, &e->rx.done);
    if (dgram && dtls_rbio_write(e->rbio, NULL, 0, dgram, len) < 0) {
	reason_set(e, "no room for a datagram");
	return AV_DTLS_END;
    }
    if (!e->up) {
	ERR_clear_error();
	int r = SSL_connect(e->ssl);
	if (r != 1) {
	    int err = SSL_get_error(e->ssl, r);
	    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
		ERR_clear_error();
		return AV_DTLS_NONE;
	    }
	    unsigned long code = ERR_peek_last_error();
	    a->only12 = !has_version(a->conf->versions, DTLS1_2_VERSION) && (e->hvr || ERR_GET_REASON(code) == SSL_R_UNSUPPORTED_PROTOCOL);
	    reason_ssl(e, r);
	    return AV_DTLS_END;
	}
	if (a->conf->psk && SSL_get0_peer_certificate(e->ssl)) {
	    reason_set(e, "no PSK in the handshake");
	    return AV_DTLS_END;
	}
	e->up = 1;
    }
    return read_records(e, msg, msg_len);
}

int av_dtls_up(struct av_dtls *a)
{
    return a->e.up;
}

int av_dtls_send(struct av_dtls *a, av_ctx *ac)
{
    return send_message(&a->e, ac);
}

int av_dtls_timer(struct av_dtls *a, struct timeval *left)
{
    return DTLSv1_get_timeout(a->e.ssl, left) > 0;
}

int av_dtls_timeout(struct av_dtls *a)
{
    ERR_clear_error();
    if (DTLSv1_handle_timeout(a->e.ssl) < 0) {
	reason_ssl(&a->e, -1);
	return -1;
    }
    ERR_clear_error();
    return 0;
}

void av_dtls_close(struct av_dtls *a, int notify)
{
    engine_free(&a->e, notify);
    free(a);
}

const char *av_dtls_reason(struct av_dtls *a)
{
    return a->e.reason;
}

int av_dtls_only12(struct av_dtls *a)
{
    return a->only12;
}

int av_dtls_psk12(struct av_dtls *a)
{
    return a->conf->psk && a->e.server_hello && SSL_version(a->e.ssl) == DTLS1_2_VERSION;
}

const char *av_dtls_version(struct av_dtls *a)
{
    return SSL_get_version(a->e.ssl);
}

int av_dtls_client_should_refresh(time_t now, time_t last_rx, time_t start)
{
    return now - last_rx >= AV_DTLS_REFRESH_IDLE || now - start >= AV_DTLS_REFRESH_AGE;
}

int av_dtls_server_should_expire(time_t now, time_t last_rx, time_t start)
{
    return now - last_rx >= AV_DTLS_IDLE || now - start >= AV_DTLS_AGE;
}

/* The listener of mavisd */

enum av_dtls_state { AS_PENDING, AS_HANDSHAKE, AS_UP };

struct av_dtls_assoc {
    struct av_dtls_engine e;
    struct av_dtls_listener *l;
    sockaddr_union peer;
    uint64_t id;
    enum av_dtls_state state;
    struct av_dtls_assoc *prev, *next;	// in the list of its state: the oldest first, for UP the least recently used
    struct dtls_gate gate;	// closed while PENDING
    struct dtls_pending_input *input;	// from the start of a PENDING handshake until SSL_accept() returns 1
    long long start;		// microseconds: the start of PENDING or HANDSHAKE
    long long renew;		// PENDING: it ends DTLS_PENDING_SECONDS after this, and DTLS_PENDING_LIMIT after its start
    time_t up_start;
    time_t last_rx;		// the last authenticated record
};

struct av_dtls_list {
    struct av_dtls_assoc *first, *last;
    int count;
};

struct av_dtls_stats {
    unsigned long long handshakes, ok12, ok13, failed, hvr, pending, pending_expired, pending_freed, full, filtered,
	gated, dropped, freed, evicted, expired, closed, lost;
};

struct av_dtls_listener {
    struct av_dtls_conf *conf;
    int fd;
    sockaddr_union local;
    rb_tree_t *by_peer;
    struct av_dtls_list list[3];	// by enum av_dtls_state
    u_char secret[32];
    uint64_t next_id;
    size_t budget;
    long long now;		// microseconds of the current call
    long long due;
    time_t log_at;
    unsigned long log_suppressed;
    struct av_dtls_stats st;
};

static long long tv_us(struct timeval *tv)
{
    return (long long) tv->tv_sec * 1000000 + tv->tv_usec;
}

static void us_tv(long long us, struct timeval *tv)
{
    tv->tv_sec = (time_t) (us / 1000000);
    tv->tv_usec = (suseconds_t) (us % 1000000);
}

static int peer_cmp(const void *v1, const void *v2)
{
    sockaddr_union *a = &((struct av_dtls_assoc *) v1)->peer, *b = &((struct av_dtls_assoc *) v2)->peer;
    if (a->sa.sa_family != b->sa.sa_family)
	return a->sa.sa_family < b->sa.sa_family ? -1 : 1;
    int r = su_cmp(a, b);
    if (r || a->sa.sa_family != AF_INET6)
	return r;
    return a->sin6.sin6_scope_id < b->sin6.sin6_scope_id ? -1 : a->sin6.sin6_scope_id > b->sin6.sin6_scope_id;
}

static void listener_log(struct av_dtls_listener *l, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

// at most one line in AV_DTLS_LOG_SECONDS, with the count of the lines that did not show before it
static void listener_log(struct av_dtls_listener *l, const char *fmt, ...)
{
    time_t now = (time_t) (l->now / 1000000);
    if (l->log_at && now < l->log_at + AV_DTLS_LOG_SECONDS) {
	l->log_suppressed++;
	return;
    }
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (l->log_suppressed)
	logmsg("%s (and %lu more lines of this kind not logged)", buf, l->log_suppressed);
    else
	logmsg("%s", buf);
    l->log_at = now;
    l->log_suppressed = 0;
}

static void list_del(struct av_dtls_list *list, struct av_dtls_assoc *a)
{
    if (a->prev)
	a->prev->next = a->next;
    else
	list->first = a->next;
    if (a->next)
	a->next->prev = a->prev;
    else
	list->last = a->prev;
    a->prev = a->next = NULL;
    list->count--;
}

static void list_add(struct av_dtls_list *list, struct av_dtls_assoc *a)
{
    a->prev = list->last;
    a->next = NULL;
    if (list->last)
	list->last->next = a;
    else
	list->first = a;
    list->last = a;
    list->count++;
}

static void assoc_state(struct av_dtls_assoc *a, enum av_dtls_state state)
{
    list_del(&a->l->list[a->state], a);
    a->state = state;
    list_add(&a->l->list[state], a);
}

static void assoc_free(struct av_dtls_assoc *a, int notify)
{
    struct av_dtls_listener *l = a->l;
    RB_search_and_delete(l->by_peer, a);
    list_del(&l->list[a->state], a);
    engine_free(&a->e, notify);
#ifdef DTLS_PENDING
    dtls_pending_done(&a->input);
#endif
    free(a);
}

static const char *peer_text(sockaddr_union *peer, char *buf, size_t len)
{
    char a[INET6_ADDRSTRLEN];
    snprintf(buf, len, "%s:%u", su_ntoa(peer, a, sizeof(a)) ? a : "?", (u_int) su_get_port(peer));
    return buf;
}

static void assoc_failed(struct av_dtls_assoc *a)
{
    char buf[INET6_ADDRSTRLEN + 8];
    a->l->st.failed++;
    listener_log(a->l, "DTLS handshake with %s failed: %s", peer_text(&a->peer, buf, sizeof(buf)), a->e.reason);
    assoc_free(a, 0);
}

static void cookie_input(struct av_dtls_listener *l, sockaddr_union *peer, struct dtls_cookie_input *in)
{
    memset(in, 0, sizeof(struct dtls_cookie_input));
    in->peer = *peer;
    in->local = l->local;
    in->secret = l->secret;
    in->secret_len = sizeof(l->secret);
}

static int cookie_generate(SSL *ssl, unsigned char *cookie, unsigned int *cookie_len)
{
    struct av_dtls_assoc *a = SSL_get_app_data(ssl);
    struct dtls_cookie_input in;
    cookie_input(a->l, &a->peer, &in);
    if (!dtls_cookie_make(&in, dtls_cookie_now(), 0, cookie))
	return 0;
    *cookie_len = DTLS_COOKIE_LEN;
    return 1;
}

static void handshake_room(struct av_dtls_listener *l)
{
    if (l->list[AS_HANDSHAKE].count >= AV_DTLS_HANDSHAKE_MAX) {
	l->st.freed++;
	assoc_free(l->list[AS_HANDSHAKE].first, 0);
    }
}

// OpenSSL checks the cookie of the second ClientHello: a PENDING handshake goes on in state HANDSHAKE
static int cookie_verify(SSL *ssl, const unsigned char *cookie, unsigned int cookie_len)
{
    struct av_dtls_assoc *a = SSL_get_app_data(ssl);
    struct dtls_cookie_input in;
    cookie_input(a->l, &a->peer, &in);
    if (!dtls_cookie_check(&in, dtls_cookie_now(), cookie, cookie_len))
	return 0;
    if (a->state == AS_PENDING) {	// the callback also runs twice for DTLS 1.2
	handshake_room(a->l);
	assoc_state(a, AS_HANDSHAKE);
	a->start = a->l->now;
	a->l->st.handshakes++;
    }
    return 1;
}

#ifdef DTLS_PENDING
static int gate_closed(void *arg)
{
    return ((struct av_dtls_assoc *) arg)->state == AS_PENDING;
}

static void gate_dropped(void *arg, size_t len __attribute__((unused)))
{
    ((struct av_dtls_assoc *) arg)->l->st.gated++;
}
#endif

static struct av_dtls_assoc *assoc_new(struct av_dtls_listener *l, sockaddr_union *peer, enum av_dtls_state state)
{
    struct av_dtls_assoc *a = Xcalloc(1, sizeof(struct av_dtls_assoc));
    BIO *wbio = BIO_new_dgram(l->fd, BIO_NOCLOSE);
    a->l = l;
    a->peer = *peer;
    a->e.rx.budget = &l->budget;
    if (wbio)
	(void) BIO_dgram_set_peer(wbio, peer);
    if (!engine_init(&a->e, l->conf->ctx, wbio) || (l->conf->peer_name && !set_peer_name(a->e.ssl, l->conf->peer_name))) {
	logmsg("DTLS: no SSL object: %s", tls_error());
	engine_free(&a->e, 0);
	free(a);
	return NULL;
    }
    SSL_set_app_data(a->e.ssl, a);
    SSL_set_accept_state(a->e.ssl);
    a->id = ++l->next_id;
    a->state = state;
    a->start = a->renew = l->now;
    RB_insert(l->by_peer, a);
    list_add(&l->list[state], a);
    return a;
}

#ifdef DTLS_PENDING
static long long pending_end(struct av_dtls_assoc *a)
{
    long long end = a->renew + DTLS_PENDING_SECONDS * 1000000LL, limit = a->start + DTLS_PENDING_LIMIT * 1000000LL;
    return end < limit ? end : limit;
}
#endif

// the next time the listener must look at a
static long long assoc_due(struct av_dtls_assoc *a)
{
    long long due = LLONG_MAX;
    struct timeval tv;
    if (a->state == AS_UP)
	return due;
    if (DTLSv1_get_timeout(a->e.ssl, &tv) > 0)
	due = a->l->now + tv_us(&tv);
    long long end = a->start + AV_DTLS_HANDSHAKE_SECONDS * 1000000LL;
#ifdef DTLS_PENDING
    if (a->state == AS_PENDING)
	end = pending_end(a);
#endif
    return end < due ? end : due;
}

// SSL_accept() after a datagram or a timer. 0: a ended.
static int handshake(struct av_dtls_assoc *a)
{
    struct av_dtls_listener *l = a->l;
    uint64_t out = a->gate.out;
    ERR_clear_error();
    int r = SSL_accept(a->e.ssl);
    if (r != 1) {
	int err = SSL_get_error(a->e.ssl, r);
	if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
	    ERR_clear_error();
	    if (a->state == AS_PENDING && !out && a->gate.out)	// the first HelloRetryRequest is sent
		a->renew = l->now;
	    return 1;
	}
	reason_ssl(&a->e, r);
	assoc_failed(a);
	return 0;
    }
#ifdef DTLS_PENDING
    dtls_pending_done(&a->input);
#endif
    if (a->state == AS_PENDING) {	// no cookie check
	reason_set(&a->e, "no cookie check");
	assoc_failed(a);
	return 0;
    }
    if (l->list[AS_UP].count >= AV_DTLS_UP_MAX) {
	l->st.evicted++;
	assoc_free(l->list[AS_UP].first, 1);
    }
    assoc_state(a, AS_UP);
    a->e.up = 1;
    a->up_start = a->last_rx = (time_t) (l->now / 1000000);
#ifdef DTLS1_3_VERSION
    if (SSL_version(a->e.ssl) == DTLS1_3_VERSION)
	l->st.ok13++;
    else
#endif
	l->st.ok12++;
    return 1;
}

#ifdef DTLS_PENDING
// a listener without DTLS 1.2: the oldest handshake that waits for its cookie ends for this one
static int first_can_wait(void *arg, int hvr_alternative __attribute__((unused)))
{
    struct av_dtls_listener *l = ((void **) arg)[0];
    if (l->list[AS_PENDING].count >= DTLS_PENDING_MAX) {
	l->st.pending_freed++;
	assoc_free(l->list[AS_PENDING].first, 0);
    }
    return 1;
}
#else
#define first_can_wait NULL
#endif

static int first_cookie_valid(void *arg, const u_char *cookie, size_t len)
{
    struct dtls_cookie_input in;
    cookie_input(((void **) arg)[0], ((void **) arg)[1], &in);
    return dtls_cookie_check(&in, dtls_cookie_now(), cookie, len);
}

static int dtls_listen(SSL *ssl)
{
    BIO_ADDR *peer = BIO_ADDR_new();
    int r = peer ? DTLSv1_listen(ssl, peer) : -1;
    BIO_ADDR_free(peer);
    return r;
}

// The first datagram of a peer without an association
static void first(struct av_dtls_listener *l, sockaddr_union *peer, u_char *dgram, size_t len)
{
    u_int versions = l->conf->versions;
    struct av_dtls_assoc *a;
#ifdef DTLS_PENDING
    if (l->list[AS_PENDING].count >= DTLS_PENDING_MAX) {
	l->st.full++;
	if (has_version(versions, DTLS1_2_VERSION)) {	// only stateless DTLS 1.2 while the table is full
	    u_int v = versions;
	    for (versions = 0; v; v >>= 8)
		if ((v & 0xff) != (DTLS1_3_VERSION & 0xff))
		    versions = versions << 8 | (v & 0xff);
	}
    }
#endif
    void *arg[2] = { l, peer };
    struct dtls_hello hello;
    int parsed;
    switch (dtls_hello_classify(dgram, len, versions, first_cookie_valid, first_can_wait, arg, &hello, &parsed)) {
    case DTLS_HELLO_COOKIE:
	handshake_room(l);
	if (!(a = assoc_new(l, peer, AS_HANDSHAKE)))
	    return;
	l->st.handshakes++;
	if (dtls_rbio_write(a->e.rbio, NULL, 0, dgram, len) < 1 || dtls_listen(a->e.ssl) < 1) {
	    reason_ssl(&a->e, -1);
	    assoc_failed(a);
	    return;
	}
	handshake(a);
	return;
#ifdef DTLS_PENDING
    case DTLS_HELLO_PENDING:
	if (!(a = assoc_new(l, peer, AS_PENDING)))
	    return;
	l->st.pending++;
	SSL_set_options(a->e.ssl, SSL_OP_COOKIE_EXCHANGE);
	a->gate.closed = gate_closed;
	a->gate.dropped = gate_dropped;
	a->gate.arg = a;
	if (!(a->input = dtls_pending_input_new()) || !dtls_gate_push(a->e.ssl, &a->gate)
	    || dtls_rbio_write(a->e.rbio, a->input, 1, dgram, len) < 1) {
	    reason_set(&a->e, "no memory for the handshake");
	    assoc_failed(a);
	    return;
	}
	a->gate.in = len;
	handshake(a);
	return;
#endif
    case DTLS_HELLO_HVR:{
	    u_char hvr[DTLS_HVR_LEN];
	    struct dtls_cookie_input in;
	    time_t at = dtls_cookie_now();
	    cookie_input(l, peer, &in);
	    if (dtls_make_hvr(&in, at, dgram, len, 1, hvr) && sendto(l->fd, hvr, sizeof(hvr), MSG_DONTWAIT, &peer->sa, su_len(peer)) > 0)
		l->st.hvr++;
	    return;
	}
    default:
	l->st.dropped++;
	return;
    }
}

// A datagram (or none: the rest of the last one) for the association a
static int feed(struct av_dtls_assoc *a, u_char *dgram, size_t len, uint64_t *id, char **msg, size_t *msg_len)
{
    struct av_dtls_listener *l = a->l;
    partial_free(&a->e.rx, &a->e.rx.done);
    if (dgram) {
	int r = dtls_rbio_write(a->e.rbio, a->input, a->state == AS_PENDING, dgram, len);
	if (!r) {
	    if (a->state == AS_PENDING)
		l->st.filtered++;
	    return AV_DTLS_NONE;
	}
	if (r < 0) {
	    reason_set(&a->e, "no room for a datagram");
	    assoc_failed(a);
	    return AV_DTLS_NONE;
	}
	a->gate.in += len;
	if (r == 2 && a->state == AS_PENDING)	// the first ClientHello again
	    a->renew = l->now;
    }
    if (a->state != AS_UP && (!dgram || !handshake(a) || a->state != AS_UP))
	return AV_DTLS_NONE;
    int r = read_records(&a->e, msg, msg_len);
    if (r == AV_DTLS_END) {
	l->st.closed++;
	assoc_free(a, 0);
	return AV_DTLS_NONE;
    }
    if (r != AV_DTLS_NONE) {
	a->last_rx = (time_t) (l->now / 1000000);
	list_del(&l->list[AS_UP], a);	// the most recently used association
	list_add(&l->list[AS_UP], a);
    }
    if (r == AV_DTLS_MESSAGE)
	*id = a->id;
    return r;
}

static struct av_dtls_assoc *lookup(struct av_dtls_listener *l, sockaddr_union *peer)
{
    struct av_dtls_assoc key;
    key.peer = *peer;
    rb_node_t *r = RB_search(l->by_peer, &key);
    return r ? RB_payload(r, struct av_dtls_assoc *) : NULL;
}

struct av_dtls_listener *av_dtls_listener_new(struct av_dtls_conf *c, int fd, sockaddr_union *local)
{
    struct av_dtls_listener *l = Xcalloc(1, sizeof(struct av_dtls_listener));
    if (RAND_bytes(l->secret, sizeof(l->secret)) != 1) {
	logmsg("DTLS: no random bytes for the cookie secret: %s", tls_error());
	free(l);
	return NULL;
    }
    l->conf = c;
    l->fd = fd;
    l->local = *local;
    l->budget = AV_DTLS_BUDGET;
    l->by_peer = RB_tree_new(peer_cmp, NULL);
    return l;
}

static void due_of(struct av_dtls_listener *l, sockaddr_union *peer, struct timeval *next_due)
{
    struct av_dtls_assoc *a = lookup(l, peer);
    if (a) {
	long long due = assoc_due(a);
	if (due < l->due)
	    l->due = due;
    }
    us_tv(l->due, next_due);
}

int av_dtls_listener_input(struct av_dtls_listener *l, sockaddr_union *peer, u_char *dgram, size_t len, struct timeval *now,
			   struct timeval *next_due, uint64_t *id, char **msg, size_t *msg_len)
{
    int r = AV_DTLS_NONE;
    l->now = tv_us(now);
    if (!l->due)
	l->due = l->now + AV_DTLS_TICK * 1000000LL;
    struct av_dtls_assoc *a = lookup(l, peer);
    if (a)
	r = feed(a, dgram, len, id, msg, msg_len);
    else if (dgram)
	first(l, peer, dgram, len);
    due_of(l, peer, next_due);
    return r;
}

int av_dtls_listener_send(struct av_dtls_listener *l, sockaddr_union *peer, uint64_t id, av_ctx *ac)
{
    struct av_dtls_assoc *a = lookup(l, peer);
    if (!a || a->state != AS_UP || a->id != id) {
	l->st.lost++;
	return MAVIS_IGNORE;
    }
    int r = send_message(&a->e, ac);
    if (r != MAVIS_DEFERRED)
	l->st.lost++;
    return r;
}

void av_dtls_listener_tick(struct av_dtls_listener *l, struct timeval *now, struct timeval *next_due)
{
    struct av_dtls_assoc *a, *next;
    struct timeval tv;
    l->now = tv_us(now);
    time_t now_s = (time_t) (l->now / 1000000);
    l->due = l->now + AV_DTLS_TICK * 1000000LL;
    for (int s = AS_PENDING; s <= AS_HANDSHAKE; s++)
	for (a = l->list[s].first; a; a = next) {
	    next = a->next;
#ifdef DTLS_PENDING
	    if (s == AS_PENDING && l->now >= pending_end(a)) {
		l->st.pending_expired++;
		assoc_free(a, 0);
		continue;
	    }
#endif
	    if (s == AS_HANDSHAKE && l->now >= a->start + AV_DTLS_HANDSHAKE_SECONDS * 1000000LL) {
		reason_set(&a->e, "the handshake is not complete after %d seconds", AV_DTLS_HANDSHAKE_SECONDS);
		assoc_failed(a);
		continue;
	    }
	    if (DTLSv1_get_timeout(a->e.ssl, &tv) > 0 && !tv.tv_sec && !tv.tv_usec) {
		ERR_clear_error();
		if (DTLSv1_handle_timeout(a->e.ssl) < 0) {
		    reason_ssl(&a->e, -1);
		    assoc_failed(a);
		    continue;
		}
		ERR_clear_error();
	    }
	    long long due = assoc_due(a);
	    if (due < l->due)
		l->due = due;
	}
    for (a = l->list[AS_UP].first; a; a = next) {
	next = a->next;
	if (av_dtls_server_should_expire(now_s, a->last_rx, a->up_start)) {
	    l->st.expired++;
	    assoc_free(a, 1);
	} else
	    rx_expire(&a->e.rx, dtls_cookie_now());
    }
    us_tv(l->due, next_due);
}

void av_dtls_listener_stats(struct av_dtls_listener *l)
{
    char buf[INET6_ADDRSTRLEN + 8];
    struct av_dtls_stats *s = &l->st;
    logmsg("STAT DTLS %s: handshakes=%llu ok12=%llu ok13=%llu failed=%llu hvr=%llu pending=%llu pending_expired=%llu "
	   "pending_freed=%llu full=%llu filtered=%llu gated=%llu dropped=%llu freed=%llu evicted=%llu expired=%llu closed=%llu "
	   "lost=%llu now_pending=%d now_handshake=%d now_up=%d", peer_text(&l->local, buf, sizeof(buf)), s->handshakes, s->ok12,
	   s->ok13, s->failed, s->hvr, s->pending, s->pending_expired, s->pending_freed, s->full, s->filtered, s->gated, s->dropped,
	   s->freed, s->evicted, s->expired, s->closed, s->lost, l->list[AS_PENDING].count, l->list[AS_HANDSHAKE].count,
	   l->list[AS_UP].count);
}
#endif
