/*
   Copyright (C) 1999-2026 Marc Huber (Marc.Huber@web.de)
   All rights reserved.

   Redistribution and use in source and binary  forms,  with or without
   modification, are permitted provided  that  the following conditions
   are met:

   1. Redistributions of source code  must  retain  the above copyright
      notice, this list of conditions and the following disclaimer.

   2. Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions  and  the following disclaimer in
      the  documentation  and/or  other  materials  provided  with  the
      distribution.

   3. The end-user documentation  included with the redistribution,  if
      any, must include the following acknowledgment:

          This product includes software developed by Marc Huber
	  (Marc.Huber@web.de).

      Alternately,  this  acknowledgment  may  appear  in  the software
      itself, if and wherever such third-party acknowledgments normally
      appear.

   THIS SOFTWARE IS  PROVIDED  ``AS IS''  AND  ANY EXPRESSED OR IMPLIED
   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
   MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
   IN NO EVENT SHALL  ITS  AUTHOR  BE  LIABLE FOR ANY DIRECT, INDIRECT,
   INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
   BUT NOT LIMITED  TO,  PROCUREMENT OF  SUBSTITUTE  GOODS OR SERVICES;
   LOSS OF USE,  DATA,  OR PROFITS;  OR  BUSINESS INTERRUPTION) HOWEVER
   CAUSED AND ON ANY THEORY OF LIABILITY,  WHETHER IN CONTRACT,  STRICT
   LIABILITY,  OR TORT  (INCLUDING NEGLIGENCE OR OTHERWISE)  ARISING IN
   ANY WAY OUT OF THE  USE  OF  THIS  SOFTWARE,  EVEN IF ADVISED OF THE
   POSSIBILITY OF SUCH DAMAGE.
 */

#include "headers.h"
#include "misc/mymd5.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

struct shellctx {
    u_char digest[MD5_LEN];
    time_t expires;
    char *ctxname;
};

static int shellctx_cmp(const void *a, const void *b)
{
    return memcmp(&((struct shellctx *) a)->digest, &((struct shellctx *) b)->digest, sizeof(struct in6_addr));
}

static void shellctx_free(void *payload)
{
    if (((struct shellctx *) payload)->ctxname)
	free(((struct shellctx *) payload)->ctxname);
    free(payload);
}

static void set_digest(struct shellctx *sc, tac_session *session)
{
    struct iovec iov[5] = {
	{.iov_base = session->username.txt, session->username.len },
	{.iov_base = "", 1 },
	{.iov_base = session->port.txt, session->port.len },
	{.iov_base = "", 1 },
	{.iov_base = &session->ctx->device_addr, sizeof(struct in6_addr) }
    };
    md5v(sc->digest, MD5_LEN, iov, 3);
}

// a context change of a TACACS+ authentication: the connection gets it only with the PASS, see tac_script_commit_exec_context()
struct context_change {
    struct context_change *next;
    u_char digest[MD5_LEN];
    char *ctxname;		/* NULL: no context */
};

static rb_node_t *tac_script_lookup_exec_context(tac_session *session)
{
    if (!session->ctx->shellctxcache)
	return NULL;
    struct shellctx sc;
    set_digest(&sc, session);
    return RB_search(session->ctx->shellctxcache, &sc);
}

static void shellctx_write(tac_session *session, u_char *digest, char *ctxname)
{
    struct shellctx key, *sc;
    memcpy(key.digest, digest, MD5_LEN);
    rb_node_t *rb = session->ctx->shellctxcache ? RB_search(session->ctx->shellctxcache, &key) : NULL;

    if (!ctxname || !*ctxname) {
	if (rb)
	    RB_delete(session->ctx->shellctxcache, rb);
	return;
    }
    if (!session->ctx->shellctxcache)
	session->ctx->shellctxcache = RB_tree_new(shellctx_cmp, shellctx_free);

    if (rb) {
	sc = RB_payload(rb, struct shellctx *);
	free(sc->ctxname);
    } else {
	sc = calloc(1, sizeof(struct shellctx));
	memcpy(sc->digest, digest, MD5_LEN);
	RB_insert(session->ctx->shellctxcache, sc);
    }

    sc->ctxname = strdup(ctxname);
    sc->expires = io_now.tv_sec + session->ctx->host->context_timeout;
}

void tac_script_set_exec_context(tac_session *session, char *ctxname)
{
    if (!session->ctx->single_connection_flag && !session->ctx->single_connection_did_warn) {
	session->ctx->single_connection_did_warn = BISTATE_YES;
	report(session, LOG_INFO_SINGLECONNECT, ~0, "%s: Possibly no single-connection support. Context feature may or may not work.",
	       session->ctx->device_addr_ascii.txt);
    }

    struct shellctx key;
    set_digest(&key, session);

    if (session->authen_data) {
	struct context_change *c = mem_alloc(session->mem, sizeof(struct context_change));
	memcpy(c->digest, key.digest, MD5_LEN);
	if (ctxname && *ctxname)
	    c->ctxname = mem_strdup(session->mem, ctxname);
	c->next = session->context_changes;
	session->context_changes = c;
	return;
    }
    shellctx_write(session, key.digest, ctxname);
}

// the PASS of an authentication: the connection gets its context changes, the oldest first
void tac_script_commit_exec_context(tac_session *session)
{
    struct context_change *oldest = NULL;
    while (session->context_changes) {
	struct context_change *c = session->context_changes;
	session->context_changes = c->next;
	c->next = oldest;
	oldest = c;
    }
    for (; oldest; oldest = oldest->next)
	shellctx_write(session, oldest->digest, oldest->ctxname);
}

char *tac_script_get_exec_context(tac_session *session)
{
    if (session->context_changes) {	// an authentication sees its own changes first
	struct shellctx key;
	set_digest(&key, session);
	for (struct context_change * c = session->context_changes; c; c = c->next)
	    if (!memcmp(c->digest, key.digest, MD5_LEN))
		return c->ctxname;
    }
    rb_node_t *rb = tac_script_lookup_exec_context(session);
    if (rb) {
	struct shellctx *sc = RB_payload(rb, struct shellctx *);
	sc->expires = io_now.tv_sec + session->ctx->host->context_timeout;
	return sc->ctxname;
    }
    return NULL;
}

void tac_script_expire_exec_context(struct context *ctx)
{
    if (ctx->shellctxcache) {
	for (rb_node_t * rbnext, *rbn = RB_first(ctx->shellctxcache); rbn; rbn = rbnext) {
	    time_t ex = RB_payload(rbn, struct shellctx *)->expires;
	    rbnext = RB_next(rbn);
	    if (ex < io_now.tv_sec)
		RB_delete(ctx->shellctxcache, rbn);
	}
    }
}
