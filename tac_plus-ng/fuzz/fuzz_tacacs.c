// Fuzz target: TACACS+ packets after the decryption, through tac_read() of one connection.
// The packets come through ctx->inject_buf (as for a RADIUS/UDP datagram): no socket, no key.
// Input: a list of packets, each 5 bytes and the body:
//   version, type, flags (bit 0x80: start a new session), body length (2 bytes, big endian)
// The harness sets seq_no (1 for a new session, then 2 more for each packet) and session_id.

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fuzz_common.h"

// main.c, not in headers.h
struct context *new_context(struct io_context *, tac_realm *);

static const char cfg[] = "id = tac_plus-ng {\n"
    "	device fuzz {\n"
    "		address = 127.0.0.1\n"
    "		welcome banner = \"Welcome ${client.address}\\n\"\n"
    "		reject banner = \"Go away\\n\"\n"
    "		motd banner = \"Message of the day\\n\"\n"
    "		failed authentication banner = \"Failed\\n\"\n"
    "		enable 15 = clear enable15\n"
    "		single-connection = yes\n"
    "	}\n"
    "	net lan { address = 10.0.0.0/8 }\n"
    "	time workhours { \"* 8-17 * * 1-5\" }\n"
    "	acl lanonly { if (client == lan) permit deny }\n"
    "	profile admin {\n"
    "		enable 15 = login\n"
    "		script {\n"
    "			if (service == shell) {\n"
    "				if (cmd == \"\") { set priv-lvl = 15 permit }\n"
    "				if (cmd =~ /^show /) permit\n"
    "				if (cmd == \"configure terminal\") deny\n"
    "				message = \"commandline=${cmd}\"\n"
    "				permit\n"
    "			}\n"
    "			if (service == ppp) {\n"
    "				if (arg[protocol] == ip) { set addr = 10.1.2.3 permit }\n"
    "				deny\n"
    "			}\n"
    "			if (service == raccess) { add port = tty1 optional idle-timeout = 10 permit }\n"
    "			deny\n"
    "		}\n"
    "	}\n"
    "	profile guest { script { if (service == shell) { set priv-lvl = 1 permit } deny } }\n"
    "	group admin\n"
    "	group guests\n"
    "	user alice {\n"
    "		password login = clear alice\n"
    "		password pap = clear alicepap\n"
    "		password chap = clear alicechap\n"
    "		enable 14 = clear alice14\n"
    "		member = admin\n"
    "	}\n"
    "	user bob {\n"
    "		password login = clear bob\n"
    "		password pap = login\n"
    "		member = guests\n"
    "		valid until = 2099-01-01\n"
    "	}\n"
    "	user carol {\n"
    "		password login = deny\n"
    "		profile { script { if (time == workhours) permit deny } }\n"
    "	}\n"
    "	ruleset {\n"
    "		rule admins { script { if (member == admin) { profile = admin permit } } }\n"
    "		rule guests { script { if (member == guests && acl == lanonly) { profile = guest permit } } }\n"
    "		rule others { script { if (user == carol) permit } }\n"
    "	}\n"
    "}\n";

#define DEVICE "127.0.0.1"
#define DEVICE_PORT "49"

static tac_realm *realm;
static tac_host *host;
static struct in6_addr device_addr;

int LLVMFuzzerInitialize(int *argc __attribute__((unused)), char ***argv __attribute__((unused)))
{
    realm = fuzz_init(cfg);
    host = fuzz_host(realm, DEVICE);
    sockaddr_union su = { 0 };
    su_pton(&su, DEVICE);
    su_ptoh(&su, &device_addr);
    return 0;
}

// accept_control_common() for a connection from DEVICE, without the socket
static struct context *new_connection(void)
{
    struct context *ctx = new_context(common_data.io, realm);
    ctx->device_addr = device_addr;
    ctx->host = host;
    ctx->key = host->key;
    ctx->last_io = io_now.tv_sec;
    str_set(&ctx->peer_addr_ascii, DEVICE, sizeof(DEVICE) - 1);
    str_set(&ctx->peer_port_ascii, DEVICE_PORT, sizeof(DEVICE_PORT) - 1);
    ctx->device_addr_ascii = ctx->peer_addr_ascii;
    ctx->device_port_ascii = ctx->peer_port_ascii;
    common_data.users_cur++;	// users_inc(); cleanup() decrements it
    return ctx;
}

// tac_write() without the socket: drop the replies, then end a dying context. -1: the context is gone.
static int write_replies(struct context *ctx)
{
    while (ctx->out) {
	tac_pak *n = ctx->out->next;
	mem_free(ctx->mem, &ctx->out);
	ctx->out = n;
	ctx->out_count--;
    }
    if (ctx->dying && !ctx->delayed) {
	cleanup(ctx, ctx->sock);
	return -1;
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *end = data + size;
    int session_id = 0x01020304;
    u_char seq_no = 1;

    fuzz_run(1);
    struct context *ctx = new_connection();
    int users = common_data.users_cur;

    while (end - data >= 5) {
	size_t len = (data[3] << 8) | data[4];
	if (len > (size_t) (end - data - 5))
	    len = end - data - 5;
	if (data[2] & 0x80) {
	    session_id++;
	    seq_no = 1;
	}
	u_char *buf = mem_alloc(ctx->mem, TAC_PLUS_HDR_SIZE + len);
	tac_pak_hdr *hdr = (tac_pak_hdr *) buf;
	hdr->version = data[0];
	hdr->type = data[1];
	hdr->seq_no = seq_no;
	hdr->flags = data[2] & 0x7f;
	hdr->session_id = htonl(session_id);
	hdr->datalength = htonl((uint32_t) len);
	memcpy(buf + TAC_PLUS_HDR_SIZE, data + 5, len);
	data += 5 + len;
	seq_no += 2;

	ctx->inject_buf = buf;
	ctx->inject_len = TAC_PLUS_HDR_SIZE + len;
	ctx->inject_off = 0;
	tac_read(ctx, ctx->sock);
	if (common_data.users_cur != users)	// cleanup() freed ctx
	    break;
	ctx->inject_buf = NULL;
	ctx->inject_len = ctx->inject_off = 0;
	mem_free(ctx->mem, &buf);
	// a dying context reads no more packets
	if (write_replies(ctx) || ctx->dying)
	    break;
    }
    if (common_data.users_cur == users)
	cleanup(ctx, ctx->sock);
    fuzz_run(0);
    return 0;
}
