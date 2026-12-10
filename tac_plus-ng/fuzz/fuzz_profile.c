// Fuzz target: the profile text of a MAVIS answer, parsed as tac_plus-ng/mavis.c parses it.
// Input: one selector byte, then the attribute value (cut at the first NUL, as av_get() gives it).
//   'h' TACPROFILE of a host answer (mavis_ctx_lookup_final())
//   'd' TACPROFILE of a dACL answer (mavis_dacl_lookup_final())
//   'm' TACMEMBER, 's' SSHKEYHASH, 'i' SSHKEYID, 'k' SSHKEY of a user answer (mavis_lookup_final())
//   any other byte: TACPROFILE of a user answer (mavis_lookup_final())

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fuzz_common.h"

// A vendor dictionary only: radius[<vendor>:<attribute>] parses typed values, and an attribute
// without a vendor finds no dictionary, as in a configuration without RADIUS.
static const char cfg[] = "id = tac_plus-ng {\n"
    "	radius.dictionary Fuzz 9999 {\n"
    "		attribute Fuzz-String 1 string\n"
    "		attribute Fuzz-Octets 2 octets\n"
    "		attribute Fuzz-Integer 3 integer { One 1 Two 2 }\n"
    "		attribute Fuzz-IPv4 4 ipv4addr\n"
    "		attribute Fuzz-IPv6 5 ipv6addr\n"
    "		attribute Fuzz-Time 6 time\n"
    "	}\n"
    "	user backend = mavis\n"
    "	login backend = mavis\n"
    "	pap backend = mavis\n"
    "	device fuzz { address = 127.0.0.1 }\n"
    "	net lan { address = 10.0.0.0/8 }\n"
    "	acl local { if (device == fuzz) permit deny }\n"
    "	time workhours { \"* 8-17 * * 1-5\" }\n"
    "	profile admin { script { permit } }\n"
    "	group admin\n"
    "	group ops { group noc }\n"
    "	realm sub { }\n"
    "}\n";

#define USER "fuzzuser"
#define DEVICE "127.0.0.1"

static tac_realm *realm;
static tac_host *host;
static void **groups;
static int groups_count;

static int known_group(void *g)
{
    for (int i = 0; i < groups_count; i++)
	if (groups[i] == g)
	    return 1;
    return 0;
}

// Drop the groups that an input added to the realm, so that each input starts from the same state.
static void drop_new_groups(void)
{
    rb_tree_t *t = realm->groups_by_name;
    if (!t || RB_count(t) == groups_count)
	return;
    for (rb_node_t * n = RB_first(t), *next; n; n = next) {
	next = RB_next(n);
	void *g = RB_payload(n, void *);
	if (!known_group(g)) {
	    RB_delete(t, n);
	    free(((str_t *) g)->txt);	// TAC_NAME_ATTRIBUTES comes first, as compare_name() expects
	    free(g);
	}
    }
}

int LLVMFuzzerInitialize(int *argc __attribute__((unused)), char ***argv __attribute__((unused)))
{
    realm = fuzz_init(cfg);
    host = fuzz_host(realm, DEVICE);
    if (realm->groups_by_name) {
	groups = calloc(RB_count(realm->groups_by_name), sizeof(void *));
	for (rb_node_t * n = RB_first(realm->groups_by_name); n; n = RB_next(n))
	    groups[groups_count++] = RB_payload(n, void *);
    }
    return 0;
}

static void user_answer(enum token attribute, char *value)
{
    struct sym sym = {.filename = USER,.line = 1,.flag_prohibit_include = 1,.flag_prohibit_envvar = 1 };
    // mavis_lists_malformed(): a malformed list fails the answer before the parser sees it
    if (attribute != S_profile && parse_user_profile_list_check(value))
	return;
    tac_user *u = new_user(USER, S_mavis, realm);
    u->dynamic = io_now.tv_sec + realm->caching_period;
    if (attribute == S_profile)
	parse_user_profile_fmt(&sym, u, "%.*s", (int) strlen(value), value);
    else
	parse_user_profile_list(&sym, u, attribute, value, strlen(value));
    free_user(u);
}

static void host_answer(char *profile)
{
    mem_t *mem = mem_create(M_POOL);	// the memory of the connection context
    tac_host *h = mem_alloc(mem, sizeof(tac_host));
    h->mem = mem;
    init_host(h, host, realm, 0);
    struct sym sym = {.filename = DEVICE,.line = 1,.flag_prohibit_include = 1,.flag_prohibit_envvar = 1 };
    sym.in = sym.tin = profile;
    sym.len = sym.tlen = strlen(profile);
    if (!parse_host_profile(&sym, realm, h)) {
	if (!h->name.txt)
	    h->name = host->name;
	complete_host(h);
    }
    mem_destroy(mem);
}

static void dacl_answer(char *profile)
{
    struct radius_data rd = { 0 };
    tac_session session = {.radius_data = &rd };
    str_set(&session.username, USER, sizeof(USER) - 1);
    struct sym sym = {.filename = USER,.line = 1,.flag_prohibit_include = 1,.flag_prohibit_envvar = 1 };
    parse_dacl_fmt(&sym, &session, realm, profile);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
	return 0;
    char *value = calloc(1, size);
    memcpy(value, data + 1, size - 1);

    fuzz_run(1);
    switch (data[0]) {
    case 'h':
	host_answer(value);
	break;
    case 'd':
	dacl_answer(value);
	break;
    case 'm':
	user_answer(S_member, value);
	break;
    case 's':
	user_answer(S_ssh_key_hash, value);
	break;
    case 'i':
	user_answer(S_ssh_key_id, value);
	break;
    case 'k':
	user_answer(S_ssh_key, value);
	break;
    default:
	user_answer(S_profile, value);
    }
    fuzz_run(0);

    drop_new_groups();
    free(value);
    return 0;
}
