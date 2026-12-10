// Setup shared by the in-process fuzz harnesses: the steps of main() up to io_main(), without spawnd.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/time.h>
#include <sanitizer/lsan_interface.h>
#include "fuzz_common.h"
#include "misc/buffer.h"

// The UBSan report options of the CI sanitizer build. The environment can add to them.
const char *__ubsan_default_options(void)
{
    return "print_stacktrace=1:report_error_type=1";
}

static int in_run = 0;

static void exit_in_run(void)
{
    if (in_run)
	abort();
}

void fuzz_run(int on)
{
    in_run = on;
}

tac_realm *fuzz_init(const char *cfg)
{
    __lsan_disable();		// the startup allocations are not the subject: they live until exit
    init_common_data();
    common_data.progname = "tac_plus-ng";
    // no output: parse errors would go to stderr or syslog for each input
    common_data.debugtty = 0;
    common_data.syslog_dflt = 0;
    setlogmask(LOG_MASK(LOG_EMERG));
    // for triage: the debug flags of "-d", with the messages on stderr
    char *debug = getenv("FUZZ_DEBUG");
    if (debug && *debug) {
	common_data.debug = (u_int) strtoul(debug, NULL, 0);
	common_data.debugtty = 1;
    }

    cfg_init();
    buffer_setsize(0x8000, 0x10);
    common_data.io = io_init();
    gettimeofday(&io_now, NULL);

    const char *tmpdir = getenv("TMPDIR");
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/fuzz-cfg.XXXXXX", tmpdir && *tmpdir ? tmpdir : "/tmp");
    int fd = mkstemp(path);
    size_t len = strlen(cfg);
    if (fd < 0 || write(fd, cfg, len) != (ssize_t) len || close(fd)) {
	perror(path);
	exit(EXIT_FAILURE);
    }
    cfg_read_config(path, parse_decls, "tac_plus-ng");
    unlink(path);
    complete_realm(config.default_realm);
    init_mcx(config.default_realm);
    authen_init();
    __lsan_enable();

    atexit(exit_in_run);
    return config.default_realm;
}

tac_host *fuzz_host(tac_realm *r, char *address)
{
    sockaddr_union su = { 0 };
    struct in6_addr a;
    radixtree_t *rxt = lookup_hosttree(r);
    tac_host *h = NULL;
    if (!su_pton(&su, address) && !su_ptoh(&su, &a) && rxt)
	h = radix_lookup(rxt, &a, NULL);
    if (!h) {
	fprintf(stderr, "fuzz harness: no host for %s in the configuration\n", address);
	exit(EXIT_FAILURE);
    }
    complete_host(h);
    return h;
}
