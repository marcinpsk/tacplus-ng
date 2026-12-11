/*
 * spawnd_main.c
 * (C)2000-2011 by Marc Huber <Marc.Huber@web.de>
 *
 * $Id$
 *
 */

#define __MAIN__

#include "spawnd_headers.h"
#include "misc/version.h"
#include "misc/sig_segv.h"
#include "misc/pid_write.h"
#include <signal.h>
#include <sysexits.h>
#include <pwd.h>
#include <grp.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#ifdef __FreeBSD__
#include <sys/sysctl.h>
#endif

#ifdef WITH_SSL
#include <openssl/opensslv.h>
#endif
#ifdef WITH_CURL
#include <curl/curlver.h>
#endif
#ifdef WITH_ARES
#include <ares_version.h>
#endif

static const char rcsid[] __attribute__((used)) = "$Id$";

struct spawnd_data spawnd_data = { 0 };	/* configuration data */

static void periodics(struct spawnd_context *ctx, int cur __attribute__((unused)))
{
    pid_t deadpid = -1;
    int status, i;

    DebugIn(DEBUG_PROC);

    io_sched_renew(ctx->io, ctx);

    while (0 < (deadpid = waitpid(-1, &status, WNOHANG))) {
	int sig = 0;

	if (!WIFEXITED(status) && WIFSIGNALED(status))
	    sig = WTERMSIG(status);

	for (i = 0; i < common_data.servers_cur && spawnd_data.server_arr[i]->pid != deadpid; i++);

	if (sig)
	    logmsg("child (pid %u) terminated abnormally (signal %d)", (u_int) deadpid, sig);
	else {
	    if (WEXITSTATUS(status) == EX_CONFIG && !spawnd_data.config_read) {	// no worker read this configuration: the start fails
		logmsg("child (pid %u) terminated with to a configuration error, terminating too.", (u_int) deadpid);
		exit(EX_CONFIG);
	    }
	    if (WEXITSTATUS(status) == EX_CONFIG)	// the other workers keep serving; a new one reads the configuration again
		logmsg("child (pid %u) terminated with a configuration error (exit code %d)", (u_int) deadpid, EX_CONFIG);
	    else
		logmsg("child (pid %u) terminated normally", (u_int) deadpid);
	}

	if (i < common_data.servers_cur)
	    spawnd_cleanup_internal(spawnd_data.server_arr[i], spawnd_data.server_arr[i]->fn);
    }

    if (spawnd_data.abandon) {
	spawnd_data.abandon = 0;
	while (common_data.servers_cur)
	    spawnd_cleanup_internal(spawnd_data.server_arr[0], spawnd_data.server_arr[0]->fn);
    }

    if (io_now.tv_sec & 7) {
	DebugOut(DEBUG_PROC);
	return;
    }

    spawnd_process_signals();

    if (common_data.users_cur < (common_data.users_min * (common_data.servers_cur + 1))) {
	int servers_count = common_data.servers_cur;
	for (i = 0; i < common_data.servers_cur; i++)
	    if (spawnd_data.server_arr[i]->dying)
		servers_count--;

	Debug((DEBUG_PROC, "servers_cur: %d\n", common_data.servers_cur));
	Debug((DEBUG_PROC, "servers_count: %d\n", servers_count));
	Debug((DEBUG_PROC, "servers_min: %d\n", common_data.servers_min));

	for (i = 0; i < common_data.servers_cur && servers_count > common_data.servers_min; i++)
	    if (!spawnd_data.server_arr[i]->use) {
		if (!spawnd_data.server_arr[i]->dying) {
		    struct scm_data sd = {.type = SCM_MAY_DIE };
		    spawnd_data.server_arr[i]->dying = 1;
		    Debug((DEBUG_PROC, "server %d may die\n", i));
		    common_data.scm_send_msg(spawnd_data.server_arr[i]->fn, &sd, -1);
		}
		servers_count--;
	    }
    }
    DebugOut(DEBUG_PROC);
}

void get_exec_path(char **path, char *dflt)
{
    char tmp[PATH_MAX];
    ssize_t rls;

    if (strchr(dflt, '/')) {
	*path = strdup(dflt);
	return;
    }
#if defined(CTL_KERN) && defined(KERN_PROC) && defined(KERN_PROC_PATHNAME)
    {
	size_t size = sizeof(tmp);
	int mib[4];
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PATHNAME;
	mib[3] = -1;
	if (!sysctl(mib, 4, tmp, &size, NULL, 0)) {
	    *path = strdup(tmp);
	    return;
	}
    }
#endif

#if defined(__APPLE__)
    {
	uint32_t size = sizeof(tmp);
	if (!_NSGetExecutablePath(tmp, &size)) {
	    *path = strdup(tmp);
	    return;
	}
    }
#endif

#if defined(__sun__)
    {
	char *p = (char *) getexecname();
	if (p) {
	    *path = strdup(p);
	    return;
	}
    }
#endif

    rls = readlink("/proc/self/exe", tmp, sizeof(tmp));
    if (rls < 0)
	rls = readlink("/proc/curproc/file", tmp, sizeof(tmp));
    if (rls < 0) {
	char ptmp[PATH_MAX];
	snprintf(ptmp, sizeof(ptmp), "/proc/%lu/exe", (u_long) getpid());
	rls = readlink(ptmp, tmp, sizeof(tmp));
    }
    if (rls > 0) {
	tmp[rls] = 0;
	*path = strdup(tmp);
	return;
    }

    *path = strdup(dflt);
}

static char **dup_array(char **a)
{
    int i;
    char **v;

    v = a, i = 0;
    while (*v)
	v++, i++;

    v = calloc(++i, sizeof(char *));

    i = 0;
    while (*a) {
	v[i] = strdup(*a);
	a++, i++;
    }

    return v;
}

struct spawnd_context *spawnd_new_context(struct io_context *io)
{
    struct spawnd_context *c = Xcalloc(1, sizeof(struct spawnd_context));
    c->io = io;
    c->fn = -1;
    c->keepintvl = -1;
    c->keepcnt = -1;
    c->keepidle = -1;
    return c;
}

#define LISTEN_FDS "SPAWND_LISTEN_FDS"
#define SECRET_FD "SPAWND_SECRET_FD"	// the image after a SIGHUP: the socket with the secret
static int after_sighup = 0;	// LISTEN_FDS was in the environment

// The secret of the DTLS cookies of tac_plus-ng. No environment holds it: /proc/<pid>/environ shows that of a new process.
// The image after a SIGHUP keeps it: with a new one, DTLSv1_listen() refuses the next ClientHello (message_seq 2).
static u_char secret[SCM_SECRET_LEN];
static int secret_ok = 0;

static void spawnd_secret(void)
{
    char *e = getenv(SECRET_FD);
    if (e && after_sighup) {	// else a value from the environment of spawnd: not our socket
	char *t;
	long fd = strtol(e, &t, 10);
	if (t != e && !*t && fd > -1 && fd < INT_MAX) {
	    secret_ok = read((int) fd, secret, sizeof(secret)) == (ssize_t) sizeof(secret);
	    close((int) fd);
	}
	if (!secret_ok)
	    logerr("%s: no secret of the image before the SIGHUP, a new one (%s:%d)", SECRET_FD, __FILE__, __LINE__);
    }
    unsetenv(SECRET_FD);
    if (secret_ok)
	return;
    int fd = open("/dev/urandom", O_RDONLY);
    secret_ok = fd > -1 && read(fd, secret, sizeof(secret)) == (ssize_t) sizeof(secret);
    if (fd > -1)
	close(fd);
    if (!secret_ok)
	logerr("/dev/urandom: no secret for the workers (%s:%d)", __FILE__, __LINE__);
}

// The first message on the socket s of a new worker, before fork(). Without a secret, there is no SCM_SECRET.
int spawnd_send_secret(int s)
{
    struct scm_data_secret sd = {.type = SCM_SECRET };
    if (!secret_ok)
	return 0;
    memcpy(sd.secret, secret, sizeof(sd.secret));
    int res = send(s, &sd, sizeof(sd), 0) == (ssize_t) sizeof(sd) ? 0 : -1;
    memset(&sd, 0, sizeof(sd));
    return res;
}

// A worker takes SCM_SECRET from its socket to spawnd. Without it (tactrace.pl), the first message stays.
static void scm_secret_take(void)
{
    struct scm_data_secret sd = { 0 };
    ssize_t len;
    do
	len = recv(0, &sd, sizeof(sd), MSG_PEEK | MSG_DONTWAIT);
    while (len < 0 && errno == EINTR);
    if (len == (ssize_t) sizeof(sd) && sd.type == SCM_SECRET && recv(0, &sd, sizeof(sd), MSG_DONTWAIT) == (ssize_t) sizeof(sd)) {
	memcpy(secret, sd.secret, sizeof(secret));
	secret_ok = 1;
    }
    memset(&sd, 0, sizeof(sd));
}

const u_char *scm_secret(void)
{
    return secret_ok ? secret : NULL;
}

int spawnd_note_listener(sockaddr_union *sa __attribute__((unused)), void *data)
{
    spawnd_data.listener_arr = Xrealloc(spawnd_data.listener_arr, (spawnd_data.listeners_max + 1) * sizeof(struct spawnd_context *));
    spawnd_data.listener_arr[spawnd_data.listeners_max] = (struct spawnd_context *) data;
    memcpy(&spawnd_data.listener_arr[spawnd_data.listeners_max++]->sa, sa, sizeof(sockaddr_union));
    return 0;
}

/*
 * SIGHUP re-executes spawnd. The listening sockets survive the execve() and
 * the new image takes them over, so the ports stay open during a reload.
 * Their descriptors are passed in the environment.
 */
static int *inherited = NULL;
static int inherited_cur = 0;

char **spawnd_keep_listeners(void)
{
    size_t len = sizeof(LISTEN_FDS "=") + 12 * spawnd_data.listeners_max;
    char *e = Xcalloc(1, len);
    char *p = e + snprintf(e, len, "%s=", LISTEN_FDS);
    int n = 0;

    for (int i = 0; i < spawnd_data.listeners_max; i++) {
	int fd = spawnd_data.listener_arr[i]->fn;
	if (fd > -1 && !fcntl(fd, F_SETFD, fcntl(fd, F_GETFD, 0) & ~FD_CLOEXEC))
	    p += snprintf(p, len - (p - e), "%s%d", (p[-1] == '=') ? "" : ",", fd);
    }

    while (common_data.envp[n])
	n++;
    char **envp = Xcalloc(n + 3, sizeof(char *));
    n = 0;
    for (char **v = common_data.envp; *v; v++)
	if (strncmp(*v, LISTEN_FDS "=", sizeof(LISTEN_FDS)) && strncmp(*v, SECRET_FD "=", sizeof(SECRET_FD)))
	    envp[n++] = *v;
    envp[n++] = e;
    // a socket pair, not a pipe: another process cannot open it through /proc/<pid>/fd; sp[0] stays open across execve()
    int sp[2];
    if (secret_ok && socketpair(AF_UNIX, SOCK_STREAM, 0, sp))
	logerr("socketpair: the image after the SIGHUP makes a new secret (%s:%d)", __FILE__, __LINE__);
    else if (secret_ok) {
	if (write(sp[1], secret, sizeof(secret)) == (ssize_t) sizeof(secret)) {
	    size_t secret_len = sizeof(SECRET_FD "=") + 12;
	    envp[n] = Xcalloc(1, secret_len);
	    snprintf(envp[n], secret_len, "%s=%d", SECRET_FD, sp[0]);
	} else {
	    logerr("write: the image after the SIGHUP makes a new secret (%s:%d)", __FILE__, __LINE__);
	    close(sp[0]);
	}
	close(sp[1]);
    }
    return envp;
}

static void get_inherited(void)
{
    char *e = getenv(LISTEN_FDS);
    if (!e)
	return;
    after_sighup = 1;
    while (*e) {
	char *t;
	long fd = strtol(e, &t, 10);
	sockaddr_union sa;
	socklen_t sa_len = (socklen_t) sizeof(sa);
	if (t == e)
	    break;
	if (fd > -1 && fd < INT_MAX && !getsockname((int) fd, &sa.sa, &sa_len)) {
	    inherited = Xrealloc(inherited, (inherited_cur + 1) * sizeof(int));
	    inherited[inherited_cur++] = (int) fd;
	}
	e = (*t == ',') ? t + 1 : t;
    }
    unsetenv(LISTEN_FDS);
}

static int same_vrf(struct spawnd_context *ctx, int fd)
{
    if (ctx->sa.sa.sa_family != AF_INET && ctx->sa.sa.sa_family != AF_INET6)
	return -1;
#ifdef VRF_BINDTODEVICE
    char dev[256] = { 0 };
    socklen_t dev_len = (socklen_t) sizeof(dev) - 1;
    if (getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev, &dev_len))
	return 0;
    return !strcmp(dev, ctx->vrf ? ctx->vrf : "");
#endif
#if defined(VRF_RTABLE) || defined(VRF_SETFIB)
    int opt = -1;
    socklen_t opt_len = (socklen_t) sizeof(opt);
    if (getsockopt(fd, SOL_SOCKET,
#ifdef VRF_RTABLE
		   SO_RTABLE
#endif
#ifdef VRF_SETFIB
		   SO_SETFIB
#endif
		   , &opt, &opt_len))
	return 0;
#ifdef VRF_RTABLE
    if (ctx->vrf_id < 0)
	return opt == getrtable();
#endif
    return opt == ctx->vrf_id;
#endif
    return -1;
}

// spawnd_accepted() binds the reply socket to the destination address of each datagram
static void set_dgram_options(int fd, int family)
{
    int one = 1;
#if defined(IP_PKTINFO)
    setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
#elif defined(IP_RECVDSTADDR)
    setsockopt(fd, IPPROTO_IP, IP_RECVDSTADDR, &one, sizeof(one));
#endif
#if defined(IPV6_RECVPKTINFO)
    if (family == AF_INET6)
	setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one));
#endif
}

// Only after bind(): before it, SO_REUSEPORT lets the listener bind a port that another SO_REUSEPORT socket holds.
static void share_dgram_port(int fd)
{
#if defined(SO_REUSEPORT) && !defined(__linux__)
    // the BSDs bind the reply socket to this address and port only if both sockets have SO_REUSEPORT
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#else
    (void) fd;
#endif
}

// Take over the inherited socket bound to the address of ctx, if any.
static void adopt_listener(struct spawnd_context *ctx)
{
    for (int i = 0; i < inherited_cur; i++) {
	int fd = inherited[i], type = -1;
	sockaddr_union sa = { 0 };
	socklen_t sa_len = (socklen_t) sizeof(sa), type_len = (socklen_t) sizeof(type);
	if (fd < 0 || getsockname(fd, &sa.sa, &sa_len)
	    || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len)
	    || type != ctx->socktype || sa.sa.sa_family != ctx->sa.sa.sa_family || !su_equal(&sa, &ctx->sa) || !same_vrf(ctx, fd))
	    continue;
#ifdef SO_PROTOCOL
	if (sa.sa.sa_family == AF_INET || sa.sa.sa_family == AF_INET6) {
	    int protocol = -1;
	    socklen_t protocol_len = (socklen_t) sizeof(protocol);
	    if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &protocol_len) || protocol != ctx->protocol)
		continue;
	}
#endif
	if (type == SOCK_DGRAM) {	// an older image can have made the socket without these options
	    set_dgram_options(fd, sa.sa.sa_family);
	    share_dgram_port(fd);
	}
	fcntl(fd, F_SETFD, fcntl(fd, F_GETFD, 0) | FD_CLOEXEC);
	inherited[i] = -1;
	ctx->fn = fd;
	ctx->port = su_get_port(&ctx->sa);
	ctx->inherited = 1;
	return;
    }
}

void spawnd_bind_listener(struct spawnd_context *ctx, int cur)
{
    char buf[INET6_ADDRSTRLEN];

    DebugIn(DEBUG_NET);
    if (ctx->fn < 0) {
	io_sched_del(common_data.io, ctx, (void *) spawnd_bind_listener);

	cur = su_socket(ctx->sa.sa.sa_family, ctx->socktype, ctx->protocol);
	if (ctx->socktype == SOCK_DGRAM)
	    set_dgram_options(cur, ctx->sa.sa.sa_family);
	fcntl(cur, F_SETFD, fcntl(cur, F_GETFD, 0) | FD_CLOEXEC);

	if (cur < 0) {
	    logerr("socket(%d, %d, %d) [%s:%d]", ctx->sa.sa.sa_family, ctx->socktype, ctx->protocol, __FILE__, __LINE__);
	    if (ctx->retry_delay)
		io_sched_add(common_data.io, ctx, (void *) spawnd_bind_listener, (time_t) ctx->retry_delay, (suseconds_t) 0);
	    DebugOut(DEBUG_NET);
	    return;
	}
#ifdef AF_UNIX
	if (ctx->sa.sa.sa_family == AF_UNIX)
	    unlink(ctx->sa.sun.sun_path);
#endif				/* AF_UNIX */

	// a listener that is not in its VRF takes the clients of the default VRF: it is not bound at all
	int vrf_failed = 0;
#ifdef VRF_BINDTODEVICE
	if (ctx->vrf && (ctx->sa.sa.sa_family == AF_INET || ctx->sa.sa.sa_family == AF_INET6)) {
	    if (setsockopt(cur, SOL_SOCKET, SO_BINDTODEVICE, ctx->vrf, ctx->vrf_len)) {
		vrf_failed = 1;
		if (!ctx->logged_retry)
		    logerr("setsockopt failed to set the VRF to \"%s\" [%s:%d]", ctx->vrf, __FILE__, __LINE__);
	    }
	}
#endif
#if defined(VRF_RTABLE) || defined(VRF_SETFIB)
	if (ctx->vrf_id > -1 && (ctx->sa.sa.sa_family == AF_INET || ctx->sa.sa.sa_family == AF_INET6)) {
	    unsigned int opt = (unsigned int) ctx->vrf_id;
	    socklen_t optlen = sizeof(opt);
	    if (setsockopt(cur, SOL_SOCKET,
#ifdef VRF_RTABLE
			   SO_RTABLE
#endif
#ifdef VRF_SETFIB
			   SO_SETFIB
#endif
			   , &opt, optlen)) {
		vrf_failed = 1;
		if (!ctx->logged_retry)
		    logerr("setsockopt failed to set the VRF to \"%d\" [%s:%d]", ctx->vrf_id, __FILE__, __LINE__);
	    }
	}
#endif
#ifdef SOCKOPT_REUSEPORT
	if (spawnd_data.reuse_port && (ctx->protocol == IPPROTO_UDP || ctx->protocol == IPPROTO_TCP)) {
	    int one = 1;
	    if (setsockopt(cur, SOL_SOCKET, SOCKOPT_REUSEPORT, &one, sizeof(one)))
		logerr("setsockopt failed to set SO_REUSEPORT option [%s:%d]", __FILE__, __LINE__);
	    if (ctx->socktype == SOCK_DGRAM)	// a shared port: the reply sockets of another instance hold it too
		share_dgram_port(cur);
	}
#endif
	ctx->port = su_get_port(&ctx->sa);
	if (vrf_failed || su_bind(cur, &ctx->sa)) {
	    if (!ctx->logged_retry && !vrf_failed)
		logerr("bind (%s:%d)", __FILE__, __LINE__);
#ifdef AF_UNIX
	    if (ctx->sa.sa.sa_family == AF_UNIX) {
		if (!ctx->logged_retry) {
		    ctx->logged_retry = 1;
		    if (ctx->retry_delay)
			logmsg("bind to %s failed. Will retry every %d seconds.", ctx->sa.sun.sun_path, ctx->retry_delay);
		    else
			logmsg("bind to %s failed.", ctx->sa.sun.sun_path);
		}
	    } else
#endif
	    if (!ctx->logged_retry) {
		ctx->logged_retry = 1;
		if (ctx->retry_delay)
		    logmsg
			("bind to [%s]:%d failed. Will retry every %d seconds.",
			 su_ntoa(&ctx->sa, buf, (socklen_t) sizeof(buf)), su_get_port(&ctx->sa), ctx->retry_delay);
		else
		    logmsg("bind to [%s]:%d failed.", su_ntoa(&ctx->sa, buf, (socklen_t) sizeof(buf)), su_get_port(&ctx->sa));
	    }
	    if (ctx->retry_delay)
		io_sched_add(common_data.io, ctx, (void *) spawnd_bind_listener, (time_t) ctx->retry_delay, (suseconds_t) 0);
	    else {
		spawnd_data.bind_failures++;
		if (spawnd_data.bind_failures == spawnd_data.listeners_max) {
		    logmsg("Failed to bind to any address or port. Exiting.");
		    exit(EX_TEMPFAIL);
		}
	    }

	    Debug((DEBUG_NET, "- %s (bind error)\n", __func__));
	    close(cur);
	    return;
	}

	ctx->fn = cur;
	if (ctx->socktype == SOCK_DGRAM)
	    share_dgram_port(cur);

#ifdef AF_UNIX
	if (ctx->sa.sa.sa_family == AF_UNIX) {
	    if (chown(ctx->sa.sun.sun_path, ctx->uid, ctx->gid))
		logerr("chown(%s) (%s:%d)", ctx->sa.sun.sun_path, __FILE__, __LINE__);

	    if (ctx->mode)
		if (chmod(ctx->sa.sun.sun_path, ctx->mode)) {
		    logerr("chmod(%s) (%s:%d)", ctx->sa.sun.sun_path, __FILE__, __LINE__);
		}
	}
#endif				/* AF_UNIX */
    }

    logmsg("bind to [%s]:%d succeeded%s", su_ntoa(&ctx->sa, buf, (socklen_t) sizeof(buf)), su_get_port(&ctx->sa),
	   ctx->inherited ? " (kept across restart)" : (ctx->fn ? "" : " (via inetd)"));
    ctx->inherited = 0;

    if (ctx->socktype != SOCK_DGRAM && listen(ctx->fn, ctx->listen_backlog)) {
	logerr("listen (%s:%d)", __FILE__, __LINE__);
	Debug((DEBUG_NET, "- %s (listen error)\n", __func__));
	return;
    }

    ctx->is_listener = 1;

    ctx->io = common_data.io;
    io_register(common_data.io, ctx->fn, ctx);
    io_set_cb_i(common_data.io, ctx->fn, (void *) spawnd_accepted);
    io_clr_cb_o(common_data.io, ctx->fn);
    io_set_cb_e(common_data.io, ctx->fn, (void *) spawnd_cleanup_internal);
    io_set_cb_h(common_data.io, ctx->fn, (void *) spawnd_cleanup_internal);
    io_set_i(common_data.io, ctx->fn);

    DebugOut(DEBUG_NET);
}

// 0 and the type if descriptor 0 is a socket, -1 if it is no socket or closed; exits on any other error
static int fd0_socktype(int *socktype)
{
    socklen_t socktypelen = (socklen_t) sizeof(*socktype);

    if (!getsockopt(0, SOL_SOCKET, SO_TYPE, socktype, &socktypelen))
	return 0;
    int e = errno;
    if (e == ENOTSOCK || e == EBADF)
	return -1;
    fprintf(stderr, "FATAL: getsockopt() on file descriptor 0 failed: %s\n", strerror(e));
    logmsg("FATAL: getsockopt() on file descriptor 0 failed: %s", strerror(e));
    exit(EX_OSERR);
}

extern char **environ;

int spawnd_main(int argc, char **argv, char **envp, char *id)
{
    mavis_check_version(MAVIS_API_VERSION, MAVIS_TOKEN_VERSION);

    extern char *optarg;
    extern int optind;
    pid_t pid;
    int c, devnull, i;
    struct spawnd_context *ctx = NULL;
    int socktype = 0;

    spawnd_unblock_term();
    init_common_data();
    common_data.argv = dup_array(argv);
    common_data.envp = dup_array(envp);
    common_data.users_min = 20;
    common_data.users_max = 60;
    common_data.servers_min = 2;
    common_data.servers_max = 8;
    common_data.progname = Xstrdup(basename(argv[0]));
    common_data.version = VERSION
#ifdef WITH_PCRE2
	"/PCRE2"
#endif
#ifdef WITH_ARES
	"/ARES"
#ifdef ARES_VERSION_STR
	" " ARES_VERSION_STR
#endif
#endif
#ifdef WITH_CURL
	"/CURL"
#ifdef LIBCURL_VERSION
	" " LIBCURL_VERSION
#endif
#endif
#ifdef WITH_TLS
	"/TLS"
#endif
#ifdef WITH_SSL
#ifdef OPENSSL_VERSION_TEXT
	"/" OPENSSL_VERSION_TEXT
#else
	"/SSL"
#endif
#endif
#ifdef WITH_CRYPTO
	"/CRYPTO"
#endif
#ifdef DEBUG
	"/DEBUG"
#endif
	;
    logopen();

    get_exec_path(&spawnd_data.child_path, argv[0]);
    spawnd_data.overload = S_queue;
    common_data.progpath = Xstrdup(spawnd_data.child_path);
    spawnd_data.keepintvl = -1;
    spawnd_data.keepcnt = -1;
    spawnd_data.keepidle = -1;
    spawnd_data.scm_bufsize = 0;	// leave at system default
    spawnd_data.abandon = 0;
    spawnd_data.track_data.tracking_size = 1024;

    get_inherited();
    spawnd_secret();	// before the configuration, which can take long to read

    // a listener kept across SIGHUP may sit on descriptor 0 -- that's no inetd
    if (!inherited_cur && !fd0_socktype(&socktype))
	switch (socktype) {
	case SOCK_DGRAM:
	    logmsg("FATAL: Recursive execution prohibited.");
	    scm_fatal();
	case SOCK_STREAM:
	    spawnd_data.inetd = 1;
	}

    while ((c = getopt(argc, argv, "vPd:i:p:bf1I:D")) != EOF)
	switch (c) {
	case 'v':
	    common_data.version_only = 1;
	    break;
	case 'P':
	    common_data.parse_only = 1;
	    break;
	case 'd':
	    common_data.debug = atoi(optarg) & DEBUG_ALL_FLAG;
	    break;
	case 'D':
	    common_data.debugstderr = 1;
	    break;
	case 'b':
	    spawnd_data.background = 1;
	    spawnd_data.background_lock = 1;
	    break;
	case 'f':
	    spawnd_data.background = 0;
	    spawnd_data.background_lock = 1;
	    break;
	case 'i':
	    strset(&spawnd_data.child_id, optarg);
	    break;
	case 'I':
	    id = optarg;
	    break;
	case 'p':
	    strset(&spawnd_data.pidfile, optarg);
	    spawnd_data.pidfile_lock = 1;
	    break;
	case '1':
	    common_data.singleprocess = 1;
	    break;
	default:
	    common_usage();
	}

    if (argc == optind && common_data.version_only) {
	int status;
	spawnd_spawn_child(NULL);
	waitpid(-1, &status, 0);
	exit(WEXITSTATUS(status));
    }

    if (argc != optind + 1 && argc != optind + 2)
	common_usage();

    strset(&spawnd_data.child_config, argv[optind]);

    common_data.conffile = strdup(argv[optind]);
    char *lastslash = strrchr(common_data.conffile, '/');
    if (lastslash)
	common_data.confdir = strndup(common_data.conffile, lastslash - common_data.conffile);
    else
	common_data.confdir = "./";
    if (argv[optind + 1])
	common_data.id = strdup(argv[optind + 1]);

    logmsg("startup%s (version " VERSION ")", spawnd_data.inetd ? " via inetd" : "");

    umask(077);

    if (spawnd_data.inetd) {
	int one = 1;
	socklen_t sulen = sizeof(sockaddr_union);
	ctx = spawnd_new_context(NULL);
	ctx->fn = 0;
	ctx->listen_backlog = 128;
	setsockopt(0, SOL_SOCKET, SO_REUSEADDR, (char *) &one, (socklen_t) sizeof(one));
	fcntl(ctx->fn, F_SETFD, fcntl(ctx->fn, F_GETFD, 0) | FD_CLOEXEC);
	fcntl(ctx->fn, F_SETFL, O_NONBLOCK);
	if (0 > getsockname(0, &ctx->sa.sa, &sulen)) {
	    logerr("getsockname (%s:%d)", __FILE__, __LINE__);
	} else {
	    spawnd_data.listener_arr = Xrealloc(spawnd_data.listener_arr, (spawnd_data.listeners_max + 1) * sizeof(struct spawnd_context *));
	    spawnd_data.listener_arr[spawnd_data.listeners_max++] = ctx;
	}
	spawnd_data.background = 0;
	spawnd_data.background_lock = 1;
    }

    spawnd_data.retry_delay = 0;

    cfg_read_config(argv[optind], spawnd_parse_decls, id ? id : (argv[optind + 1] ? argv[optind + 1] : common_data.progname));

    common_data.users_max_total = common_data.users_max * common_data.servers_max;

    if (common_data.servers_max < common_data.servers_min)
	common_data.servers_min = common_data.servers_max;

    switch (spawnd_data.overload) {
    case S_reset:
	spawnd_data.overload_hint = "resetting";
	break;
    case S_close:
	spawnd_data.overload_hint = "immediately closing";
	break;
    default:
	spawnd_data.overload_hint = "queueing";
    }

    if (common_data.parse_only || common_data.version_only) {
	int status;
	spawnd_spawn_child(NULL);
	waitpid(-1, &status, 0);
	// A parser killed by a signal (e.g. a crash on a malformed configuration)
	// would otherwise leave WEXITSTATUS() at 0 and "-P" would report success.
	if (WIFSIGNALED(status))
	    exit(128 + WTERMSIG(status));
	exit(WEXITSTATUS(status));
    }

    setproctitle_init(argv, environ);	// not envp: setenv of the configuration can have moved the environment

    umask(022);

    if (!spawnd_data.listeners_max) {
	logmsg("FATAL: No listeners defined.");
	exit(EX_OSERR);
    }

    if (spawnd_data.background)
	switch (pid = fork()) {
	case 0:
	    devnull = open("/dev/null", O_RDWR);
	    dup2(devnull, 0);
	    dup2(devnull, 1);
	    if (!common_data.debug_redirected)
		dup2(devnull, 2);
	    close(devnull);
	    setsid();
	    break;
	case -1:
	    logerr("fork (%s:%d)", __FILE__, __LINE__);
	    exit(EX_OSERR);
	default:
	    // logmsg("fork() succeeded. New PID is %u.", (u_int) pid);
	    exit(EX_OK);
	}
#ifdef DEBUG
    debug_setpid();
#endif				/* DEBUG */

    if (spawnd_data.pidfile && !(common_data.pidfile = pid_write(spawnd_data.pidfile)))
	logerr("pid_write(%s) (%s:%d)", spawnd_data.pidfile, __FILE__, __LINE__);

    common_data.io = io_init();

    // Listeners kept across SIGHUP: take over those still configured, close
    // the others before binding, as a new listener may want their address.
    for (i = 0; i < spawnd_data.listeners_max; i++)
	if (spawnd_data.listener_arr[i]->fn < 0)
	    adopt_listener(spawnd_data.listener_arr[i]);
    for (i = 0; i < inherited_cur; i++)
	if (inherited[i] > -1)
	    close(inherited[i]);
    Xfree(&inherited);
    inherited_cur = 0;

    for (i = 0; i < spawnd_data.listeners_max; i++) {
	if (spawnd_data.listener_arr[i]->keepcnt < 0)
	    spawnd_data.listener_arr[i]->keepcnt = spawnd_data.keepcnt;
	if (spawnd_data.listener_arr[i]->keepidle < 0)
	    spawnd_data.listener_arr[i]->keepidle = spawnd_data.keepidle;
	if (spawnd_data.listener_arr[i]->keepintvl < 0)
	    spawnd_data.listener_arr[i]->keepintvl = spawnd_data.keepintvl;

	spawnd_data.listener_arr[i]->io = common_data.io;
	spawnd_bind_listener(spawnd_data.listener_arr[i], spawnd_data.listener_arr[i]->fn);
    }

#ifdef BROKEN_FD_PASSING
    common_data.singleprocess = 1;
#endif

    if (common_data.singleprocess) {
	logmsg("Warning: Running in degraded mode. This is unsuitable for real-life usage.");
	common_data.servers_min = 1;
	common_data.servers_max = 1;
	common_data.scm_send_msg = fakescm_send_msg;
	common_data.scm_recv_msg = fakescm_recv_msg;
	common_data.scm_udpreturn = spawnd_udp_return;
	return 0;
    }

    ctx = spawnd_new_context(common_data.io);
    io_sched_add(common_data.io, ctx, (void *) periodics, (time_t) 1, (suseconds_t) 0);

    spawnd_data.server_arr = Xcalloc(common_data.servers_max, sizeof(struct spawnd_context *));

    spawnd_setup_signals();
    setup_sig_segv(common_data.coredumpdir, common_data.gcorepath, common_data.debug_cmd);

    while (common_data.servers_cur < common_data.servers_min)
	spawnd_add_child();

    set_proctitle(ACCEPT);

    io_main(common_data.io);
}

void scm_main(int argc, char **argv, char **envp)
{
    extern char *optarg;
    extern int optind;
    int socktype = 0, c;

    init_common_data();
    common_data.progname = strdup(basename(argv[0]));
    common_data.version = VERSION
#ifdef WITH_PCRE2
	"/PCRE2"
#endif
#ifdef WITH_ARES
	"/ARES"
#ifdef ARES_VERSION_STR
	" " ARES_VERSION_STR
#endif
#endif
#ifdef WITH_CURL
	"/CURL"
#ifdef LIBCURL_VERSION
	" " LIBCURL_VERSION
#endif
#endif
#ifdef WITH_TLS
	"/TLS"
#endif
#ifdef WITH_SSL
#ifdef OPENSSL_VERSION_TEXT
	"/" OPENSSL_VERSION_TEXT
#else
	"/SSL"
#endif
#endif
#ifdef WITH_CRYPTO
	"/CRYPTO"
#endif
#ifdef DEBUG
	"/DEBUG"
#endif
	;
    logopen();

    if (fd0_socktype(&socktype) || socktype != SOCK_DGRAM) {
	spawnd_main(argc, argv, envp, "spawnd");
	if (!common_data.singleprocess)
	    exit(0);
	return;
    }
    scm_secret_take();

    while ((c = getopt(argc, argv, "vPd:D")) != EOF)
	switch (c) {
	case 'v':
	    fprintf(stderr, "%s version %s\n", common_data.progname, common_data.version);
	    exit(EX_OK);
	case 'P':
	    common_data.parse_only = 1;
	    break;
	case 'd':{
		int i = atoi(optarg);
		if (i == DEBUG_TACTRACE_FLAG)
		    common_data.debug |= i;
		else
		    common_data.debug |= (i & DEBUG_ALL_FLAG);
		break;
	    }
	case 'D':
	    common_data.debugtty = 1;
	    break;
	default:
	    common_usage();
	}
    if (argc != optind + 1 && argc != optind + 2)
	common_usage();
    common_data.conffile = argv[optind];
    common_data.id = argv[optind + 1];
    char *lastslash = strrchr(common_data.conffile, '/');
    if (lastslash)
	common_data.confdir = strndup(common_data.conffile, lastslash - common_data.conffile);
    else
	common_data.confdir = "./";
}
