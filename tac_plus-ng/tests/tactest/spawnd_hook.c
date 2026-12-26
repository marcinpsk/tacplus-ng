/* LD_PRELOAD for spawnd: holds or fails connect() of a UDP reply socket (bound before connect()), holds sendmsg(), or fails sendto().
 *
 * TACTEST_SPAWND_HOOK names a directory. The test creates one of these files in it:
 *   pause-before, pause-after: the next such connect() creates "paused" before (or after) the connect and waits up
 *       to 60 s for "go"; then it removes "paused". "paused" has the inode of the socket. If it cannot create
 *       "paused", it does not wait.
 *   fail: each such connect() fails with EACCES, as for a route of type "prohibit", and creates "failed"
 *   pause-send-N: the next sendmsg() on a Unix socket of a message of type N (enum scm_token) waits as above
 *   full-send-N: while it exists, sendmsg() of type N fails with EAGAIN, as on a full socket (also in the workers);
 *       the hook writes the pid of the process to "full-sent-N"
 *   fail-send-N: as full-send-N, but with EPIPE, as after the end of spawnd; the pid goes to "fail-sent-N"
 *   full-write-udp: while it exists, write() on a UDP socket fails with EAGAIN, as on a full socket (the DTLS records
 *       of a worker); the hook writes the pid of the process and the CLOCK_MONOTONIC time of the first such write
 *       to "full-written-udp"
 *   fail-write-cache: while it exists, write() to the temporary file of a cache or taint file write
 *       ("xx/<hash>[.t]-<32 or 8 hex digits>") writes only half of the data, as on a full file system
 *   fail-close-cache: while it exists, close() of the temporary file of a cache or taint file write closes the file
 *       and then fails with EIO, as after a failed write-back on NFS
 *   monotonic-offset: while it exists, clock_gettime(CLOCK_MONOTONIC) adds the seconds in it (the DTLS cookie key)
 *   fail-sendto-N: each sendto() to IP port N fails with EACCES and creates "sendto-failed"
 *   fail-rename-taint: while it exists, renameat() to a name that ends in ".t" (a tacinfo_cache taint file) fails with
 *       ENOSPC; if the file holds a directory path, only for a directory descriptor of that path; the hook writes the
 *       pid to "rename-failed"
 *   pause-rename-cache: the next renameat() to a cache file name "xx/<32 hex digits>" waits as above; "paused" has
 *       the pid and the new name
 *   fail-rename-cache: while it exists, renameat() to a cache file name fails with ENOSPC; the hook writes the pid and
 *       the new name to "rename-failed"
 *   pause-unlink-cache: the next unlinkat() of a cache file name "xx/<32 hex digits>" waits as above; "paused" has
 *       the pid and the name
 *   fail-unlink-probe: while it exists, unlinkat() of a name of 32 characters without "/" (the write probe of a
 *       cache module) fails with EPERM, as in a directory with the append-only attribute
 *   fail-entropy: while it exists, getentropy() fails with ENOSYS (no getrandom() in the kernel) and open() of
 *       /dev/urandom fails with ENOENT (no /dev, as in a chroot); the hook writes the pid to "entropy-failed"
 *   fail-read-count: while it exists, read() of a cache file "xx/<32 hex digits>" fails with EIO
 *   fail-read-count-once: the next read() of such a file fails with EIO
 *   go-on-lock-busy: the next lock request that fails because another process holds the lock creates "go"
 * Without a file of the test, a lock request (F_SETLK, F_OFD_SETLK) that fails because another process holds the lock
 * writes the pid to "lock-busy"; the next write lock of that process on the same byte writes the pid to
 * "lock-after-busy".
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int take(const char *dir, const char *name)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    return !unlink(path);
}

// Each process writes its own file, so no other writer truncates it; keep: link(), so the file of the first writer stays.
// Returns 1 if the file has the whole text.
static int create(const char *dir, const char *name, const char *text, int keep)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s.%d.new", dir, name, (int) getpid());
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0)
	return 0;
    size_t len = strlen(text);
    int complete = write(fd, text, len) == (ssize_t) len;
    if (close(fd) || !complete) {	// a later call publishes the whole text
	unlink(path);
	return 0;
    }
    char final[4096];
    snprintf(final, sizeof(final), "%s/%s", dir, name);
    int published;
    if (keep) {
	published = !link(path, final);
	unlink(path);
    } else {
	published = !rename(path, final);
	if (!published)		// e.g. "final" is a directory
	    unlink(path);
    }
    return published;
}

static void hold_text(const char *dir, const char *text)
{
    if (!create(dir, "paused", text, 0))	// the test waits for "paused" before it sends "go"
	return;
    struct timespec ms = {.tv_nsec = 1000000 };
    for (int i = 0; i < 60000 && !take(dir, "go"); i++)
	nanosleep(&ms, NULL);
    take(dir, "paused");
}

static void hold(const char *dir, int fd)
{
    struct stat st = { 0 };
    char text[64];
    fstat(fd, &st);
    snprintf(text, sizeof(text), "%lu\n", (unsigned long) st.st_ino);
    hold_text(dir, text);
}

static int family(int fd)
{
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    if (getsockname(fd, (struct sockaddr *) &local, &local_len) || local_len < sizeof(sa_family_t))
	return -1;
    return ((struct sockaddr *) &local)->sa_family;
}

int connect(int fd, const struct sockaddr *sa, socklen_t len)
{
    static int (*real)(int, const struct sockaddr *, socklen_t);
    if (!real)
	real = (int (*)(int, const struct sockaddr *, socklen_t)) dlsym(RTLD_NEXT, "connect");
    const char *dir = getenv("TACTEST_SPAWND_HOOK");
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    int type = 0;
    socklen_t type_len = sizeof(type);
    if (!dir || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len) || type != SOCK_DGRAM
	|| getsockname(fd, (struct sockaddr *) &local, &local_len) || local_len < sizeof(sa_family_t)
	|| !(((struct sockaddr *) &local)->sa_family == AF_INET ? ((struct sockaddr_in *) &local)->sin_port
	     : ((struct sockaddr_in6 *) &local)->sin6_port))
	return real(fd, sa, len);
    char path[4096];
    snprintf(path, sizeof(path), "%s/fail", dir);
    if (!access(path, F_OK)) {
	create(dir, "failed", "", 0);
	errno = EACCES;
	return -1;
    }
    if (take(dir, "pause-before"))
	hold(dir, fd);
    int result = real(fd, sa, len);
    int e = errno;
    if (take(dir, "pause-after"))
	hold(dir, fd);
    errno = e;
    return result;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    static ssize_t (*real)(int, const struct msghdr *, int);
    if (!real)
	real = (ssize_t (*)(int, const struct msghdr *, int)) dlsym(RTLD_NEXT, "sendmsg");
    const char *dir = getenv("TACTEST_SPAWND_HOOK");
    int type;
    if (dir && msg->msg_iovlen > 0 && msg->msg_iov[0].iov_len >= sizeof(type) && family(fd) == AF_UNIX) {
	char name[64];
	memcpy(&type, msg->msg_iov[0].iov_base, sizeof(type));
	snprintf(name, sizeof(name), "pause-send-%d", type);
	if (take(dir, name))
	    hold(dir, fd);
	static const struct {
	    const char *send, *sent;
	    int error;
	} modes[] = { { "full-send", "full-sent", EAGAIN }, { "fail-send", "fail-sent", EPIPE } };
	for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
	    char path[4096];
	    snprintf(path, sizeof(path), "%s/%s-%d", dir, modes[i].send, type);
	    if (!access(path, F_OK)) {
		char pid[32];
		snprintf(pid, sizeof(pid), "%d", (int) getpid());
		snprintf(name, sizeof(name), "%s-%d", modes[i].sent, type);
		create(dir, name, pid, 0);
		errno = modes[i].error;
		return -1;
	    }
	}
    }
    return real(fd, msg, flags);
}

// write() runs in signal handlers (catchterm() of spawnd): resolve and format before, and keep that path async-signal-safe
static ssize_t (*real_write)(int, const void *, size_t);
static int (*real_close)(int);
static char write_dir[4000], offset_path[4096], close_path[4096];

__attribute__((constructor)) static void write_hook_init(void)
{
    real_write = (ssize_t (*)(int, const void *, size_t)) dlsym(RTLD_NEXT, "write");
    real_close = (int (*)(int)) dlsym(RTLD_NEXT, "close");
    const char *dir = getenv("TACTEST_SPAWND_HOOK");
    if (dir && strlen(dir) < sizeof(write_dir)) {
	strcpy(write_dir, dir);
	snprintf(offset_path, sizeof(offset_path), "%s/monotonic-offset", dir);
	snprintf(close_path, sizeof(close_path), "%s/fail-close-cache", dir);
    }
}

static int udp_socket(int fd)
{
    int type = 0, protocol = 0, f = family(fd);
    socklen_t len = sizeof(type);
    if ((f != AF_INET && f != AF_INET6) || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_DGRAM)
	return 0;
    len = sizeof(protocol);
    return !getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &len) && protocol == IPPROTO_UDP;
}

// fd is a temporary file "xx/<32 hex digits>[.t]-<32 or 8 hex digits>" of a cache or taint file write
// (8: the old pid name); async-signal-safe
static int cache_tmp_file(int fd)
{
    char fd_path[32] = "/proc/self/fd/", digits[16], name[4096];
    int n = 0;
    do
	digits[n++] = (char) ('0' + fd % 10);
    while ((fd /= 10) && n < (int) sizeof(digits));
    size_t len = strlen(fd_path);
    while (n)
	fd_path[len++] = digits[--n];
    fd_path[len] = 0;
    ssize_t l = readlink(fd_path, name, sizeof(name) - 1);
    if (l < 0)
	return 0;
    name[l] = 0;
    const char *hex = "0123456789abcdef", *dash = strrchr(name, '-'), *slash = strrchr(name, '/');
    size_t suffix = dash ? strlen(dash + 1) : 0;
    return dash && slash && slash - name >= 3 && slash[-3] == '/' && strspn(slash + 1, hex) == 32
	&& (dash - slash == 33 || (dash - slash == 35 && !strncmp(slash + 33, ".t", 2)))
	&& (suffix == 32 || suffix == 8) && strspn(dash + 1, hex) == suffix;
}

ssize_t write(int fd, const void *buf, size_t len)
{
    if (!real_write)		// a write before the constructor ran
	write_hook_init();
    if (!real_write) {
	errno = ENOSYS;
	return -1;
    }
    if (*write_dir) {
	char path[4096];
	strcpy(path, write_dir);
	strcat(path, "/full-write-udp");
	if (!access(path, F_OK) && udp_socket(fd)) {
	    strcpy(path, write_dir);
	    strcat(path, "/full-written-udp");
	    if (access(path, F_OK)) {
		struct timespec now;
		char text[64];
		clock_gettime(CLOCK_MONOTONIC, &now);
		snprintf(text, sizeof(text), "%d %lld.%09ld", (int) getpid(), (long long) now.tv_sec, now.tv_nsec);
		create(write_dir, "full-written-udp", text, 1);
	    }
	    errno = EAGAIN;
	    return -1;
	}
	strcpy(path, write_dir);
	strcat(path, "/fail-write-cache");
	if (len > 1 && !access(path, F_OK) && cache_tmp_file(fd))
	    return real_write(fd, buf, len / 2);
    }
    return real_write(fd, buf, len);
}

// also in signal handlers: async-signal-safe as write() above
int close(int fd)
{
    if (!real_close)		// a close before the constructor ran
	return (int) syscall(SYS_close, fd);
    if (*close_path && !access(close_path, F_OK) && cache_tmp_file(fd)) {
	real_close(fd);
	errno = EIO;
	return -1;
    }
    return real_close(fd);
}

// Raw system calls only: write() above calls it in signal handlers, and the allocator of ASan calls it (no dlsym())
int clock_gettime(clockid_t id, struct timespec *ts)
{
    int result = (int) syscall(SYS_clock_gettime, id, ts);
    if (result || id != CLOCK_MONOTONIC || !*offset_path)
	return result;
    int e = errno;
    char text[32];
    long fd = syscall(SYS_openat, AT_FDCWD, offset_path, O_RDONLY);
    if (fd > -1) {
	long n = syscall(SYS_read, fd, text, sizeof(text));
	syscall(SYS_close, fd);
	long offset = 0;
	for (long i = 0; i < n && text[i] >= '0' && text[i] <= '9'; i++)
	    offset = offset * 10 + text[i] - '0';
	ts->tv_sec += offset;
    }
    errno = e;
    return result;
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *sa, socklen_t sa_len)
{
    static ssize_t (*real)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
    if (!real)
	real = (ssize_t (*)(int, const void *, size_t, int, const struct sockaddr *, socklen_t)) dlsym(RTLD_NEXT, "sendto");
    const char *dir = getenv("TACTEST_SPAWND_HOOK");
    if (dir && sa && (sa->sa_family == AF_INET || sa->sa_family == AF_INET6)) {
	char path[4096];
	snprintf(path, sizeof(path), "%s/fail-sendto-%u", dir, (unsigned) ntohs(sa->sa_family == AF_INET
										 ? ((const struct sockaddr_in *) sa)->sin_port
										 : ((const struct sockaddr_in6 *) sa)->sin6_port));
	if (!access(path, F_OK)) {
	    create(dir, "sendto-failed", "", 0);
	    errno = EACCES;
	    return -1;
	}
    }
    return real(fd, buf, len, flags, sa, sa_len);
}

static int armed(const char *name, char *text, size_t size)
{
    const char *dir = getenv("TACTEST_SPAWND_HOOK");
    char path[4096];
    if (!dir)
	return 0;
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    int fd = (int) syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
	return 0;
    ssize_t n = text ? read(fd, text, size - 1) : 0;
    if (text)
	text[n > 0 ? n : 0] = 0;
    close(fd);
    return 1;
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath)
{
    static int (*real)(int, const char *, int, const char *);
    if (!real)
	real = (int (*)(int, const char *, int, const char *)) dlsym(RTLD_NEXT, "renameat");
    size_t len = strlen(newpath);
    char only[4096], fd_path[64], dir[4096];
    if (len > 2 && !strcmp(newpath + len - 2, ".t") && armed("fail-rename-taint", only, sizeof(only))) {
	snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", newdirfd);
	ssize_t n = readlink(fd_path, dir, sizeof(dir) - 1);
	dir[n > 0 ? n : 0] = 0;
	if (!*only || !strcmp(only, dir)) {
	    char pid[32];
	    snprintf(pid, sizeof(pid), "%d", (int) getpid());
	    create(getenv("TACTEST_SPAWND_HOOK"), "rename-failed", pid, 1);
	    errno = ENOSPC;
	    return -1;
	}
    }
    // a cache file name "xx/<32 hex digits>" of tacinfo_cache or tacauth_limit
    if (len == 35 && newpath[2] == '/' && getenv("TACTEST_SPAWND_HOOK")) {
	char text[64];
	snprintf(text, sizeof(text), "%d %s\n", (int) getpid(), newpath);
	if (take(getenv("TACTEST_SPAWND_HOOK"), "pause-rename-cache"))
	    hold_text(getenv("TACTEST_SPAWND_HOOK"), text);
	if (armed("fail-rename-cache", NULL, 0)) {
	    create(getenv("TACTEST_SPAWND_HOOK"), "rename-failed", text, 1);
	    errno = ENOSPC;
	    return -1;
	}
    }
    return real(olddirfd, oldpath, newdirfd, newpath);
}

// the write probe of a cache module: "<32 hex digits>" in the cache directory; a cache file "xx/<32 hex digits>"
int unlinkat(int dirfd, const char *path, int flags)
{
    static int (*real)(int, const char *, int);
    if (!real)
	real = (int (*)(int, const char *, int)) dlsym(RTLD_NEXT, "unlinkat");
    if (strlen(path) == 32 && !strchr(path, '/') && armed("fail-unlink-probe", NULL, 0)) {
	errno = EPERM;
	return -1;
    }
    if (strlen(path) == 35 && path[2] == '/' && getenv("TACTEST_SPAWND_HOOK")) {
	char text[64];
	snprintf(text, sizeof(text), "%d %s\n", (int) getpid(), path);
	if (take(getenv("TACTEST_SPAWND_HOOK"), "pause-unlink-cache"))
	    hold_text(getenv("TACTEST_SPAWND_HOOK"), text);
    }
    return real(dirfd, path, flags);
}

static int no_entropy(void)
{
    if (!armed("fail-entropy", NULL, 0))
	return 0;
    char pid[32];
    snprintf(pid, sizeof(pid), "%d", (int) getpid());
    create(getenv("TACTEST_SPAWND_HOOK"), "entropy-failed", pid, 1);
    return 1;
}

int getentropy(void *buf, size_t len)
{
    static int (*real)(void *, size_t);
    if (!real)
	real = (int (*)(void *, size_t)) dlsym(RTLD_NEXT, "getentropy");
    if (no_entropy() || !real) {
	errno = ENOSYS;
	return -1;
    }
    return real(buf, len);
}

static int open_hooked(const char *name, const char *path, int flags, va_list ap)
{
    int (*real)(const char *, int, ...) = (int (*)(const char *, int, ...)) dlsym(RTLD_NEXT, name);
    mode_t mode = (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE ? (mode_t) va_arg(ap, int) : 0;
    if (!strcmp(path, "/dev/urandom") && no_entropy()) {
	errno = ENOENT;
	return -1;
    }
    if (!real) {
	errno = ENOSYS;
	return -1;
    }
    return real(path, flags, mode);
}

int open(const char *path, int flags, ...)
{
    va_list ap;
    va_start(ap, flags);
    int fd = open_hooked("open", path, flags, ap);
    va_end(ap);
    return fd;
}

#ifdef __GLIBC__
// -D_FILE_OFFSET_BITS=64 makes open() of the daemon a call of open64(), _FORTIFY_SOURCE a call of __open64_2()
int open64(const char *path, int flags, ...)
{
    va_list ap;
    va_start(ap, flags);
    int fd = open_hooked("open64", path, flags, ap);
    va_end(ap);
    return fd;
}

static int open_2_hooked(const char *name, const char *path, int flags)
{
    int (*real)(const char *, int) = (int (*)(const char *, int)) dlsym(RTLD_NEXT, name);
    if (!strcmp(path, "/dev/urandom") && no_entropy()) {
	errno = ENOENT;
	return -1;
    }
    if (!real) {
	errno = ENOSYS;
	return -1;
    }
    return real(path, flags);
}

int __open_2(const char *path, int flags)
{
    return open_2_hooked("__open_2", path, flags);
}

int __open64_2(const char *path, int flags)
{
    return open_2_hooked("__open64_2", path, flags);
}
#endif

// field f of the lock argument; is64: a struct flock64 of fcntl64() (glibc, a daemon with -D_FILE_OFFSET_BITS=64)
#ifdef __GLIBC__
#define LOCK_FIELD(arg, is64, f) ((is64) ? ((struct flock64 *) (arg))->f : ((struct flock *) (arg))->f)
#else
#define LOCK_FIELD(arg, is64, f) ((void) (is64), ((struct flock *) (arg))->f)
#endif

static int fcntl_hooked(const char *name, int fd, int cmd, void *arg, int is64)
{
    int (*real)(int, int, ...) = (int (*)(int, int, ...)) dlsym(RTLD_NEXT, name);
    if (!real) {
	errno = ENOSYS;
	return -1;
    }
    int result = real(fd, cmd, arg);
    int e = errno;
    int lock = cmd == F_SETLK;
#ifdef F_SETLK64
    lock |= cmd == F_SETLK64;
#endif
#ifdef F_OFD_SETLK
    lock |= cmd == F_OFD_SETLK;
#endif
    // the byte of the last lock request that had to wait
    static pid_t busy;
    static off_t busy_start;
    char pid[32];
    snprintf(pid, sizeof(pid), "%d", (int) getpid());
    if (result == -1 && lock && (e == EAGAIN || e == EACCES) && getenv("TACTEST_SPAWND_HOOK")) {
	busy = getpid();
	busy_start = LOCK_FIELD(arg, is64, l_start);
	create(getenv("TACTEST_SPAWND_HOOK"), "lock-busy", pid, 1);
	if (take(getenv("TACTEST_SPAWND_HOOK"), "go-on-lock-busy"))
	    create(getenv("TACTEST_SPAWND_HOOK"), "go", "", 0);
    } else if (!result && lock && busy == getpid() && LOCK_FIELD(arg, is64, l_type) == F_WRLCK
	       && LOCK_FIELD(arg, is64, l_start) == busy_start && LOCK_FIELD(arg, is64, l_len) == 1) {
	busy = 0;
	create(getenv("TACTEST_SPAWND_HOOK"), "lock-after-busy", pid, 1);
    }
    errno = e;
    return result;
}

// the third argument as glibc reads it: an int or a pointer, or none
int fcntl(int fd, int cmd, ...)
{
    va_list ap;
    va_start(ap, cmd);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    return fcntl_hooked("fcntl", fd, cmd, arg, 0);
}

#ifdef __GLIBC__
// -D_FILE_OFFSET_BITS=64 makes fcntl() of the daemon a call of fcntl64()
int fcntl64(int fd, int cmd, ...)
{
    va_list ap;
    va_start(ap, cmd);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    return fcntl_hooked("fcntl64", fd, cmd, arg, 1);
}
#endif

// fd is a cache file "xx/<32 hex digits>" (not a temporary file)
static int cache_file(int fd)
{
    char fd_path[64], name[4096];
    snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fd);
    ssize_t l = readlink(fd_path, name, sizeof(name) - 1);
    if (l < 36)
	return 0;
    name[l] = 0;
    const char *slash = name + l - 33;
    return *slash == '/' && slash[-3] == '/' && strspn(slash + 1, "0123456789abcdef") == 32;
}

static int read_fails(int fd)
{
    if (getenv("TACTEST_SPAWND_HOOK") && cache_file(fd)
	&& (armed("fail-read-count", NULL, 0) || take(getenv("TACTEST_SPAWND_HOOK"), "fail-read-count-once"))) {
	errno = EIO;
	return 1;
    }
    return 0;
}

ssize_t read(int fd, void *buf, size_t len)
{
    static ssize_t (*real)(int, void *, size_t);
    if (!real)
	real = (ssize_t (*)(int, void *, size_t)) dlsym(RTLD_NEXT, "read");
    return read_fails(fd) ? -1 : real(fd, buf, len);
}

#ifdef __GLIBC__
// _FORTIFY_SOURCE makes read() of the daemon a call of __read_chk()
ssize_t __read_chk(int fd, void *buf, size_t len, size_t size)
{
    static ssize_t (*real)(int, void *, size_t, size_t);
    if (!real)
	real = (ssize_t (*)(int, void *, size_t, size_t)) dlsym(RTLD_NEXT, "__read_chk");
    return read_fails(fd) ? -1 : real(fd, buf, len, size);
}
#endif
