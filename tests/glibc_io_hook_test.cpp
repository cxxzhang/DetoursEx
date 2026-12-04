#if !defined(__APPLE__)
#include <features.h>
#endif
#if !defined(__GLIBC__) && !defined(__APPLE__)
int main() { return 77; }
#else
#include <detours.h>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <unistd.h>

struct Hook {
    const char *name;
    PVOID original, entry, first, second;
    unsigned hits[2];
};

using PromotedMode = decltype(+mode_t{});

#define HOOK(name, params, args) namespace api_##name { \
    static decltype(&::name) volatile call = &::name; \
    extern Hook hook; \
    template<unsigned Round> static auto intercept params -> decltype(::name args) { \
        ++hook.hits[Round]; \
        return reinterpret_cast<decltype(&::name)>(hook.original) args; \
    } \
    Hook hook = {#name, reinterpret_cast<PVOID>(call), reinterpret_cast<PVOID>(call), \
        reinterpret_cast<PVOID>(intercept<0>), reinterpret_cast<PVOID>(intercept<1>), {}}; }

HOOK(creat, (const char *path, mode_t mode), (path, mode))
static bool needsMode(int flags)
{
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) return true;
#endif
    return (flags & O_CREAT) != 0;
}
#define OPEN_HOOK(name, params, last, ...) namespace api_##name { \
    static decltype(&::name) volatile call = &::name; \
    extern Hook hook; \
    template<unsigned Round> static int intercept params { \
        ++hook.hits[Round]; \
        auto original = reinterpret_cast<decltype(&::name)>(hook.original); \
        if (!needsMode(last)) return original(__VA_ARGS__, last); \
        va_list args; va_start(args, last); mode_t mode = va_arg(args, PromotedMode); va_end(args); \
        return original(__VA_ARGS__, last, mode); \
    } \
    Hook hook = {#name, reinterpret_cast<PVOID>(call), reinterpret_cast<PVOID>(call), \
        reinterpret_cast<PVOID>(intercept<0>), reinterpret_cast<PVOID>(intercept<1>), {}}; }
OPEN_HOOK(open, (const char *path, int flags, ...), flags, path)
OPEN_HOOK(openat, (int dir, const char *path, int flags, ...), flags, dir, path)
HOOK(close, (int fd), (fd))
HOOK(read, (int fd, void *buf, size_t size), (fd, buf, size))
HOOK(write, (int fd, const void *buf, size_t size), (fd, buf, size))
HOOK(lseek, (int fd, off_t offset, int whence), (fd, offset, whence))
HOOK(fsync, (int fd), (fd))
HOOK(ftruncate, (int fd, off_t size), (fd, size))
HOOK(dup, (int fd), (fd))
HOOK(dup2, (int fd, int dest), (fd, dest))
HOOK(pread, (int fd, void *buf, size_t size, off_t offset), (fd, buf, size, offset))
HOOK(pwrite, (int fd, const void *buf, size_t size, off_t offset), (fd, buf, size, offset))
HOOK(readv, (int fd, const iovec *vec, int count), (fd, vec, count))
HOOK(writev, (int fd, const iovec *vec, int count), (fd, vec, count))
HOOK(access, (const char *path, int mode), (path, mode))
HOOK(chmod, (const char *path, mode_t mode), (path, mode))
HOOK(link, (const char *from, const char *to), (from, to))
HOOK(symlink, (const char *from, const char *to), (from, to))
HOOK(readlink, (const char *path, char *buf, size_t size), (path, buf, size))
HOOK(mkdir, (const char *path, mode_t mode), (path, mode))
HOOK(rmdir, (const char *path), (path))
HOOK(opendir, (const char *path), (path))
#ifdef __APPLE__
HOOK(readdir, (DIR *dir), (dir))
namespace api_readdir64 = api_readdir;
#else
HOOK(readdir64, (DIR *dir), (dir))
#endif
HOOK(closedir, (DIR *dir), (dir))
HOOK(rename, (const char *from, const char *to), (from, to))
HOOK(unlink, (const char *path), (path))
HOOK(fopen, (const char *path, const char *mode), (path, mode))
HOOK(fclose, (FILE *file), (file))
HOOK(fread, (void *buf, size_t size, size_t count, FILE *file), (buf, size, count, file))
HOOK(fwrite, (const void *buf, size_t size, size_t count, FILE *file), (buf, size, count, file))
HOOK(socket, (int domain, int type, int protocol), (domain, type, protocol))
HOOK(socketpair, (int domain, int type, int protocol, int *pair), (domain, type, protocol, pair))
HOOK(bind, (int fd, const sockaddr *addr, socklen_t size), (fd, addr, size))
HOOK(listen, (int fd, int backlog), (fd, backlog))
HOOK(connect, (int fd, const sockaddr *addr, socklen_t size), (fd, addr, size))
HOOK(accept, (int fd, sockaddr *addr, socklen_t *size), (fd, addr, size))
HOOK(getsockname, (int fd, sockaddr *addr, socklen_t *size), (fd, addr, size))
HOOK(getpeername, (int fd, sockaddr *addr, socklen_t *size), (fd, addr, size))
HOOK(send, (int fd, const void *buf, size_t size, int flags), (fd, buf, size, flags))
HOOK(recv, (int fd, void *buf, size_t size, int flags), (fd, buf, size, flags))
HOOK(sendto, (int fd, const void *buf, size_t size, int flags, const sockaddr *addr, socklen_t len), (fd, buf, size, flags, addr, len))
HOOK(recvfrom, (int fd, void *buf, size_t size, int flags, sockaddr *addr, socklen_t *len), (fd, buf, size, flags, addr, len))
HOOK(shutdown, (int fd, int how), (fd, how))
HOOK(getsockopt, (int fd, int level, int opt, void *value, socklen_t *size), (fd, level, opt, value, size))
HOOK(setsockopt, (int fd, int level, int opt, const void *value, socklen_t size), (fd, level, opt, value, size))
HOOK(sendmsg, (int fd, const msghdr *msg, int flags), (fd, msg, flags))
HOOK(recvmsg, (int fd, msghdr *msg, int flags), (fd, msg, flags))
HOOK(poll, (pollfd *fds, nfds_t count, int timeout), (fds, count, timeout))

#define ENTRY(name) &api_##name::hook
static Hook *const hooks[] = {
    ENTRY(open), ENTRY(openat), ENTRY(creat), ENTRY(close), ENTRY(read), ENTRY(write), ENTRY(lseek), ENTRY(fsync), ENTRY(ftruncate),
    ENTRY(dup), ENTRY(rename), ENTRY(unlink), ENTRY(fopen), ENTRY(fclose), ENTRY(fread), ENTRY(fwrite),
    ENTRY(socket), ENTRY(socketpair), ENTRY(bind), ENTRY(listen), ENTRY(connect), ENTRY(accept),
    ENTRY(getsockname), ENTRY(getpeername), ENTRY(send), ENTRY(recv), ENTRY(sendto), ENTRY(recvfrom), ENTRY(shutdown),
    ENTRY(dup2), ENTRY(pread), ENTRY(pwrite), ENTRY(readv), ENTRY(writev), ENTRY(access), ENTRY(chmod),
    ENTRY(link), ENTRY(symlink), ENTRY(readlink), ENTRY(mkdir), ENTRY(rmdir), ENTRY(opendir), ENTRY(readdir64),
    ENTRY(closedir), ENTRY(getsockopt), ENTRY(setsockopt), ENTRY(sendmsg), ENTRY(recvmsg), ENTRY(poll)
};

#define CALL(name) api_##name::call
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "%s failed (errno=%d)\n", #expr, errno); return false; } } while (0)
static bool exercise(const char *file, const char *other)
{
    char byte = 0;
    int created = CALL(openat)(AT_FDCWD, file, O_CREAT | O_EXCL | O_RDWR, static_cast<mode_t>(0600));
    CHECK(created >= 0 && CALL(pwrite)(created, "P", 1, 0) == 1);
    CHECK(CALL(pread)(created, &byte, 1, 0) == 1 && byte == 'P');
    iovec vec{&byte, 1};
    CHECK(CALL(writev)(created, &vec, 1) == 1 && CALL(lseek)(created, 0, SEEK_SET) == 0);
    byte = 0;
    CHECK(CALL(readv)(created, &vec, 1) == 1 && byte == 'P' && CALL(close)(created) == 0);
    CHECK(CALL(chmod)(file, 0600) == 0 && CALL(access)(file, R_OK) == 0);
    CHECK(CALL(link)(file, other) == 0 && CALL(unlink)(other) == 0);
    char dest[64]{};
    CHECK(CALL(symlink)(file, other) == 0 && CALL(readlink)(other, dest, sizeof(dest)) == ssize_t(std::strlen(file)));
    CHECK(std::strcmp(file, dest) == 0 && CALL(unlink)(other) == 0);
    CHECK(CALL(mkdir)(other, 0700) == 0);
    DIR *dir = CALL(opendir)(other);
    CHECK(dir && CALL(readdir64)(dir) && CALL(closedir)(dir) == 0 && CALL(rmdir)(other) == 0);
    int opened = CALL(open)(file, O_RDONLY);
    CHECK(opened >= 0 && CALL(close)(opened) == 0);
    int fd = CALL(creat)(file, 0600);
    CHECK(fd >= 0);
    CHECK(CALL(write)(fd, "F", 1) == 1);
    CHECK(CALL(ftruncate)(fd, 1) == 0 && CALL(fsync)(fd) == 0);
    int copy = CALL(dup)(fd);
    CHECK(copy >= 0 && CALL(dup2)(fd, copy) == copy && CALL(close)(copy) == 0 && CALL(close)(fd) == 0);
    CHECK(CALL(rename)(file, other) == 0);
    FILE *stream = CALL(fopen)(other, "r+");
    CHECK(stream && CALL(fread)(&byte, 1, 1, stream) == 1 && byte == 'F');
    CHECK(std::fseek(stream, 0, SEEK_SET) == 0 && CALL(fwrite)("G", 1, 1, stream) == 1);
    CHECK(std::fflush(stream) == 0);
    fd = fileno(stream);
    CHECK(CALL(lseek)(fd, 0, SEEK_SET) == 0 && CALL(read)(fd, &byte, 1) == 1 && byte == 'G');
    CHECK(CALL(fclose)(stream) == 0 && CALL(unlink)(other) == 0);
    errno = 0;
    CHECK(CALL(unlink)(other) == -1 && errno == ENOENT);

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::snprintf(address.sun_path, sizeof(address.sun_path), "%s", file);
    auto addr = reinterpret_cast<sockaddr *>(&address);
    int server = CALL(socket)(AF_UNIX, SOCK_STREAM, 0);
    int client = CALL(socket)(AF_UNIX, SOCK_STREAM, 0);
    CHECK(server >= 0 && client >= 0 && CALL(bind)(server, addr, sizeof(address)) == 0);
    CHECK(CALL(listen)(server, 1) == 0 && CALL(connect)(client, addr, sizeof(address)) == 0);
    int peer = CALL(accept)(server, nullptr, nullptr);
    socklen_t size = sizeof(address);
    CHECK(peer >= 0 && CALL(getsockname)(server, addr, &size) == 0);
    size = sizeof(address);
    CHECK(CALL(getpeername)(client, addr, &size) == 0);
    CHECK(CALL(send)(client, "S", 1, 0) == 1 && CALL(recv)(peer, &byte, 1, MSG_DONTWAIT) == 1 && byte == 'S');
    CHECK(CALL(shutdown)(client, SHUT_WR) == 0 && CALL(recv)(peer, &byte, 1, MSG_DONTWAIT) == 0);
    CHECK(CALL(close)(peer) == 0 && CALL(close)(client) == 0 && CALL(close)(server) == 0 && CALL(unlink)(file) == 0);
    int pair[2];
    CHECK(CALL(socketpair)(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    int value = 8192;
    CHECK(CALL(setsockopt)(pair[0], SOL_SOCKET, SO_SNDBUF, &value, sizeof(value)) == 0);
    size = sizeof(value);
    CHECK(CALL(getsockopt)(pair[0], SOL_SOCKET, SO_TYPE, &value, &size) == 0 && value == SOCK_DGRAM);
    msghdr msg{};
    msg.msg_iov = &vec;
    msg.msg_iovlen = 1;
    byte = 'M';
    CHECK(CALL(sendmsg)(pair[0], &msg, 0) == 1);
    pollfd event{pair[1], POLLIN, 0};
    CHECK(CALL(poll)(&event, 1, 0) == 1 && (event.revents & POLLIN));
    byte = 0;
    CHECK(CALL(recvmsg)(pair[1], &msg, MSG_DONTWAIT) == 1 && byte == 'M');
    CHECK(CALL(sendto)(pair[0], "D", 1, 0, nullptr, 0) == 1);
    CHECK(CALL(recvfrom)(pair[1], &byte, 1, MSG_DONTWAIT, nullptr, nullptr) == 1 && byte == 'D');
    return CALL(close)(pair[0]) == 0 && CALL(close)(pair[1]) == 0;
}

static Hook *only;

static bool change(bool attach, unsigned round)
{
    CHECK(DetourTransactionBegin() == NO_ERROR);
    LONG result = DetourUpdateThread(GetCurrentThread());
    for (auto hook : hooks) {
        if (only && hook != only) continue;
        if (result != NO_ERROR) break;
        PVOID callback = round == 0 ? hook->first : hook->second;
        result = attach ? DetourAttach(&hook->original, callback) : DetourDetach(&hook->original, callback);
        if (result != NO_ERROR) std::fprintf(stderr, "%s %s: %ld\n", attach ? "attach" : "detach", hook->name, long(result));
    }
    if (result != NO_ERROR) { DetourTransactionAbort(); return false; }
    PVOID *failed = nullptr;
    result = DetourTransactionCommitEx(&failed);
    if (result != NO_ERROR) {
        for (auto hook : hooks) if (failed == &hook->original) std::fprintf(stderr, "%s: ", hook->name);
        std::fprintf(stderr, "%s round %u commit: %ld\n", attach ? "attach" : "detach", round + 1, long(result));
        return false;
    }
    return true;
}

static bool phase(const char *file, const char *other, int active)
{
    for (auto hook : hooks) hook->hits[0] = hook->hits[1] = 0;
    CHECK(exercise(file, other));
    for (auto hook : hooks) {
        int expected = only && hook != only ? -1 : active;
        if ((hook->hits[0] != 0) != (expected == 0) || (hook->hits[1] != 0) != (expected == 1) ||
            (active < 0 && hook->entry != hook->original)) {
            std::fprintf(stderr, "%s: phase=%d hits=%u/%u\n", hook->name, active, hook->hits[0], hook->hits[1]);
            return false;
        }
    }
    return true;
}

int main(int argc, char **argv)
{
    if (argc == 2 && std::strcmp(argv[1], "--list") == 0) {
        for (auto hook : hooks) std::puts(hook->name);
        return 0;
    }
    if (argc == 2) for (auto hook : hooks) if (std::strcmp(argv[1], hook->name) == 0) only = hook;
    if (argc != 1 && (argc != 2 || !only)) return 2;
    char dir[] = "/tmp/detours-io-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    char file[64], other[64];
    std::snprintf(file, sizeof(file), "%s/file", dir);
    std::snprintf(other, sizeof(other), "%s/other", dir);
    bool ok = phase(file, other, -1);
    for (int round = 0; ok && round < 2; ++round) {
        ok = change(true, round);
        if (ok) {
            ok = phase(file, other, round);
            ok = change(false, round) && ok;
        }
    }
    ok = ok && phase(file, other, -1);
    unlink(file);
    unlink(other);
    rmdir(other);
    return rmdir(dir) == 0 && ok ? 0 : 1;
}
#endif
