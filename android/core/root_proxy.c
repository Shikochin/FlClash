#define _GNU_SOURCE
#include <errno.h>
#include <dlfcn.h>
#include <grp.h>
#include <limits.h>
#include <ctype.h>
#include <sys/prctl.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <sys/time.h>

struct flow {
    uint8_t version, protocol;
    uint16_t source_port, target_port;
    uint8_t source[16], target[16];
};
_Static_assert(sizeof(struct flow) == 38, "unexpected flow padding");

static int lookup(const struct flow *flow) {
    if (flow->version != 4 && flow->version != 6) return -1;
    if (flow->protocol != IPPROTO_TCP && flow->protocol != IPPROTO_UDP) return -1;
    struct {
        struct nlmsghdr header;
        struct inet_diag_req_v2 request;
    } query = {0};
    query.header.nlmsg_len = sizeof(query);
    query.header.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    query.header.nlmsg_flags = NLM_F_REQUEST;
    query.request.sdiag_family = flow->version == 4 ? AF_INET : AF_INET6;
    query.request.sdiag_protocol = flow->protocol;
    query.request.idiag_states = ~0u;
    struct inet_diag_sockid *id = &query.request.id;
    id->idiag_sport = flow->source_port;
    id->idiag_dport = flow->target_port;
    memcpy(id->idiag_src, flow->source, 16);
    memcpy(id->idiag_dst, flow->target, 16);
    id->idiag_cookie[0] = id->idiag_cookie[1] = INET_DIAG_NOCOOKIE;

    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) return -1;
    struct timeval timeout = {.tv_usec = 50000};
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    struct {
        struct nlmsghdr header;
        struct inet_diag_msg msg;
    } reply;
    int uid = -1;
    if (!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) &&
        sendto(fd, &query, sizeof(query), 0, (struct sockaddr *)&kernel, sizeof(kernel)) == sizeof(query) &&
        recv(fd, &reply, sizeof(reply), 0) == sizeof(reply) &&
        reply.header.nlmsg_type == SOCK_DIAG_BY_FAMILY) {
        uid = reply.msg.idiag_uid;
    }
    close(fd);
    return uid;
}

static void serve_owner(int sock) {
    struct flow flow;
    while (recv(sock, &flow, sizeof(flow), MSG_WAITALL) == sizeof(flow)) {
        uint32_t uid = htonl(lookup(&flow));
        if (send(sock, &uid, sizeof(uid), MSG_NOSIGNAL) != sizeof(uid)) break;
    }
}

static int fail(const char *message) {
    perror(message);
    return 1;
}

// xt_bpf invokes this socket filter in OUTPUT, where the originating socket
// is still available. No process-name, package or profile text is executable.
static int pin_filter(const char *path, char *ranges) {
    char *copy = strdup(ranges);
    if (!copy) return 1;
    char *cursor = copy, *range;
    unsigned entries = 0;
    while ((range = strsep(&cursor, ","))) {
        unsigned lo, hi;
        char extra;
        if (sscanf(range, "%u-%u%c", &lo, &hi, &extra) != 2 ||
            lo > hi || hi > INT32_MAX || hi / 64 - lo / 64 + 1 > 100000 - entries) {
            free(copy);
            return 1;
        }
        entries += hi / 64 - lo / 64 + 1;
    }
    free(copy);
    union bpf_attr create = {
        .map_type = BPF_MAP_TYPE_HASH, .key_size = sizeof(uint32_t),
        .value_size = sizeof(uint64_t), .max_entries = entries,
    };
    int map = syscall(__NR_bpf, BPF_MAP_CREATE, &create, sizeof(create));
    if (map < 0) return fail("BPF_MAP_CREATE");
    while ((range = strsep(&ranges, ","))) {
        unsigned lo, hi;
        sscanf(range, "%u-%u", &lo, &hi);
        for (uint32_t key = lo / 64; key <= hi / 64; key++) {
            uint64_t bits = 0;
            union bpf_attr item = {
                .map_fd = map, .key = (uintptr_t)&key, .value = (uintptr_t)&bits,
            };
            if (syscall(__NR_bpf, BPF_MAP_LOOKUP_ELEM, &item, sizeof(item)) < 0 && errno != ENOENT)
                goto map_error;
            unsigned first = key == lo / 64 ? lo % 64 : 0;
            unsigned last = key == hi / 64 ? hi % 64 : 63;
            bits |= (UINT64_MAX << first) & (UINT64_MAX >> (63 - last));
            if (syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &item, sizeof(item)) < 0)
                goto map_error;
        }
    }
    // R6 preserves the bit index across lookup. The stack key is uid / 64.
    struct bpf_insn code[] = {
        {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_socket_uid},
        {BPF_ALU64 | BPF_MOV | BPF_X, 6, 0, 0, 0},
        {BPF_ALU64 | BPF_AND | BPF_K, 6, 0, 0, 63},
        {BPF_ALU64 | BPF_RSH | BPF_K, 0, 0, 0, 6},
        {BPF_STX | BPF_MEM | BPF_W, 10, 0, -4, 0},
        {BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0},
        {BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4},
        {BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map},
        {0},
        {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem},
        {BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3, 0},
        {BPF_LDX | BPF_MEM | BPF_DW, 0, 0, 0, 0},
        {BPF_ALU64 | BPF_RSH | BPF_X, 0, 6, 0, 0},
        {BPF_ALU64 | BPF_AND | BPF_K, 0, 0, 0, 1},
        {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
    };
    union bpf_attr load = {
        .prog_type = BPF_PROG_TYPE_SOCKET_FILTER, .insns = (uintptr_t)code,
        .insn_cnt = sizeof(code) / sizeof(code[0]), .license = (uintptr_t)"GPL", .prog_name = "flclash_uids",
    };
    int fd = syscall(__NR_bpf, BPF_PROG_LOAD, &load, sizeof(load));
    close(map);
    if (fd < 0) return fail("BPF_PROG_LOAD");
    union bpf_attr pin = {.pathname = (uintptr_t)path, .bpf_fd = fd};
    int rc = syscall(__NR_bpf, BPF_OBJ_PIN, &pin, sizeof(pin));
    close(fd);
    return rc == 0 ? 0 : fail("BPF_OBJ_PIN");

map_error:
    close(map);
    return fail("BPF UID map");
}

struct request {
    uint16_t port;
    uint8_t address[16];
    uint8_t scope[4];
};
_Static_assert(sizeof(struct request) == 22, "unexpected request padding");

static int enable(int fd, int level, int option) {
    const int yes = 1;
    return setsockopt(fd, level, option, &yes, sizeof(yes));
}

// Only accept unbound TCP/UDP sockets owned by the authenticated app.
// Port zero prepares a listener. A nonzero port binds a UDP reply socket.
static int prepare(int fd, const struct request *req, uid_t owner) {
    struct stat st;
    struct sockaddr_storage addr;
    socklen_t size = sizeof(addr);
    if (fstat(fd, &st) || !S_ISSOCK(st.st_mode) ||
        st.st_uid != owner) return EACCES;
    if (getsockname(fd, (struct sockaddr *)&addr, &size)) return errno;
    int protocol;
    socklen_t len = sizeof(protocol);
    if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &len)) return errno;
    if (protocol != IPPROTO_UDP && (protocol != IPPROTO_TCP || req->port)) return EINVAL;
    if (addr.ss_family == AF_INET) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&addr;
        if (v4->sin_port || v4->sin_addr.s_addr) return EINVAL;
        if (enable(fd, IPPROTO_IP, IP_TRANSPARENT)) return errno;
        if (protocol == IPPROTO_UDP && !req->port && enable(fd, IPPROTO_IP, IP_RECVORIGDSTADDR)) return errno;
        v4->sin_port = req->port;
        memcpy(&v4->sin_addr, req->address, 4);
        if (req->port && (!v4->sin_addr.s_addr || req->address[0] == 127 || req->address[0] >= 224)) return EINVAL;
    } else if (addr.ss_family == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&addr;
        if (v6->sin6_port || !IN6_IS_ADDR_UNSPECIFIED(&v6->sin6_addr)) return EINVAL;
        if (enable(fd, IPPROTO_IPV6, IPV6_TRANSPARENT)) return errno;
        if (protocol == IPPROTO_UDP && !req->port && enable(fd, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR)) return errno;
        v6->sin6_port = req->port;
        memcpy(&v6->sin6_scope_id, req->scope, 4);
        memcpy(&v6->sin6_addr, req->address, 16);
        if (req->port && (IN6_IS_ADDR_UNSPECIFIED(&v6->sin6_addr) || IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr)
            || IN6_IS_ADDR_MULTICAST(&v6->sin6_addr) || IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr))) return EINVAL;
    } else return EAFNOSUPPORT;
    if (req->port && bind(fd, (struct sockaddr *)&addr, size)) return errno;
    return 0;
}

static void serve_broker(int sock, uid_t owner) {
    for (;;) {
        struct request request;
        struct iovec io = {.iov_base = &request, .iov_len = sizeof(request)};
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
        struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1,
                             .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
        if (recvmsg(sock, &msg, MSG_CMSG_CLOEXEC) != sizeof(request) ||
            msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) return;
        struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
        if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
            header->cmsg_len != CMSG_LEN(sizeof(int))) return;
        int fd;
        memcpy(&fd, CMSG_DATA(header), sizeof(fd));
        uint8_t error = prepare(fd, &request, owner);
        close(fd);
        if (send(sock, &error, 1, MSG_NOSIGNAL) != 1) return;
    }
}

// The policy exempts the app UID and clears inherited TCP marks for this UID.
static int drop_to_app(uid_t uid) {
    if (uid % 100000 < 10000 || uid % 100000 >= 99000) return 1;
    gid_t groups[] = {3003}; // AID_INET
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) || setgroups(1, groups) ||
        setresgid(uid, uid, uid) || setresuid(uid, uid, uid) ||
        getuid() != uid || geteuid() != uid) return fail("drop privileges");
    return 0;
}

static int worker(int sock, uid_t uid) {
    if (drop_to_app(uid)) return 1;
    prctl(PR_SET_NAME, "concord-worker", 0, 0, 0);
    char path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path)-1);
    if (n <= 0 || n >= sizeof(path)-1) return 1;
    path[n] = 0;
    char *name = strrchr(path, '/');
    if (!name || (name - path) + sizeof("/libconcord.so") > sizeof(path)) return 1;
    strcpy(name, "/libconcord.so");
    void *core = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!core) return fail("load Concord");
    int (*run)(int) = dlsym(core, "concord_worker");
    if (!run) return fail("worker entry");
    if (write(STDOUT_FILENO, "W", 1) != 1) return 1;
    return run(sock);
}

static void scrub_arguments(int argc, char **argv, const char *name) {
    if (argc <= 0 || argv == NULL || argv[0] == NULL) return;
    size_t visible = strlen(argv[0]);
    if (visible > strlen(name)) visible = strlen(name);
    for (int i = 0; i < argc; i++) {
        if (argv[i] != NULL) memset(argv[i], 0, strlen(argv[i]));
    }
    memcpy(argv[0], name, visible);
}

static int set_filesystem_ids(uid_t uid) {
    syscall(__NR_setfsgid, uid);
    if ((gid_t)syscall(__NR_setfsgid, (gid_t)-1) != uid) return -1;
    syscall(__NR_setfsuid, uid);
    if ((uid_t)syscall(__NR_setfsuid, (uid_t)-1) != uid) return -1;
    return 0;
}

// Keep the daemon out of App UID sweeps while its files and sockets stay owned by the App.
static int elevate_daemon(uid_t uid) {
    if (uid % 100000 < 10000 || uid % 100000 >= 99000) return 1;
    gid_t groups[] = {3003}; // AID_INET
    if (setgroups(1, groups) || set_filesystem_ids(uid)) return fail("daemon ids");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0)) return fail("daemon privileges");
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct caps[2] = {{0}};
    if (syscall(__NR_capset, &header, caps) < 0) return fail("daemon capabilities");
    if (getuid() != 0 || geteuid() != 0) return fail("daemon identity");
    return 0;
}

static int write_cgroup_pid(const char *dir) {
    char path[PATH_MAX];
    int length = snprintf(path, sizeof(path), "%s/cgroup.procs", dir);
    if (length <= 0 || (size_t)length >= sizeof(path)) return -1;
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char pid[32];
    int size = snprintf(pid, sizeof(pid), "%d\n", getpid());
    ssize_t written = size > 0 ? write(fd, pid, (size_t)size) : -1;
    int saved = errno;
    close(fd);
    errno = saved;
    return written == size ? 0 : -1;
}

static void leave_app_cgroup(void) {
    if (write_cgroup_pid("/sys/fs/cgroup") == 0) return;
    const char *path = "/sys/fs/cgroup/concord-daemon";
    if (mkdir(path, 0755) == 0 || errno == EEXIST) write_cgroup_pid(path);
}

static int run_daemon(const char *raw_name, const char *owner_arg, int argc, char **argv) {
    char *end;
    errno = 0;
    unsigned long parsed = strtoul(owner_arg, &end, 10);
    if (errno || parsed > UINT_MAX || *owner_arg == 0 || *end != 0 || parsed % 100000 < 10000 ||
        parsed % 100000 >= 99000 || strlen(raw_name) == 0 ||
        strlen(raw_name) >= sizeof(((struct sockaddr_un *)0)->sun_path) - 1) return 1;
    uid_t owner = (uid_t)parsed;
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t len = strlen(raw_name);
    char name[sizeof(addr.sun_path) - 1];
    memcpy(name, raw_name, len + 1);
    scrub_arguments(argc, argv, "concord-daemon");
    memcpy(addr.sun_path + 1, name, len);
    int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0) return fail("daemon socket");
    if (bind(sock, (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + 1 + len)) {
        int code = errno == EADDRINUSE ? 0 : 1;
        if (code) perror("daemon bind");
        close(sock);
        return code;
    }
    if (listen(sock, 4)) return fail("daemon listen");
    int ready[2];
    if (pipe2(ready, O_CLOEXEC)) return fail("daemon pipe");
    pid_t first = fork();
    if (first < 0) return fail("daemon fork");
    if (first > 0) {
        close(ready[1]);
        close(sock);
        char status = 0;
        ssize_t count = read(ready[0], &status, 1);
        close(ready[0]);
        return count == 1 && status == 1 ? 0 : 1;
    }
    close(ready[0]);
    if (setsid() < 0) _exit(1);
    pid_t second = fork();
    if (second < 0) _exit(1);
    if (second > 0) {
        char status = 1;
        ssize_t ignored = write(ready[1], &status, 1);
        (void)ignored;
        close(ready[1]);
        _exit(0);
    }
    close(ready[1]);
    int nullfd = open("/dev/null", O_RDWR);
    if (nullfd >= 0) {
        dup2(nullfd, STDIN_FILENO);
        dup2(nullfd, STDOUT_FILENO);
        dup2(nullfd, STDERR_FILENO);
        if (nullfd > STDERR_FILENO) close(nullfd);
    }
    leave_app_cgroup();
    // SO_PEERCRED records the listener credentials at listen(). Keep App filesystem ownership.
    if (elevate_daemon(owner)) _exit(1);
    prctl(PR_SET_NAME, "concord-daemon", 0, 0, 0);
    char path[PATH_MAX];
    ssize_t count = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (count <= 0 || count >= (ssize_t)sizeof(path) - 1) _exit(1);
    path[count] = 0;
    char *slash = strrchr(path, '/');
    if (!slash || (slash - path) + (ssize_t)sizeof("/libconcord.so") > (ssize_t)sizeof(path)) _exit(1);
    strcpy(slash, "/libconcord.so");
    void *core = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!core) _exit(1);
    int (*run)(int, uid_t) = dlsym(core, "concord_daemon");
    if (!run) _exit(1);
    return run(sock, owner);
}

static ssize_t current_context(char *context, size_t size) {
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, context, size - 1);
    close(fd);
    if (n <= 0 || n == (ssize_t)size - 1) return -1;
    while (n > 0 && (context[n - 1] == '\0' || isspace((unsigned char)context[n - 1]))) n--;
    context[n] = '\0';
    return n;
}

static int print_selinux_type(void) {
    char context[256] = {0};
    if (current_context(context, sizeof(context)) <= 0) return 1;
    if (strncmp(context, "u:r:", 4) != 0) return 1;
    char *type = context + 4;
    char *end = strchr(type, ':');
    if (!end || end == type || end[1] == '\0') return 1;
    for (char *p = type; p < end; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_') return 1;
    }
    *end = '\0';
    return printf("%s\n", type) < 0;
}

// netd must be able to re-commit every xt_bpf rule when a network changes.
static int netd_can_run_filter(void) {
    char context[256] = {0};
    if (current_context(context, sizeof(context)) <= 0) return 0;
    void *lib = dlopen("libselinux.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) return 0;
    int (*check)(const char *, const char *, const char *, const char *, void *) =
        dlsym(lib, "selinux_check_access");
    return check && check("u:r:netd:s0", context, "bpf", "prog_run", NULL) == 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && getuid() == 0 && !strcmp(argv[1], "--netd-bpf"))
        return netd_can_run_filter() ? 0 : 1;
    if (argc == 2 && getuid() == 0 && !strcmp(argv[1], "--selinux-type"))
        return print_selinux_type();
    if (argc == 4 && getuid() == 0 && !strcmp(argv[1], "--pin"))
        return pin_filter(argv[2], argv[3]);
    if (argc == 4 && getuid() == 0 && !strcmp(argv[1], "--daemon"))
        return run_daemon(argv[2], argv[3], argc, argv);
    int standalone = argc == 4 && !strcmp(argv[1], "--worker");
    const char *socket_arg = standalone ? argv[2] : (argc == 3 ? argv[1] : NULL);
    const char *owner_arg = standalone ? argv[3] : (argc == 3 ? argv[2] : NULL);
    if (socket_arg == NULL || owner_arg == NULL || getuid() != 0 ||
        strlen(socket_arg) >= sizeof(((struct sockaddr_un *)0)->sun_path) - 1) return 1;
    char *owner_end;
    errno = 0;
    unsigned long expected = strtoul(owner_arg, &owner_end, 10);
    if (errno || *owner_arg == 0 || *owner_end != 0 || expected > UINT_MAX) return 1;
    char socket_name[sizeof(((struct sockaddr_un *)0)->sun_path) - 1];
    memcpy(socket_name, socket_arg, strlen(socket_arg) + 1);
    scrub_arguments(argc, argv, standalone ? "concord-worker" : "concord-broker");
    prctl(PR_SET_NAME, standalone ? "concord-worker" : "concord-broker", 0, 0, 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t len = strlen(socket_name);
    memcpy(addr.sun_path + 1, socket_name, len);
    int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0 || connect(sock, (struct sockaddr *)&addr,
                           offsetof(struct sockaddr_un, sun_path) + 1 + len)) return fail("connect");
    struct ucred peer;
    socklen_t size = sizeof(peer);
    if (getsockopt(sock, SOL_SOCKET, SO_PEERCRED, &peer, &size) ||
        peer.uid != (uid_t)expected) return 1;

    if (standalone) return worker(sock, peer.uid);
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return fail("socketpair");
    int fd = pair[0];
    char tag = 'P';
    struct iovec io = {.iov_base = &tag, .iov_len = 1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1,
                         .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(fd));
    memcpy(CMSG_DATA(header), &fd, sizeof(fd));
    if (sendmsg(sock, &msg, MSG_NOSIGNAL) != 1) return fail("send broker");
    close(fd);
    pid_t pid = fork();
    if (pid < 0) return fail("fork");
    if (pid == 0) {
        close(STDOUT_FILENO);
        close(STDERR_FILENO);
        signal(SIGCHLD, SIG_IGN);
        pid_t child = fork();
        if (child == 0) {
            close(sock);
            serve_broker(pair[1], peer.uid);
            // stdin is the policy FIFO. Losing the last broker client (including
            // a core crash) must release the routes even without a UI process.
            struct stat st;
            if (!fstat(STDIN_FILENO, &st) && S_ISFIFO(st.st_mode)) {
                ssize_t ignored = write(STDIN_FILENO, "stop\n", 5);
                (void)ignored;
            }
        } else {
            close(STDIN_FILENO);
            close(pair[1]);
            serve_owner(sock);
        }
        _exit(0);
    }
    return 0;
}
