// SPDX-License-Identifier: MIT
/*
 * Minimal /init for the QEMU boot test of the Quest 3S kernel
 * (5.10.252-ge3ce31dc3774, Build 4183210031400610).
 *
 * The kernel image has no usable console driver (no PL011, no 8250),
 * so this init:
 *   - mounts proc, sysfs, tmpfs /dev and tracefs
 *   - puts every log line into /dev/kmsg ("QEMU_LOG ..." records)
 *   - runs /exploit with stdout/stderr forwarded into /dev/kmsg
 *   - powers the guest off at the end (QEMU runs with -no-shutdown, so the
 *     host dumps guest RAM with QMP pmemsave and reads the kernel ring buffer)
 *
 * The same binary is placed at /system/bin/sh.  When argv[0] is "sh" it
 * acts as the root-shell stub used by kn_exec() after the exploit wins.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sched.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/reboot.h>

extern char **environ;

static int kmsg_fd = -1;
static int out_fd = -1;

static void klog_line(const char *line, size_t len)
{
    char buf[800];
    int n;

    if (out_fd < 0 && kmsg_fd < 0)
        return;
    while (len > 700) {
        if (out_fd >= 0)
            (void)!write(out_fd, "QEMU_LOG ", 9);
        if (kmsg_fd >= 0) {
            n = snprintf(buf, sizeof(buf), "<6>QEMU_LOG %.*s\n", 700, line);
            if (n > 0)
                (void)!write(kmsg_fd, buf, (size_t)n);
        }
        if (out_fd >= 0) {
            (void)!write(out_fd, line, 700);
            (void)!write(out_fd, "\n", 1);
        }
        line += 700;
        len -= 700;
    }
    if (out_fd >= 0) {
        (void)!write(out_fd, "QEMU_LOG ", 9);
        (void)!write(out_fd, line, len);
        (void)!write(out_fd, "\n", 1);
    }
    if (kmsg_fd >= 0) {
        n = snprintf(buf, sizeof(buf), "<6>QEMU_LOG %.*s\n", (int)len, line);
        if (n > 0)
            (void)!write(kmsg_fd, buf, (size_t)n);
    }
}

static void klog(const char *fmt, ...)
{
    char buf[760];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if (n > (int)sizeof(buf) - 1)
        n = (int)sizeof(buf) - 1;
    klog_line(buf, (size_t)n);
}

static void forward_fd(int fd)
{
    char chunk[4096];
    char line[768];
    size_t have = 0;
    ssize_t n;

    for (;;) {
        n = read(fd, chunk, sizeof(chunk));
        if (n <= 0)
            break;
        for (ssize_t i = 0; i < n; i++) {
            char c = chunk[i];

            if (c == '\r')
                continue;
            if (c == '\n') {
                klog_line(line, have);
                have = 0;
            } else if (have < sizeof(line) - 1) {
                line[have++] = c;
            } else {
                klog_line(line, have);
                have = 0;
                line[have++] = c;
            }
        }
    }
    if (have)
        klog_line(line, have);
}

static int run_forward(const char *path, char *const argv[], char *const envp[])
{
    int p[2];
    pid_t pid;
    int st = 0;

    if (pipe(p))
        return -1;
    pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        close(p[0]);
        dup2(p[1], 1);
        dup2(p[1], 2);
        if (p[1] > 2)
            close(p[1]);
        execve(path, argv, envp);
        klog("EXEC_FAILED path=%s errno=%d", path, errno);
        _exit(127);
    }
    close(p[1]);
    forward_fd(p[0]);
    close(p[0]);
    if (waitpid(pid, &st, 0) != pid)
        return -1;
    klog("CHILD_EXIT path=%s status=0x%x", path, (unsigned)st);
    return st;
}

static void putenv_file(const char *path)
{
    int fd = open(path, O_RDONLY);
    char buf[2048];
    ssize_t n;
    char *line, *save = NULL;

    if (fd < 0)
        return;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = 0;
    for (line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *eq = strchr(line, '=');

        if (!eq || line[0] == '#')
            continue;
        *eq = 0;
        setenv(line, eq + 1, 1);
    }
}

static void dump_file(const char *tag, const char *path)
{
    int fd = open(path, O_RDONLY);
    char buf[2048];
    ssize_t n;

    if (fd < 0) {
        klog("DUMP %s OPEN_FAIL errno=%d", tag, errno);
        return;
    }
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        klog("DUMP %s READ=%d errno=%d", tag, (int)n, errno);
        return;
    }
    buf[n] = 0;
    {
        char *save = NULL;
        char *l = strtok_r(buf, "\n", &save);

        while (l) {
            klog("DUMP %s: %s", tag, l);
            l = strtok_r(NULL, "\n", &save);
        }
    }
}

static void wr_file(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_TRUNC);

    if (fd < 0)
        return;
    (void)!write(fd, s, strlen(s));
    close(fd);
}

static void bring_up_lo(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    struct sockaddr_in *sin;

    if (fd < 0) {
        klog("LO socket failed errno=%d", errno);
        return;
    }
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    sin = (struct sockaddr_in *)&ifr.ifr_addr;
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (ioctl(fd, SIOCSIFADDR, &ifr) != 0)
        klog("LO addr failed errno=%d", errno);
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    sin = (struct sockaddr_in *)&ifr.ifr_netmask;
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = htonl(0xff000000u);
    if (ioctl(fd, SIOCSIFNETMASK, &ifr) != 0)
        klog("LO netmask failed errno=%d", errno);
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) != 0) {
        klog("LO get flags failed errno=%d", errno);
    } else {
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        if (ioctl(fd, SIOCSIFFLAGS, &ifr) != 0)
            klog("LO up failed errno=%d", errno);
        else
            klog("LO up ok");
    }
    close(fd);
}

static void trace_selftest(void)
{
    cpu_set_t set;
    struct sigevent ev;
    timer_t t;
    int r;

    CPU_ZERO(&set);
    CPU_SET(2, &set);
    (void)sched_setaffinity(0, sizeof(set), &set);
    wr_file("/sys/kernel/tracing/tracing_on", "0");
    wr_file("/sys/kernel/tracing/trace", "");
    wr_file("/sys/kernel/tracing/events/kmem/kmem_cache_alloc/enable", "1");
    wr_file("/sys/kernel/tracing/events/kmem/mm_page_alloc/enable", "1");
    wr_file("/sys/kernel/tracing/tracing_on", "1");
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    errno = 0;
    r = timer_create(CLOCK_MONOTONIC, &ev, &t);
    klog("SELFTEST timer_create r=%d errno=%d", r, errno);
    if (r == 0)
        timer_delete(t);
    usleep(20000);
    wr_file("/sys/kernel/tracing/tracing_on", "0");
    dump_file("selftest_stats", "/sys/kernel/tracing/per_cpu/cpu2/stats");
    dump_file("selftest_trace", "/sys/kernel/tracing/trace");
}

static int shell_stub(int argc, char **argv)
{
    char buf[4096];
    int fd, n;
    char *p;

    dprintf(1, "ROOT_STUB argv0=%s uid=%d euid=%d gid=%d egid=%d argc=%d\n",
            argv && argv[0] ? argv[0] : "(null)", (int)getuid(), (int)geteuid(),
            (int)getgid(), (int)getegid(), argc);
    if (argc > 2 && argv[1] && !strcmp(argv[1], "-c"))
        dprintf(1, "ROOT_STUB cmd=%s\n", argv[2]);
    fd = open("/proc/self/status", O_RDONLY);
    if (fd >= 0) {
        n = (int)read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = 0;
            p = strtok(buf, "\n");
            while (p) {
                if (!strncmp(p, "Uid:", 4) || !strncmp(p, "Gid:", 4) ||
                    !strncmp(p, "Cap", 3) || !strncmp(p, "NoNewPrivs", 10) ||
                    !strncmp(p, "Seccomp", 7))
                    dprintf(1, "ROOT_STUB %s\n", p);
                p = strtok(NULL, "\n");
            }
        }
    } else {
        dprintf(1, "ROOT_STUB status_open_errno=%d\n", errno);
    }
    return 0;
}

int main(int argc, char **argv)
{
    char *const envp[] = {
        (char *)"PATH=/system/bin:/sbin:/bin",
        (char *)"HOME=/",
        (char *)"TERM=linux",
        NULL
    };
    char *const av[] = { (char *)"exploit", (char *)"52910", NULL };

    if (argv && argv[0] && (!strcmp(argv[0], "sh") ||
                            (strlen(argv[0]) > 3 &&
                             !strcmp(argv[0] + strlen(argv[0]) - 3, "/sh"))))
        return shell_stub(argc, argv);

    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/dev", 0755);
    mkdir("/tmp", 0755);
    mount("proc", "/proc", "proc", 0, "");
    mount("sysfs", "/sys", "sysfs", 0, "");
    mount("tmpfs", "/dev", "tmpfs", 0, "mode=0755");
    mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3));
    mknod("/dev/zero", S_IFCHR | 0666, makedev(1, 5));
    mknod("/dev/urandom", S_IFCHR | 0666, makedev(1, 9));
    mknod("/dev/random", S_IFCHR | 0666, makedev(1, 8));
    mknod("/dev/kmsg", S_IFCHR | 0600, makedev(1, 11));
    mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1));
    kmsg_fd = open("/dev/kmsg", O_WRONLY);
    out_fd = open("/out.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);

    klog("BOOT init pid=%d", (int)getpid());
    errno = 0;
    mkdir("/sys/kernel/tracing", 0755);
    if (mount("tracefs", "/sys/kernel/tracing", "tracefs", 0, "gid=3012") != 0)
        klog("TRACEFS_MOUNT_FAILED errno=%d", errno);
    else
        klog("TRACEFS_MOUNTED");

    putenv_file("/test.env");
    if (!getenv("KN_TEST_DEVICE"))
        setenv("KN_TEST_DEVICE", "panther", 1);
    klog("RUN_EXPLOIT KN_ITER=%s KN_TMIN=%s KN_TMAX=%s KN_STEP=%s KN_WDELAY=%s",
         getenv("KN_ITER") ? getenv("KN_ITER") : "(default)",
         getenv("KN_TMIN") ? getenv("KN_TMIN") : "(default)",
         getenv("KN_TMAX") ? getenv("KN_TMAX") : "(default)",
         getenv("KN_STEP") ? getenv("KN_STEP") : "(default)",
         getenv("KN_WDELAY") ? getenv("KN_WDELAY") : "(default)");

    bring_up_lo();
    trace_selftest();
    dump_file("kmem_alloc_id", "/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id");
    dump_file("kmem_alloc_fmt", "/sys/kernel/tracing/events/kmem/kmem_cache_alloc/format");
    dump_file("page_alloc_id", "/sys/kernel/tracing/events/kmem/mm_page_alloc/id");
    dump_file("rss_trigger_before", "/sys/kernel/tracing/events/kmem/rss_stat/trigger");
    (void)envp;
    run_forward("/exploit", av, environ);
    dump_file("kmem_alloc_en", "/sys/kernel/tracing/events/kmem/kmem_cache_alloc/enable");
    dump_file("rss_trigger_after", "/sys/kernel/tracing/events/kmem/rss_stat/trigger");
    dump_file("cpu2_stats", "/sys/kernel/tracing/per_cpu/cpu2/stats");
    klog("TEST_DONE");
    sync();
    sleep(1);
    syscall(SYS_reboot, (long)LINUX_REBOOT_MAGIC1, (long)LINUX_REBOOT_MAGIC2,
            (long)LINUX_REBOOT_CMD_POWER_OFF, 0);
    for (;;)
        pause();
    return 0;
}
