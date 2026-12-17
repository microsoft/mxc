// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#define _DEFAULT_SOURCE
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(__aarch64__)
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#endif

static int reply(int setup_error, int operation_error, int file) {
    int32_t status[2] = {setup_error, operation_error};
    struct iovec buffer = {.iov_base = status, .iov_len = sizeof(status)};
    union {
        struct cmsghdr alignment;
        char bytes[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr message = {.msg_iov = &buffer, .msg_iovlen = 1};
    if (file >= 0) {
        message.msg_control = control.bytes;
        message.msg_controllen = sizeof(control.bytes);
        struct cmsghdr *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(file));
        memcpy(CMSG_DATA(header), &file, sizeof(file));
    }
    return sendmsg(STDIN_FILENO, &message, MSG_NOSIGNAL) == (ssize_t)sizeof(status);
}

static int close_descriptors(void) {
    if (syscall(SYS_close_range, 2U, UINT_MAX, 0U) == 0) {
        return 0;
    }
    if (errno != ENOSYS && errno != EPERM && errno != EACCES) {
        return errno;
    }
    DIR *directory = opendir("/proc/self/fd");
    if (directory == NULL) {
        return errno;
    }
    int kept = dirfd(directory);
    int error = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (entry == NULL) {
            error = errno;
            break;
        }
        char *end;
        long file = strtol(entry->d_name, &end, 10);
        if (*end == '\0' && file >= 2 && file <= INT_MAX && file != kept) {
            close((int)file);
        }
    }
    closedir(directory);
    return error;
}

static void timed_out(int signal_number) {
    (void)signal_number;
    reply(0, ETIMEDOUT, -1);
    _exit(0);
}

static int prepare(pid_t parent, int timeout_ms) {
    // The parent can stop this group even if timer installation is suspended.
    if (setpgid(0, 0) != 0) {
        return errno;
    }
    struct sigaction action = {.sa_handler = timed_out};
    sigset_t unblocked;
    int64_t timer_ms = (int64_t)timeout_ms + 250;
    struct itimerval timer = {
        .it_value = {.tv_sec = timer_ms / 1000, .tv_usec = (timer_ms % 1000) * 1000},
    };
    if (sigemptyset(&action.sa_mask) != 0 ||
        sigaction(SIGALRM, &action, NULL) != 0 ||
        sigemptyset(&unblocked) != 0 ||
        sigaddset(&unblocked, SIGALRM) != 0 ||
        sigprocmask(SIG_UNBLOCK, &unblocked, NULL) != 0 ||
        setitimer(ITIMER_REAL, &timer, NULL) != 0 ||
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) {
        return errno;
    }
    if (getppid() != parent) {
        return ESRCH;
    }
    return close_descriptors();
}

static int parse_number(const char *text, int minimum) {
    char *end;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || *text == '\0' || *end != '\0' || value < minimum || value > INT_MAX) {
        _exit(2);
    }
    return (int)value;
}

int main(int argc, char **argv) {
    if (argc != 5 || (strcmp(argv[1], "open") != 0 && strcmp(argv[1], "wait") != 0)) {
        _exit(2);
    }
    int opening = strcmp(argv[1], "open") == 0;
    int target = parse_number(argv[2], opening ? 1 : 0);
    pid_t parent = (pid_t)parse_number(argv[3], 1);
    int timeout_ms = parse_number(argv[4], 1);
    int error = prepare(parent, timeout_ms);
    if (error != 0) {
        reply(error, 0, -1);
        _exit(0);
    }
    if (!reply(0, 0, -1)) {
        _exit(0);
    }
    if (opening) {
        int file = (int)syscall(SYS_pidfd_open, target, 0U);
        reply(0, file < 0 ? errno : 0, file);
    } else {
        struct pollfd process = {.fd = STDOUT_FILENO, .events = POLLIN | POLLHUP};
        int ready = poll(&process, 1, timeout_ms);
        if (ready < 0) {
            error = errno;
        } else if (ready == 0) {
            error = ETIMEDOUT;
        } else if ((process.revents & (POLLERR | POLLNVAL)) != 0 ||
                   (process.revents & (POLLIN | POLLHUP)) == 0) {
            error = EIO;
        } else {
            error = 0;
        }
        reply(0, error, -1);
    }
    _exit(0);
}
