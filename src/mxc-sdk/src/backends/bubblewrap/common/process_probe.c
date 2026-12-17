// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#define _DEFAULT_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/memfd.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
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

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif

static int reply(int setup_error, int operation_error) {
    int32_t status[2] = {setup_error, operation_error};
    ssize_t written;
    do {
        written = write(STDOUT_FILENO, status, sizeof(status));
    } while (written < 0 && errno == EINTR);
    return written == (ssize_t)sizeof(status);
}

static int seal_image(int *sealed_image) {
    int source = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (source < 0) {
        return errno;
    }
#ifdef SYS_memfd_create
    int image = (int)syscall(SYS_memfd_create, "mxc-process-probe",
                             MFD_CLOEXEC | MFD_ALLOW_SEALING);
#else
    errno = ENOSYS;
    int image = -1;
#endif
    if (image < 0) {
        reply(0, errno);
        _exit(0);
    }
    if (!reply(0, 0)) {
        _exit(0);
    }
    char buffer[8192];
    for (;;) {
        ssize_t count = read(source, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return errno;
        }
        if (count == 0) {
            break;
        }
        ssize_t offset = 0;
        while (offset < count) {
            ssize_t written = write(image, buffer + offset, (size_t)(count - offset));
            if (written < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return errno;
            }
            if (written == 0) {
                return EIO;
            }
            offset += written;
        }
    }
    if (fcntl(image, F_ADD_SEALS,
              F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) != 0) {
        return errno;
    }
    close(source);
    *sealed_image = image;
    return 0;
}

static void bootstrap(char **argv) {
    int image;
    int error = seal_image(&image);
    if (error != 0) {
        reply(error, 0);
        _exit(0);
    }
    if (!reply(0, 0)) {
        _exit(0);
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", image);
    char *arguments[] = {argv[0], argv[1], argv[2], "sealed", NULL};
    char *environment[] = {NULL};
    execve(path, arguments, environment);
    reply(0, errno);
    _exit(0);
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
    reply(0, ETIMEDOUT);
    _exit(0);
}

static int set_deadline(int timeout_ms) {
    int64_t timer_ms = timeout_ms == 0 ? 0 : (int64_t)timeout_ms + 250;
    struct itimerval timer = {
        .it_value = {.tv_sec = timer_ms / 1000, .tv_usec = (timer_ms % 1000) * 1000},
    };
    return setitimer(ITIMER_REAL, &timer, NULL) == 0 ? 0 : errno;
}

static int prepare(int timeout_ms) {
    pid_t parent = getppid();
    struct sigaction ignored = {.sa_handler = SIG_IGN};
    const int terminal_signals[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    if (sigemptyset(&ignored.sa_mask) != 0) {
        return errno;
    }
    for (size_t i = 0; i < sizeof(terminal_signals) / sizeof(terminal_signals[0]); ++i) {
        if (sigaction(terminal_signals[i], &ignored, NULL) != 0) {
            return errno;
        }
    }
    struct sigaction action = {.sa_handler = timed_out};
    sigset_t unblocked;
    if (sigemptyset(&action.sa_mask) != 0 ||
        sigaction(SIGALRM, &action, NULL) != 0 ||
        sigemptyset(&unblocked) != 0 ||
        sigaddset(&unblocked, SIGALRM) != 0 ||
        sigprocmask(SIG_UNBLOCK, &unblocked, NULL) != 0 ||
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) {
        return errno;
    }
    if (getppid() != parent) {
        return ESRCH;
    }
    int error = set_deadline(timeout_ms);
    if (error != 0) {
        return error;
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
    if (argc != 3 && (argc != 4 || strcmp(argv[3], "sealed") != 0)) {
        _exit(2);
    }
    int target = parse_number(argv[1], 1);
    int timeout_ms = parse_number(argv[2], 1);
    // Distinguish an unavailable executable from failure inside its fresh image.
    if (!reply(0, 0)) {
        _exit(0);
    }
    if (argc == 3) {
        bootstrap(argv);
    }
    int error = prepare(timeout_ms);
    if (error != 0) {
        reply(error, 0);
        _exit(0);
    }
    if (!reply(0, 0)) {
        _exit(0);
    }
    int file = (int)syscall(SYS_pidfd_open, target, 0U);
    if (file < 0) {
        reply(0, errno);
        _exit(0);
    }
    if (!reply(0, 0)) {
        _exit(0);
    }
    error = set_deadline(0);
    if (error != 0) {
        reply(error, 0);
        _exit(0);
    }
    if (!reply(0, 0)) {
        _exit(0);
    }
    struct pollfd process[2] = {
        {.fd = file, .events = POLLIN | POLLHUP},
        {.fd = STDIN_FILENO, .events = POLLIN | POLLHUP},
    };
    int ready;
    do {
        ready = poll(process, 2, -1);
    } while (ready < 0 && errno == EINTR);
    if (ready < 0) {
        error = errno;
    } else if ((process[0].revents & (POLLERR | POLLNVAL)) != 0) {
        error = EIO;
    } else if ((process[0].revents & (POLLIN | POLLHUP)) != 0) {
        error = 0;
    } else if ((process[1].revents & POLLHUP) != 0) {
        error = ECANCELED;
    } else {
        error = EIO;
    }
    reply(0, error);
    _exit(0);
}
