// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#define _DEFAULT_SOURCE
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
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

struct probe_status {
    _Atomic uint32_t sequence;
    _Atomic uint32_t stage;
    _Atomic int32_t error;
    _Atomic uint32_t complete;
    _Atomic uint32_t pid;
};

_Static_assert(sizeof(struct probe_status) == 20, "Rust/native probe status layout");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "Probe status requires lock-free atomics");
static struct probe_status *status;

static void notify(void) {
    atomic_fetch_add_explicit(&status->sequence, 1, memory_order_release);
    syscall(SYS_futex, &status->sequence, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
}

static void stage(uint32_t value) {
    atomic_store_explicit(&status->stage, value, memory_order_release);
    notify();
}

static void complete(int error) {
    atomic_store_explicit(&status->error, error, memory_order_relaxed);
    atomic_store_explicit(&status->complete, 1, memory_order_release);
    notify();
}

static int close_descriptors(void) {
    if (syscall(SYS_close_range, 3U, UINT_MAX, 0U) == 0) {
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
        if (*end == '\0' && file >= 3 && file <= INT_MAX && file != kept) {
            close((int)file);
        }
    }
    closedir(directory);
    return error;
}

static void timed_out(int signal_number) {
    (void)signal_number;
    complete(ETIMEDOUT);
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
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) {
        return errno;
    }
    if (getppid() != parent) {
        return ESRCH;
    }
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
        sigprocmask(SIG_UNBLOCK, &unblocked, NULL) != 0) {
        return errno;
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

__attribute__((constructor)) static void observe(void) {
    const char *target_text = getenv("MXC_OBSERVER_PID");
    if (target_text == NULL) {
        return;
    }
    const char *timeout_text = getenv("MXC_OBSERVER_TIMEOUT_MS");
    if (timeout_text == NULL) {
        _exit(2);
    }
    int target = parse_number(target_text, 1);
    int timeout_ms = parse_number(timeout_text, 1);
    status = mmap(NULL, sizeof(*status), PROT_READ | PROT_WRITE, MAP_SHARED,
                  STDOUT_FILENO, 0);
    if (status == MAP_FAILED) {
        _exit(2);
    }
    atomic_store_explicit(&status->pid, (uint32_t)getpid(), memory_order_release);
    stage(1);
    int error = prepare(timeout_ms);
    if (error != 0) {
        complete(error);
        _exit(0);
    }
    stage(2);
    int file = (int)syscall(SYS_pidfd_open, target, 0U);
    if (file < 0) {
        complete(errno);
        _exit(0);
    }
    stage(1);
    error = set_deadline(0);
    if (error != 0) {
        complete(error);
        _exit(0);
    }
    stage(3);
    struct pollfd process[2] = {
        {.fd = file, .events = POLLIN | POLLHUP},
        {.fd = STDERR_FILENO, .events = POLLIN | POLLHUP},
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
    } else if ((process[1].revents & (POLLIN | POLLHUP)) != 0) {
        error = ECANCELED;
    } else {
        error = EIO;
    }
    complete(error);
    _exit(0);
}
