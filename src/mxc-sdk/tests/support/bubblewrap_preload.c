// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#define _DEFAULT_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor)) static void mark_startup(void) {
    const char *path = getenv("MXC_BWRAP_PRELOAD_MARKER");
    if (path == NULL) {
        _exit(125);
    }
    int file = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (file < 0 || close(file) != 0) {
        _exit(125);
    }
}
