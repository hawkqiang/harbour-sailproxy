/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define STAGE_SUFFIX "/.local/share/org.sailproxy/harbour-sailproxy/vpn-staging"
#define LIMIT (16 * 1024 * 1024)

int main(int argc, char **argv) {
    if (argc != 4 || geteuid() != 0) return 1;
    const char *name = argv[3];
    const int optional = strcmp(name, "nodes.txt") == 0;
    if (!optional && strcmp(name, "config.yaml") != 0) return 1;
    char *end;
    errno = 0;
    unsigned long id = strtoul(argv[1], &end, 10);
    if (errno || end == argv[1] || *end || id < 100000 || (uid_t)id != id) return 1;
    struct passwd *pw = getpwuid((uid_t)id);
    if (!pw || !pw->pw_dir || !pw->pw_gid) return 1;
    char expected[4096];
    int n = snprintf(expected, sizeof expected, "%s%s", pw->pw_dir, STAGE_SUFFIX);
    if (n < 0 || (size_t)n >= sizeof expected || strcmp(expected, argv[2])) return 1;

    /* The caller opens the destination in its private runtime directory.
     * Never open an input path with root credentials. */
    if (setgroups(0, NULL) || setgid(pw->pw_gid) || setuid((uid_t)id) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return 1;
    int dir = open(expected, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (dir < 0 || fstat(dir, &st) || st.st_uid != id || (st.st_mode & 0777) != 0700) return 1;
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return optional && errno == ENOENT ? 3 : 1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != id ||
        st.st_nlink != 1 || st.st_size <= 0 || st.st_size > LIMIT) return 1;
    char buf[8192];
    size_t total = 0;
    for (;;) {
        ssize_t count = read(fd, buf, sizeof buf);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 || total + (size_t)count > LIMIT) return 1;
        if (!count) return total ? 0 : 1;
        total += (size_t)count;
        for (ssize_t offset = 0; offset < count;) {
            ssize_t written = write(STDOUT_FILENO, buf + offset, (size_t)(count - offset));
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) return 1;
            offset += written;
        }
    }
}
