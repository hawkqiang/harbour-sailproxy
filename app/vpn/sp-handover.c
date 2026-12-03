/* SPDX-License-Identifier: GPL-3.0-or-later
 * SailProxy TUN handover helper (invoked only as root by sp-vpn-task).
 * Opens /dev/net/tun, attaches to the ConnMan-created TUN interface on fd 9,
 * drops all privileges to sailproxy-core (CapEff=0), and execs mihomo.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define SP_CORE_BIN "/usr/libexec/harbour-sailproxy/mihomo"
#define SP_RUN_PREFIX "/run/sailproxy/"

static int valid_iface(const char *ifn) {
    if (!ifn || !ifn[0])
        return 0;
    size_t n = strlen(ifn);
    if (n >= IFNAMSIZ)
        return 0;
    for (size_t i = 0; i < n; ++i) {
        char c = ifn[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok)
            return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "sp-handover: expected 2 args, got %d\n", argc - 1);
        return 2;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "sp-handover: must run as root\n");
        return 1;
    }

    const char *ifn = argv[1];
    const char *cfg = argv[2];
    if (!valid_iface(ifn) ||
        strncmp(cfg, SP_RUN_PREFIX, strlen(SP_RUN_PREFIX)) != 0 ||
        strstr(cfg, "..") != NULL) {
        fprintf(stderr, "sp-handover: invalid arguments\n");
        return 2;
    }

    struct stat cst;
    if (lstat(SP_CORE_BIN, &cst) != 0 || !S_ISREG(cst.st_mode) ||
        cst.st_uid != 0 || (cst.st_mode & 0022) != 0) {
        fprintf(stderr, "sp-handover: core binary validation failed\n");
        return 1;
    }

    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "sp-handover: open /dev/net/tun: %s\n", strerror(errno));
        return 1;
    }

    struct ifreq req;
    memset(&req, 0, sizeof(req));
    req.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", ifn);
    if (ioctl(fd, TUNSETIFF, &req) < 0) {
        fprintf(stderr, "sp-handover: TUNSETIFF %s: %s\n", ifn, strerror(errno));
        close(fd);
        return 1;
    }

    if (fd != 9) {
        if (dup2(fd, 9) < 0) {
            fprintf(stderr, "sp-handover: dup2: %s\n", strerror(errno));
            close(fd);
            return 1;
        }
        close(fd);
    }
    if (fcntl(9, F_SETFD, 0) < 0) {
        fprintf(stderr, "sp-handover: fcntl FD_CLOEXEC clear: %s\n",
                strerror(errno));
        close(9);
        return 1;
    }

    struct passwd *pw = getpwnam("sailproxy-core");
    if (!pw || pw->pw_uid == 0 || pw->pw_gid == 0) {
        fprintf(stderr, "sp-handover: invalid sailproxy-core account\n");
        close(9);
        return 1;
    }

    if (setgroups(0, NULL) != 0 || setgid(pw->pw_gid) != 0 ||
        setuid(pw->pw_uid) != 0) {
        fprintf(stderr, "sp-handover: privilege drop failed: %s\n",
                strerror(errno));
        close(9);
        return 1;
    }

    if (getuid() != pw->pw_uid || geteuid() != pw->pw_uid ||
        getgid() != pw->pw_gid || getegid() != pw->pw_gid) {
        fprintf(stderr, "sp-handover: privilege drop verification failed\n");
        close(9);
        return 1;
    }

    if (chdir(cfg) != 0) {
        fprintf(stderr, "sp-handover: chdir %s: %s\n", cfg, strerror(errno));
        return 1;
    }

    execl(SP_CORE_BIN, "mihomo", "-d", cfg, "-f", "config.yaml", (char *)NULL);
    fprintf(stderr, "sp-handover: exec mihomo failed: %s\n", strerror(errno));
    return 1;
}
