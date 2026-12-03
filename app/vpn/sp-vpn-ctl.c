/* SPDX-License-Identifier: GPL-3.0-or-later
 * SailProxy scoped ConnMan VPN controller (installed 02755 root:privileged).
 * Runs with caller's uid (>=100000, NEVER root) and group(privileged) only so
 * the unprivileged GUI can invoke Create/Connect/Disconnect/Remove on
 * SailProxy's own VPN connection without loosening global system D-Bus ACLs.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define SP_VPN_TYPE "sailproxy"
#define SP_VPN_NAME "SailProxy"
#define SP_VPN_DOMAIN "sailproxy.local"
#define SP_STAGE_SUFFIX "/.local/share/org.sailproxy/harbour-sailproxy/vpn-staging"
#define MAX_CONNS 16

typedef struct {
    char path[512];
    char state[64];
    char type[64];
    char host[600];
    char domain[128];
} VpnConn;

static int run_cmd(char *const argv[], char *out, size_t out_sz, char *err, size_t err_sz) {
    int out_p[2] = {-1, -1}, err_p[2] = {-1, -1};
    if (out && pipe(out_p) != 0) return -1;
    if (err && pipe(err_p) != 0) {
        if (out) { close(out_p[0]); close(out_p[1]); }
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (out) { close(out_p[0]); close(out_p[1]); }
        if (err) { close(err_p[0]); close(err_p[1]); }
        return -1;
    }
    if (pid == 0) {
        if (out) {
            dup2(out_p[1], STDOUT_FILENO);
            close(out_p[0]); close(out_p[1]);
        }
        if (err) {
            dup2(err_p[1], STDERR_FILENO);
            close(err_p[0]); close(err_p[1]);
        }
        char *envp[] = {
            "PATH=/usr/bin:/bin",
            "LC_ALL=C",
            NULL
        };
        execve(argv[0], argv, envp);
        _exit(127);
    }

    if (out) close(out_p[1]);
    if (err) close(err_p[1]);

    if (out) {
        size_t pos = 0;
        while (pos + 1 < out_sz) {
            ssize_t n = read(out_p[0], out + pos, out_sz - 1 - pos);
            if (n <= 0) break;
            pos += (size_t)n;
        }
        out[pos] = '\0';
        close(out_p[0]);
    }
    if (err) {
        size_t pos = 0;
        while (pos + 1 < err_sz) {
            ssize_t n = read(err_p[0], err + pos, err_sz - 1 - pos);
            if (n <= 0) break;
            pos += (size_t)n;
        }
        err[pos] = '\0';
        close(err_p[0]);
    }

    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return 128;
}

static bool valid_stage_path(const char *arg, bool must_exist, uid_t uid) {
    if (!arg || arg[0] != '/' || strlen(arg) > 512)
        return false;
    for (const unsigned char *p = (const unsigned char *)arg; *p; ++p) {
        if (*p <= 0x20 || *p == 0x7f) return false;
    }
    if (strstr(arg, "..") != NULL)
        return false;

    struct passwd *pw = getpwuid(uid);
    if (!pw || !pw->pw_dir)
        return false;
    char expected[600];
    int n = snprintf(expected, sizeof(expected), "%s%s", pw->pw_dir, SP_STAGE_SUFFIX);
    if (n <= 0 || (size_t)n >= sizeof(expected))
        return false;
    if (strcmp(arg, expected) != 0)
        return false;

    if (must_exist) {
        struct stat st;
        if (lstat(arg, &st) != 0) return false;
        if (!S_ISDIR(st.st_mode) || st.st_uid != uid || (st.st_mode & 0777) != 0700)
            return false;
    }
    return true;
}

static int parse_connections(const char *buf, VpnConn *list, int max_n) {
    int count = 0;
    const char *p = buf;
    VpnConn cur;
    bool in_conn = false;
    memset(&cur, 0, sizeof(cur));

    char tokens[256][600];
    bool quoted[256];
    int nt = 0;

    while (*p && nt < 256) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
        if (!*p) break;
        if (*p == '"') {
            ++p;
            size_t len = 0;
            while (*p && *p != '"' && len + 1 < sizeof(tokens[0])) {
                if (*p == '\\' && p[1]) ++p;
                tokens[nt][len++] = *p++;
            }
            tokens[nt][len] = '\0';
            if (*p == '"') ++p;
            quoted[nt] = true;
            ++nt;
        } else {
            size_t len = 0;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r' &&
                   len + 1 < sizeof(tokens[0])) {
                tokens[nt][len++] = *p++;
            }
            tokens[nt][len] = '\0';
            quoted[nt] = false;
            ++nt;
        }
    }

    for (int i = 0; i < nt; ++i) {
        if (quoted[i] && strncmp(tokens[i], "/net/connman/vpn/connection/", 28) == 0) {
            if (in_conn && count < max_n)
                list[count++] = cur;
            memset(&cur, 0, sizeof(cur));
            snprintf(cur.path, sizeof(cur.path), "%s", tokens[i]);
            in_conn = true;
            continue;
        }
        if (!in_conn) continue;
        if (quoted[i] && i + 2 < nt && !quoted[i + 1] && strcmp(tokens[i + 1], "s") == 0 && quoted[i + 2]) {
            const char *k = tokens[i];
            const char *v = tokens[i + 2];
            if (strcmp(k, "State") == 0) snprintf(cur.state, sizeof(cur.state), "%s", v);
            else if (strcmp(k, "Type") == 0) snprintf(cur.type, sizeof(cur.type), "%s", v);
            else if (strcmp(k, "Host") == 0) snprintf(cur.host, sizeof(cur.host), "%s", v);
            else if (strcmp(k, "Domain") == 0) snprintf(cur.domain, sizeof(cur.domain), "%s", v);
            i += 2;
        }
    }
    if (in_conn && count < max_n)
        list[count++] = cur;
    return count;
}

static void conn_to_svc(const char *conn, char *svc, size_t svc_sz) {
    const char *base = strrchr(conn, '/');
    base = base ? base + 1 : conn;
    snprintf(svc, svc_sz, "/net/connman/service/vpn_%.500s", base);
}

static int get_connections(VpnConn *list, int max_n) {
    char out[32768], err[1024];
    char *argv[] = {
        "/usr/bin/busctl", "--timeout=6", "call",
        "net.connman.vpn", "/", "net.connman.vpn.Manager", "GetConnections", NULL
    };
    int rc = run_cmd(argv, out, sizeof(out), err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "sp-vpn-ctl: GetConnections failed (%d): %s\n", rc, err);
        return -1;
    }
    return parse_connections(out, list, max_n);
}

static int remove_conn(const char *conn) {
    char out[512], err[1024];
    char *argv[] = {
        "/usr/bin/busctl", "--timeout=8", "call",
        "net.connman.vpn", "/", "net.connman.vpn.Manager", "Remove",
        "o", (char *)conn, NULL
    };
    return run_cmd(argv, out, sizeof(out), err, sizeof(err));
}

static int ensure_conn(const char *stage, char *conn_out, size_t conn_sz) {
    VpnConn conns[MAX_CONNS];
    int n = get_connections(conns, MAX_CONNS);
    if (n < 0) return 1;

    bool found = false;
    for (int i = 0; i < n; ++i) {
        if (strcmp(conns[i].type, SP_VPN_TYPE) != 0) continue;
        if (!found && strcmp(conns[i].host, stage) == 0 &&
            strcmp(conns[i].domain, SP_VPN_DOMAIN) == 0) {
            snprintf(conn_out, conn_sz, "%.510s", conns[i].path);
            found = true;
        }
    }
    if (found) return 0;

    char out[1024], err[1024];
    char *argv[] = {
        "/usr/bin/busctl", "--timeout=8", "call",
        "net.connman.vpn", "/", "net.connman.vpn.Manager", "Create",
        "a{sv}", "4",
        "Type", "s", SP_VPN_TYPE,
        "Name", "s", SP_VPN_NAME,
        "Host", "s", (char *)stage,
        "VPN.Domain", "s", SP_VPN_DOMAIN,
        NULL
    };
    int rc = run_cmd(argv, out, sizeof(out), err, sizeof(err));
    if (rc != 0) {
        fprintf(stderr, "sp-vpn-ctl: Create failed (%d): %s\n", rc, err);
        return 1;
    }
    const char *q1 = strchr(out, '"');
    const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    if (!q1 || !q2 || (size_t)(q2 - q1 - 1) >= conn_sz ||
        strncmp(q1 + 1, "/net/connman/vpn/connection/", 28) != 0) {
        fprintf(stderr, "sp-vpn-ctl: unexpected Create reply: %s\n", out);
        return 1;
    }
    size_t len = (size_t)(q2 - q1 - 1);
    memcpy(conn_out, q1 + 1, len);
    conn_out[len] = '\0';
    return 0;
}

static int query_service_state(const char *svc, char *state_out, size_t state_sz) {
    char out[16384], err[1024];
    char *argv[] = {
        "/usr/bin/busctl", "--timeout=4", "call",
        "net.connman", (char *)svc, "net.connman.Service", "GetProperties", NULL
    };
    int rc = run_cmd(argv, out, sizeof(out), err, sizeof(err));
    if (rc != 0) return -1;
    const char *needle = "\"State\" s \"";
    const char *p = strstr(out, needle);
    if (!p) return -1;
    p += strlen(needle);
    const char *e = strchr(p, '"');
    if (!e || (size_t)(e - p) >= state_sz) return -1;
    memcpy(state_out, p, (size_t)(e - p));
    state_out[e - p] = '\0';
    return 0;
}

int main(int argc, char **argv) {
    uid_t ruid = getuid(), euid = geteuid();
    if (euid != ruid || ruid < 100000) {
        fprintf(stderr, "sp-vpn-ctl: forbidden caller uid=%u euid=%u\n",
                (unsigned)ruid, (unsigned)euid);
        return 2;
    }
    gid_t egid = getegid();
    if (setregid(egid, egid) != 0) {
        fprintf(stderr, "sp-vpn-ctl: setregid failed: %s\n", strerror(errno));
        return 2;
    }

    if (argc != 3) {
        fprintf(stderr, "usage: sp-vpn-ctl <ensure|connect|disconnect|status|remove> <staging_dir>\n");
        return 2;
    }

    const char *cmd = argv[1];
    const char *stage = argv[2];
    bool need_dir = (strcmp(cmd, "ensure") == 0 || strcmp(cmd, "connect") == 0);
    if (!valid_stage_path(stage, need_dir, ruid)) {
        fprintf(stderr, "sp-vpn-ctl: invalid staging directory\n");
        return 2;
    }

    char conn[512] = {0}, svc[600] = {0};

    if (strcmp(cmd, "ensure") == 0) {
        if (ensure_conn(stage, conn, sizeof(conn)) != 0) return 1;
        conn_to_svc(conn, svc, sizeof(svc));
        printf("CONN=%s\nSVC=%s\n", conn, svc);
        return 0;
    }

    if (strcmp(cmd, "connect") == 0) {
        if (ensure_conn(stage, conn, sizeof(conn)) != 0) return 1;
        conn_to_svc(conn, svc, sizeof(svc));
        char st[64] = {0};
        int ready = 0;
        for (int i = 0; i < 30; ++i) {
            if (query_service_state(svc, st, sizeof(st)) == 0) {
                ready = 1;
                break;
            }
            usleep(100000);
        }
        if (!ready) {
            fprintf(stderr, "sp-vpn-ctl: connman service %s did not appear\n", svc);
            return 1;
        }
        char out[1024], err[1024];
        char *cargv[] = {
            "/usr/bin/busctl", "--timeout=35", "call",
            "net.connman", svc, "net.connman.Service", "Connect", NULL
        };
        int rc = run_cmd(cargv, out, sizeof(out), err, sizeof(err));
        if (rc != 0) {
            fprintf(stderr, "sp-vpn-ctl: Connect failed (%d): %s\n", rc, err);
            return 1;
        }
        printf("CONN=%s\nSVC=%s\n", conn, svc);
        return 0;
    }

    if (strcmp(cmd, "disconnect") == 0) {
        VpnConn conns[MAX_CONNS];
        int n = get_connections(conns, MAX_CONNS);
        if (n < 0) return 1;
        for (int i = 0; i < n; ++i) {
            if (strcmp(conns[i].type, SP_VPN_TYPE) != 0 ||
                strcmp(conns[i].host, stage) != 0 ||
                strcmp(conns[i].domain, SP_VPN_DOMAIN) != 0) continue;
            conn_to_svc(conns[i].path, svc, sizeof(svc));
            char err[1024];
            char *dargv[] = {
                "/usr/bin/busctl", "--timeout=10", "call",
                "net.connman", svc, "net.connman.Service", "Disconnect", NULL
            };
            int rc = run_cmd(dargv, NULL, 0, err, sizeof(err));
            bool idle = false;
            for (int attempt = 0; attempt < 8; ++attempt) {
                char st[64];
                if (query_service_state(svc, st, sizeof(st)) != 0) break;
                if (!strcmp(st, "idle") || !strcmp(st, "failure")) { idle = true; break; }
                if (rc != 0) break;
                usleep(250000);
            }
            if (!idle) return 1;
        }
        printf("DISCONNECTED\n");
        return 0;
    }

    if (strcmp(cmd, "status") == 0) {
        VpnConn conns[MAX_CONNS];
        int n = get_connections(conns, MAX_CONNS);
        if (n < 0) return 1;
        for (int i = 0; i < n; ++i) {
            if (strcmp(conns[i].type, SP_VPN_TYPE) == 0 &&
                strcmp(conns[i].host, stage) == 0) {
                conn_to_svc(conns[i].path, svc, sizeof(svc));
                char st[64] = {0};
                if (query_service_state(svc, st, sizeof(st)) != 0)
                    snprintf(st, sizeof(st), "%s", conns[i].state[0] ? conns[i].state : "idle");
                printf("CONN=%s\nSVC=%s\nSTATE=%s\n", conns[i].path, svc, st);
                return 0;
            }
        }
        printf("STATE=none\n");
        return 0;
    }

    if (strcmp(cmd, "remove") == 0) {
        VpnConn conns[MAX_CONNS];
        int n = get_connections(conns, MAX_CONNS);
        if (n < 0) return 1;
        for (int i = 0; i < n; ++i) {
            if (strcmp(conns[i].type, SP_VPN_TYPE) != 0 ||
                strcmp(conns[i].host, stage) != 0 ||
                strcmp(conns[i].domain, SP_VPN_DOMAIN) != 0) continue;
            conn_to_svc(conns[i].path, svc, sizeof(svc));
            char *dargv[] = {
                "/usr/bin/busctl", "--timeout=8", "call",
                "net.connman", svc, "net.connman.Service", "Disconnect", NULL
            };
            run_cmd(dargv, NULL, 0, NULL, 0);
            usleep(300000);
            remove_conn(conns[i].path);
        }
        printf("REMOVED\n");
        return 0;
    }

    fprintf(stderr, "sp-vpn-ctl: unknown command '%s'\n", cmd);
    return 2;
}
