/* SPDX-License-Identifier: GPL-2.0-only
 * SailProxy ConnMan VPN provider plugin.
 * Built against Sailfish OS ConnMan 1.40+git26.6 VPN plugin ABI.
 * Reads the validated staging directory path from the provider's "Host"
 * property and passes (ifname, staging_dir) to sp-vpn-task.
 */
#include <errno.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

struct vpn_provider;
struct connman_task;
struct DBusMessage;
struct GKeyFile;
struct connman_ipaddress;
enum vpn_provider_route_type;
typedef void (*provider_cb)(struct vpn_provider *, void *, int);
typedef void (*task_exit_cb)(struct connman_task *, int, void *);

struct vpn_driver {
    int flags;
    int (*notify)(struct DBusMessage *, struct vpn_provider *);
    int (*connect)(struct vpn_provider *, struct connman_task *, const char *,
                   provider_cb, const char *, void *);
    void (*disconnect)(struct vpn_provider *);
    int (*remove)(struct vpn_provider *);
    int (*error_code)(struct vpn_provider *, int);
    int (*save)(struct vpn_provider *, struct GKeyFile *);
    int (*device_flags)(struct vpn_provider *);
    int (*route_env_parse)(struct vpn_provider *, const char *, int *,
                           unsigned long *, enum vpn_provider_route_type *);
    bool (*uses_vpn_agent)(struct vpn_provider *);
};

struct connman_plugin_desc {
    const char *name;
    const char *description;
    const char *version;
    int priority;
    int (*init)(void);
    void (*exit)(void);
    void *debug_start;
    void *debug_stop;
    int interface_version;
};

extern int vpn_register(const char *name, const struct vpn_driver *driver,
                        const char *program);
extern void vpn_unregister(const char *name);
extern int connman_task_add_argument(struct connman_task *task,
                                     const char *name, const char *format, ...);
extern int connman_task_run(struct connman_task *task, task_exit_cb function,
                            void *user_data, int *stdin_fd, int *stdout_fd,
                            int *stderr_fd);
extern void vpn_died(struct connman_task *task, int exit_code, void *user_data);
extern struct connman_ipaddress *connman_ipaddress_alloc(int family);
extern int connman_ipaddress_set_ipv4(struct connman_ipaddress *ipaddress,
                                      const char *address, const char *netmask,
                                      const char *gateway);
extern int vpn_provider_set_ipaddress(struct vpn_provider *provider,
                                      struct connman_ipaddress *ipaddress);
extern void connman_ipaddress_free(struct connman_ipaddress *ipaddress);
extern int vpn_provider_set_nameservers(struct vpn_provider *provider,
                                        const char *nameservers);
extern const char *vpn_provider_get_string(struct vpn_provider *provider,
                                           const char *key);

#define SP_CORE_BIN "/usr/libexec/harbour-sailproxy/mihomo"
#define SP_HANDOVER_BIN "/usr/libexec/harbour-sailproxy/sp-handover"
#define SP_TASK_BIN "/usr/libexec/harbour-sailproxy/sp-vpn-task"
#define SP_TUN_ADDR "198.18.0.1"
#define SP_TUN_MASK "255.255.255.252"

static bool valid_stage_path(const char *path) {
    if (!path || path[0] != '/')
        return false;
    size_t len = strlen(path);
    if (len < 2 || len > 512)
        return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c <= 0x20 || c == 0x7f)
            return false;
    }
    if (strstr(path, "/../") != NULL ||
        (len >= 3 && strcmp(path + len - 3, "/..") == 0))
        return false;
    return true;
}

static bool valid_root_exec(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0)
        return false;
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022) != 0)
        return false;
    if ((st.st_mode & 0111) == 0)
        return false;
    return true;
}

static int apply_tun_ip(struct vpn_provider *p) {
    struct connman_ipaddress *a = connman_ipaddress_alloc(AF_INET);
    int r;
    if (!a)
        return -ENOMEM;
    r = connman_ipaddress_set_ipv4(a, SP_TUN_ADDR, SP_TUN_MASK, NULL);
    if (r >= 0)
        r = vpn_provider_set_ipaddress(p, a);
    connman_ipaddress_free(a);
    return r;
}

static int sp_notify(struct DBusMessage *m, struct vpn_provider *p) {
    (void)m;
    int r = apply_tun_ip(p);
    /* The peer address is inside the TUN subnet so ConnMan's system DNS
     * forwards queries into Mihomo instead of the physical LAN resolver. */
    if (r >= 0)
        r = vpn_provider_set_nameservers(p, "198.18.0.2");
    fprintf(stderr, "sailproxy-vpn: notify address/DNS result=%d\n", r);
    return r < 0 ? 6 : 3; /* VPN_STATE_FAILURE : VPN_STATE_CONNECT */
}

static int sp_connect(struct vpn_provider *p, struct connman_task *t,
                      const char *ifname, provider_cb cb, const char *sender,
                      void *data) {
    (void)cb;
    (void)sender;
    (void)data;

    if (!valid_root_exec(SP_CORE_BIN) || !valid_root_exec(SP_HANDOVER_BIN) ||
        !valid_root_exec(SP_TASK_BIN)) {
        fprintf(stderr, "sailproxy-vpn: executable validation failed\n");
        return -EPERM;
    }

    if (!p || !t || !ifname || if_nametoindex(ifname) == 0) {
        fprintf(stderr, "sailproxy-vpn: invalid task or tun interface\n");
        return -EINVAL;
    }

    const char *stage = vpn_provider_get_string(p, "Host");
    if (!valid_stage_path(stage)) {
        fprintf(stderr, "sailproxy-vpn: invalid staging Host path\n");
        return -EINVAL;
    }

    struct stat st;
    if (lstat(stage, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "sailproxy-vpn: staging dir unavailable (%s)\n", stage);
        return -ENOENT;
    }

    if (connman_task_add_argument(t, ifname, NULL) < 0 ||
        connman_task_add_argument(t, stage, NULL) < 0) {
        fprintf(stderr, "sailproxy-vpn: failed to attach task arguments\n");
        return -EIO;
    }

    if (connman_task_run(t, vpn_died, p, NULL, NULL, NULL) < 0) {
        fprintf(stderr, "sailproxy-vpn: failed to launch task\n");
        return -EIO;
    }

    int ar = apply_tun_ip(p);
    fprintf(stderr, "sailproxy-vpn: task launched iface=%s addr_rc=%d\n",
            ifname, ar);
    return ar < 0 ? -EIO : -EINPROGRESS;
}

static int sp_error_code(struct vpn_provider *p, int exit_code) {
    (void)p;
    (void)exit_code;
    return 3; /* VPN_PROVIDER_ERROR_CONNECT_FAILED */
}

static bool sp_uses_agent(struct vpn_provider *p) {
    (void)p;
    return false;
}

static const struct vpn_driver driver = {
    .notify = sp_notify,
    .connect = sp_connect,
    .error_code = sp_error_code,
    .uses_vpn_agent = sp_uses_agent,
};

static const char plugin_name[] = "sailproxy";

static int sp_init(void) {
    return vpn_register(plugin_name, &driver, SP_TASK_BIN);
}

static void sp_exit(void) {
    vpn_unregister(plugin_name);
}

__attribute__((visibility("default")))
struct connman_plugin_desc connman_plugin_desc = {
    plugin_name,
    "SailProxy VPN provider",
    "1.40",
    0,
    sp_init,
    sp_exit,
    NULL,
    NULL,
    1
};
