/*
 * Router-free AP mode (FINDINGS.md section 8): the Vita is its own Wi-Fi access point.
 *
 *   1. ux0:data/VitaPlay/ap_trigger.txt asks the vitauap kernel plugin to raise the SoftAP.
 *      It has to happen after this app is running: launching an app while the AP is up
 *      kernel-panics, so the app starts first and the AP comes up underneath it. The plugin
 *      confirms with ap_ready.txt.
 *   2. wlan0 is addressed and brought up through the SceNetPs syscalls, bypassing the station
 *      connection manager (it panics in AP mode).
 *   3. A minimal DHCP server hands the iPhone 192.168.5.2. If the phone completes DHCP the
 *      downlink (Vita -> phone) works - that is the open item this test measures.
 *
 * Requires an unsafe eboot (SceNetPs import and the privileged port 67).
 */
#include "common.h"
#include "apmode.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/net/net_syscalls.h>
#include <taihen.h>

#define TRIGGER APP_DIR "/ap_trigger.txt"
#define READY   APP_DIR "/ap_ready.txt"
#define PASSFILE APP_DIR "/ap_pass.txt" /* WPA2 passphrase for the AP plugin; absent = open */

#define AP_IP       "192.168.5.1"
#define AP_SSID     "VitaPlay-CP"
#define AP_CHANNEL  6
#define AP_CLIENT   0xC0A80502u /* 192.168.5.2 */
/* Used when config.txt has no wifi_pass: iOS may refuse wireless CarPlay on an open network
 * (the working router setup was WPA2). wifi_security=0 in config.txt keeps the AP open. */
#define AP_PASS_DEFAULT "vitaplay1"

/* ifreq for the FreeBSD ioctl ABI the Vita stack follows: 16-byte name + 16-byte union. */
typedef struct {
    unsigned char len;    /* 16 */
    unsigned char family; /* AF_INET */
    unsigned short port;
    unsigned int addr;    /* network order */
    char zero[8];
} ap_sin;
typedef struct {
    char name[16];
    union {
        ap_sin addr;
        short flags;
    } u;
} ap_ifreq;

#define SIOCSIFADDR    0x8020690cu
#define SIOCSIFFLAGS   0x80206910u
#define SIOCSIFNETMASK 0x80206916u
#define SIOCGIFFLAGS   0x40206911u /* _IOR('i', 17, ifreq) - FreeBSD (and the Vita stack) */
#define SIOCGIFADDR    0x4020690cu
#define SIOCGIFNETMASK 0x40206916u
#define IFF_UP         0x1
#define IFF_MULTICAST  0x8000

static int g_cfg_sock = -1;

/* Point the ioctl at wlan0 with the given address (or flags when addr4 == 0). */
static int wlan0_ioctl(unsigned code, const char *ip, short flags) {
    ap_ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.name, "wlan0", sizeof(ifr.name) - 1);
    if (ip) {
        unsigned a = inet_addr(ip);
        ifr.u.addr.len = sizeof(ap_sin);
        ifr.u.addr.family = AF_INET;
        ifr.u.addr.port = 0;
        memcpy(&ifr.u.addr.addr, &a, 4);
    } else {
        ifr.u.flags = flags;
    }
    int rc = sceNetSyscallIoctl(g_cfg_sock, code, &ifr);
    vp_log("AP: ioctl 0x%08x -> %d", code, rc);
    return rc;
}

/* The interface must be configured without the station connection manager (it panics in AP
 * mode), so use the SceNetPs syscalls and an ioctl socket from sceNetSyscallSocket - not
 * libc socket(), which lives in a different descriptor space. */
static int configure_wlan0(void) {
    g_cfg_sock = sceNetSyscallSocket("vitaplay-ap", AF_INET, SOCK_DGRAM, 0);
    if (g_cfg_sock < 0) {
        vp_log("AP: syscall socket failed 0x%08x", g_cfg_sock);
        return -1;
    }
    if (wlan0_ioctl(SIOCSIFADDR, AP_IP, 0) != 0) return -1;
    if (wlan0_ioctl(SIOCSIFNETMASK, "255.255.255.0", 0) != 0) return -1;
    /* IFF_MULTICAST matters for mDNS: without it the stack has no multicast route on
     * wlan0 and sendto(224.0.0.251) fails with EHOSTUNREACH. */
    if (wlan0_ioctl(SIOCSIFFLAGS, NULL, IFF_UP | IFF_MULTICAST) != 0) return -1;

    /* Read back what the stack thinks wlan0 is now: flags decide whether it will
     * route broadcasts here, and addr/mask confirm the configuration stuck. */
    ap_ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.name, "wlan0", sizeof(ifr.name) - 1);
    int rc = sceNetSyscallIoctl(g_cfg_sock, SIOCGIFFLAGS, &ifr);
    vp_log("AP: wlan0 flags ioctl -> %d flags=0x%04x", rc, (unsigned)(unsigned short)ifr.u.flags);
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.name, "wlan0", sizeof(ifr.name) - 1);
    rc = sceNetSyscallIoctl(g_cfg_sock, SIOCGIFADDR, &ifr);
    vp_log("AP: wlan0 addr ioctl -> %d addr=%08x", rc, ifr.u.addr.addr);
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.name, "wlan0", sizeof(ifr.name) - 1);
    rc = sceNetSyscallIoctl(g_cfg_sock, SIOCGIFNETMASK, &ifr);
    vp_log("AP: wlan0 mask ioctl -> %d mask=%08x", rc, ifr.u.addr.addr);
    return 0;
}

/* Send one datagram to each kind of destination so the plugin's submit hook can
 * show which of them the stack actually hands to the wlan driver:
 *   255.255.255.255 - limited broadcast (what the DHCP server uses today)
 *   192.168.5.255   - subnet broadcast (must route via wlan0)
 *   224.0.0.1       - multicast (no ARP needed)
 *   192.168.5.2     - unicast (forces an ARP request first)
 * If only some appear at the driver, the drop is in the stack's routing. */
static void tx_probe(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { vp_log("AP: probe socket failed"); return; }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(67);
    a.sin_addr.s_addr = inet_addr(AP_IP);
    bind(s, (struct sockaddr *)&a, sizeof(a));
    static const char *dsts[] = { "255.255.255.255", "192.168.5.255", "224.0.0.1", "192.168.5.2" };
    for (unsigned i = 0; i < sizeof(dsts) / sizeof(dsts[0]); i++) {
        struct sockaddr_in d;
        memset(&d, 0, sizeof(d));
        d.sin_family = AF_INET;
        d.sin_port = htons(68);
        d.sin_addr.s_addr = inet_addr(dsts[i]);
        unsigned char msg[64];
        memset(msg, 0x41 + (int)i, sizeof(msg));
        int rc = sendto(s, msg, sizeof(msg), 0, (struct sockaddr *)&d, sizeof(d));
        vp_log("AP: probe sendto %s -> %d errno=%d", dsts[i], rc, rc < 0 ? errno : 0);
    }
    close(s);
}

/* ICMP echo probe: the only userspace way to prove the Wi-Fi path is bidirectional. A reply
 * means the phone received our frame and we received its reply; no reply means the downlink
 * (or ARP) is broken - which would explain why the iPhone never opens the AirPlay connection
 * even though it keeps talking iAP2 over Bluetooth. */
static unsigned short icmp_cksum(const unsigned char *d, int len) {
    unsigned int sum = 0;
    while (len > 1) {
        sum += (unsigned)((d[0] << 8) | d[1]);
        d += 2;
        len -= 2;
    }
    if (len) sum += (unsigned)(d[0] << 8);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (unsigned short)~sum;
}

static void ping_probe(int seq) {
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (s < 0) {
        vp_log("icmp: raw socket failed errno=%d (no privilege?)", errno);
        return;
    }
    struct timeval tv = { 2, 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    unsigned char pkt[16];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 8;                /* echo request */
    pkt[4] = 0x56; pkt[5] = 0x50; /* identifier */
    pkt[6] = (unsigned char)(seq >> 8);
    pkt[7] = (unsigned char)seq;
    unsigned short c = icmp_cksum(pkt, sizeof(pkt));
    pkt[2] = (unsigned char)(c >> 8);
    pkt[3] = (unsigned char)c;
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = inet_addr("192.168.5.2");
    if (sendto(s, pkt, sizeof(pkt), 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
        vp_log("icmp: sendto failed errno=%d", errno);
        close(s);
        return;
    }
    unsigned char buf[256];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    int n = recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
    if (n > 0)
        vp_log("icmp #%d: reply from %s (%d bytes) - Wi-Fi link is BIDIRECTIONAL", seq,
               inet_ntoa(from.sin_addr), n);
    else
        vp_log("icmp #%d: no reply (errno=%d) - the phone did not answer our packet", seq, errno);
    close(s);
}

static void *ping_thread(void *arg) {
    (void)arg;
    for (int seq = 1;; seq++) {
        /* 2 s cadence for the first two minutes: that window covers the Bluetooth connect and
         * the CarPlay handoff, and we need the exact second Wi-Fi goes quiet to tell which
         * event caused it. Slower afterwards to keep the log small. */
        sceKernelDelayThread((seq <= 60 ? 2 : 15) * 1000 * 1000);
        ping_probe(seq);
    }
    return NULL;
}

static int dhcp_reply(const unsigned char *req, int reqlen, unsigned char *out, int offer) {
    (void)reqlen;
    memset(out, 0, 300);
    out[0] = 2;      /* BOOTREPLY */
    out[1] = req[1]; /* htype */
    out[2] = req[2]; /* hlen */
    memcpy(out + 4, req + 4, 4);   /* xid */
    memcpy(out + 10, req + 10, 2); /* flags (keeps the broadcast bit) */
    out[16] = 192; out[17] = 168; out[18] = 5; out[19] = 2; /* yiaddr */
    out[20] = 192; out[21] = 168; out[22] = 5; out[23] = 1; /* siaddr */
    memcpy(out + 28, req + 28, 16); /* chaddr */
    out[236] = 0x63; out[237] = 0x82; out[238] = 0x53; out[239] = 0x63;
    int o = 240;
    out[o++] = 53; out[o++] = 1; out[o++] = offer ? 2 : 5; /* OFFER / ACK */
    out[o++] = 54; out[o++] = 4; out[o++] = 192; out[o++] = 168; out[o++] = 5; out[o++] = 1;
    out[o++] = 51; out[o++] = 4; out[o++] = 0; out[o++] = 0; out[o++] = 0x00; out[o++] = 0x78; /* 120 s:
        short on purpose - the phone renews often, and each renewal proves the Wi-Fi downlink
        still delivers our replies in both directions */
    out[o++] = 1; out[o++] = 4; out[o++] = 255; out[o++] = 255; out[o++] = 255; out[o++] = 0;
    out[o++] = 3; out[o++] = 4; out[o++] = 192; out[o++] = 168; out[o++] = 5; out[o++] = 1; /* router */
    out[o++] = 6; out[o++] = 4; out[o++] = 192; out[o++] = 168; out[o++] = 5; out[o++] = 1; /* dns */
    out[o++] = 28; out[o++] = 4; out[o++] = 192; out[o++] = 168; out[o++] = 5; out[o++] = 255;
    out[o++] = 255; /* end */
    return o;
}

/*
 * Minimal DHCP server. The important part is the log: a DISCOVER proves uplink works, and a
 * REQUEST after our OFFER proves the phone actually received the downlink frame.
 */
static void *dhcp_thread(void *arg) {
    (void)arg;
    int rx = socket(AF_INET, SOCK_DGRAM, 0);
    if (rx < 0) { vp_log("AP: dhcp rx socket failed"); return NULL; }
    int one = 1;
    setsockopt(rx, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(rx, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(67);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(rx, (struct sockaddr *)&a, sizeof(a)) < 0) {
        vp_log("AP: dhcp bind :67 failed");
        return NULL;
    }

    /* TX socket bound to the AP address so broadcasts leave through wlan0. */
    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(tx, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(tx, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(67);
    a.sin_addr.s_addr = inet_addr(AP_IP);
    if (bind(tx, (struct sockaddr *)&a, sizeof(a)) < 0) {
        a.sin_port = 0;
        if (bind(tx, (struct sockaddr *)&a, sizeof(a)) < 0) tx = rx;
    }
    vp_log("AP: DHCP server waiting on :67");

    unsigned char buf[576], out[576];
    struct sockaddr_in bcast;
    memset(&bcast, 0, sizeof(bcast));
    bcast.sin_family = AF_INET;
    bcast.sin_port = htons(68);
    bcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);

    for (;;) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int n = recvfrom(rx, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
        if (n < 240 || buf[0] != 1) continue; /* BOOTREQUEST only */
        int msgtype = 0;
        unsigned requested = 0, server_id = 0;
        const unsigned char *opt = buf + 240, *end = buf + n;
        while (opt + 1 < end && *opt != 255) {
            int code = opt[0];
            if (code == 0) { opt++; continue; }
            int l = opt[1];
            if (opt + 2 + l > end) break;
            if (code == 53 && l >= 1) msgtype = opt[2];
            if (code == 50 && l == 4) memcpy(&requested, opt + 2, 4);
            if (code == 54 && l == 4) memcpy(&server_id, opt + 2, 4);
            opt += 2 + l;
        }
        /* src tells a RENEW (unicast from its address) from a REBIND (broadcast); a REQUEST that
         * keeps repeating with the same requested-ip means the phone never saw our ACK. */
        struct in_addr src = from.sin_addr;
        unsigned req_h = ntohl(requested), srv_h = ntohl(server_id);
        if (msgtype != 1 && msgtype != 3) continue; /* DISCOVER or REQUEST */
        int len = dhcp_reply(buf, n, out, msgtype == 1);
        int sent = sendto(tx, out, len, 0, (struct sockaddr *)&bcast, sizeof(bcast));
        int e1 = sent < 0 ? errno : 0;
        /* Same reply to the subnet broadcast too: that address is guaranteed to
         * route via wlan0, while 255.255.255.255 may follow another interface. */
        struct sockaddr_in bcast2 = bcast;
        bcast2.sin_addr.s_addr = inet_addr("192.168.5.255");
        int sent2 = sendto(tx, out, len, 0, (struct sockaddr *)&bcast2, sizeof(bcast2));
        vp_log("AP: DHCP %s from %02x:%02x:%02x:%02x:%02x:%02x src=%s -> %s 192.168.5.2 "
               "(255.255.255.255=%d/%d  192.168.5.255=%d/%d req=%u.%u.%u.%u srv=%u.%u.%u.%u)",
               msgtype == 1 ? "DISCOVER" : "REQUEST", buf[28], buf[29], buf[30], buf[31], buf[32],
               buf[33], inet_ntoa(src), msgtype == 1 ? "OFFER" : "ACK", sent, e1, sent2,
               sent2 < 0 ? errno : 0, req_h >> 24, (req_h >> 16) & 255, (req_h >> 8) & 255,
               req_h & 255, srv_h >> 24, (srv_h >> 16) & 255, (srv_h >> 8) & 255, srv_h & 255);
    }
    return NULL;
}

/* Load the AP bring-up kernel plugin ourselves. This guarantees the app-first order (the AP
 * must come up under a running app) and needs no boot config.txt entry. If an instance is
 * already resident (boot-loaded), the plugin's singleton check keeps the extra one inert, so
 * the result is logged and never fatal. */
static void load_ap_plugin(void) {
    static const char *paths[] = {
        "ux0:app/VPLY00001/vitauap.skprx",
        "ux0:data/VitaPlay/vitauap.skprx",
        "ux0:tai/vitauap.skprx",
    };
    for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        SceUID mod = taiLoadStartKernelModule(paths[i], 0, NULL, 0);
        vp_log("AP: taiLoadStartKernelModule(%s) = 0x%08x", paths[i], (unsigned)mod);
        if (mod >= 0) return;
    }
    vp_log("AP: could not load the plugin; using a boot-loaded instance if present");
}

int apmode_start(void) {
    /* Security for the AP: WPA2 with the configured passphrase (or a default), unless
     * config.txt sets wifi_security=0. The plugin reads it from ap_pass.txt, so it must be on
     * disk before the trigger; the 0x5703/0x4301 handoff later describes the same network. */
    if (!g_config.wifi_pass[0] && g_config.wifi_security != 0)
        snprintf(g_config.wifi_pass, sizeof(g_config.wifi_pass), "%s", AP_PASS_DEFAULT);
    if (g_config.wifi_pass[0]) {
        FILE *pf = fopen(PASSFILE, "w");
        if (pf) { fputs(g_config.wifi_pass, pf); fclose(pf); }
        else g_config.wifi_pass[0] = 0;
    }
    if (!g_config.wifi_pass[0]) sceIoRemove(PASSFILE);
    vp_log("AP: network security %s", g_config.wifi_pass[0] ? "wpa2" : "open");

    /* Drop any stale handshake files, then ask the plugin to raise the AP. */
    load_ap_plugin();
    sceIoRemove(READY);
    FILE *f = fopen(TRIGGER, "w");
    if (!f) { vp_log("AP: cannot write %s", TRIGGER); return -1; }
    fprintf(f, "go %llu\n", (unsigned long long)now_us());
    fclose(f);

    int ready = 0;
    /* Up to 70 s: the plugin retries SYS_CONFIG while the firmware initializes, and the
     * bring-up itself takes a while. */
    for (int i = 0; i < 280 && !ready; i++) {
        SceIoStat st;
        memset(&st, 0, sizeof(st));
        ready = sceIoGetstat(READY, &st) >= 0;
        if (!ready) sceKernelDelayThread(250000);
    }
    if (!ready) {
        sceIoRemove(TRIGGER); /* the plugin must not raise the AP after we gave up */
        SceIoStat st;
        memset(&st, 0, sizeof(st));
        bool plugin_ran = sceIoGetstat(APP_DIR "/softap.log", &st) >= 0;
        vp_log(plugin_ran ? "AP: plugin loaded but no answer in time; see softap.log"
                          : "AP: plugin did not answer (is vitauap.skprx loaded?)");
        return -1;
    }
    char line[64] = "";
    if ((f = fopen(READY, "r"))) {
        if (!fgets(line, sizeof(line), f)) line[0] = 0;
        fclose(f);
    }
    vp_log("AP: plugin says %s", line);
    int cfg = -1, start = -1, sec = -1;
    sscanf(line, "config=%d start=%d sec=%d", &cfg, &start, &sec);
    if (cfg != 0 || start != 0) {
        vp_log("AP: bring-up failed (config=%d start=%d)", cfg, start);
        return -1;
    }

    if (configure_wlan0() != 0) {
        vp_log("AP: wlan0 configuration failed");
        return -1;
    }
    tx_probe();
    spawn_thread(ping_thread, NULL); /* periodic reachability probe of the phone */

    /* The handoff must describe the AP exactly as the plugin raised it. sec= is what the
     * plugin actually configured; without it (older plugin) assume the passphrase won. */
    snprintf(g_config.wifi_ssid, sizeof(g_config.wifi_ssid), "%s", AP_SSID);
    if (sec == 0) {
        g_config.wifi_security = 0;
        g_config.wifi_pass[0] = 0;
    } else {
        g_config.wifi_security = g_config.wifi_pass[0] ? 2 : 0; /* WPA2 or open */
    }
    g_config.wifi_channel = AP_CHANNEL;
    snprintf(g_config.ip, sizeof(g_config.ip), "%s", AP_IP);

    if (spawn_thread(dhcp_thread, NULL) != 0) {
        vp_log("AP: could not start the DHCP server");
        return -1;
    }
    return 0;
}
