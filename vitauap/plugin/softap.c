/*
 * softap: bring the Vita's Wi-Fi up as an access point (uAP) by driving SceWlanBt's command path.
 *
 * Background: the wlanuap probe proved the Robin firmware answers UAP_SYS_CONFIG (0x00b0 -> 0x80b0),
 * i.e. the chip firmware has a real AP-mode handler. This plugin takes the next step: send the
 * canonical minimal uAP bring-up sequence and watch the firmware's result status.
 *
 * ORDERING: launching an app while the AP is already up kernel-panics, so this plugin never raises
 * the AP on its own. The VitaPlay app (already running) writes ux0:data/VitaPlay/ap_trigger.txt; we
 * accept it only when it is newer than the app's log.txt (proof the app is running now) and recent,
 * then raise the AP underneath it and answer with ap_ready.txt.
 *
 * Sequence (standard Marvell/mwifiex uAP):
 *   0. patch the bss_type byte the driver forces to 0 in its send functions (see OFF_BSS_*)
 *   1. UAP_SYS_CONFIG (0x00b0), action=SET, with TLVs: SSID, BCAST_SSID, CHANNELBANDLIST,
 *      ENCRY_PROTOCOL=NO_SECURITY (open network for this first milestone).
 *   2. UAP_BSS_START (0x00b1), empty body.
 * We log every response's command code (msg+4) AND result status word (msg+0xa) so we can see
 * whether each step actually SUCCEEDED (result==0), not just that it was recognized.
 *
 * Wire framing (SceWlanBt cmd buffer == Marvell SDIO): len@+0, type@+2=1(CMD), command@+4,
 * size@+6, seq@+8, result@+0xa, body@+0xc. We write the body at node's payload (cmdbuf+0xc) and
 * call enqueue(adapter,node,opcode,bodylen); the driver fills the header.
 *
 * Command path (SceWlanBt seg0, FW 3.65; base ASLR-moved, offsets stable):
 *   sub_02954(adapter,size)            -> cmd node; node[8] = payload ptr (cmdbuf+0xc)
 *   sub_02db4(adapter,node,opcode,len) -> fills header + queues
 *   sub_01cd4(adapter,msg,len,...)     -> firmware-response handler; code@msg+4, result@msg+0xa
 *
 * SAFETY: this takes the Wi-Fi interface into AP mode. Run with Wi-Fi ENABLED but NOT connected to
 * any network. Do not join a network while it runs. A reboot restores normal Wi-Fi.
 */
#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/io/fcntl.h>
#include <psp2kern/io/stat.h>
#include <stdarg.h>
#include <stdint.h>
#include <taihen.h>

#define DIR "ux0:data/VitaPlay"
#define LOG DIR "/softap.log"
#define TRIGGER DIR "/ap_trigger.txt"
#define READY DIR "/ap_ready.txt"
#define APPLOG DIR "/log.txt"
#define PASSFILE DIR "/ap_pass.txt" /* WPA2 passphrase, written by the app before the trigger */

#define OFF_ALLOC   0x2954
#define OFF_ENQUEUE 0x2db4
#define OFF_RESP    0x1cd4
#define OFF_SUBMIT  0x2f44
#define OFF_DATA_TX 0xb8e8 /* Wake-on-WLAN magic-packet TX (only caller 0x71f4) */
#define OFF_WORKER  0x2360 /* SDIO data-packet TX worker (builds the TxPD at 0x24b4) */
#define OFF_TXPD_PATCH 0x24b4

/*
 * 16-byte patch at SceWlanBt seg0+0x24b4 (inside the sub_02360 data TX worker).
 *
 * Original:
 *   24b4:  mov.w  r1, #16          (4f f0 10 01)
 *   24b8:  strh.w r1, [r8, #8]     (a8 f8 08 10 - txpd->tx_pkt_offset = 16)
 *   24bc:  movw   r3, #65534       (4f f6 fe 73)
 *   24c0:  strb.w r6, [r8, #16]    (88 f8 10 60)
 *
 * Patched:
 *   24b4:  movs   r1, #16          (10 21)
 *   24b6:  strh.w r1, [r8, #8]     (a8 f8 08 10)
 *   24ba:  movs   r1, #1           (01 21 - MWIFIEX_BSS_TYPE_UAP)
 *   24bc:  strb.w r1, [r8, #4]     (88 f8 04 10 - txpd->bss_type = 1)
 *   24c0:  mvns   r3, r1           (cb 43)
 *   24c2:  nop                    (00 bf)
 *
 * The worker memsets the TxPD, leaving bss_type = 0 (STA). While the uAP is running
 * the firmware discards every frame tagged as STA, so DHCP OFFER/ACK (and later all
 * AirPlay traffic) never leave the chip. Stamping bss_type = 1 on every outgoing
 * data frame routes it to the uAP BSS - proven by a DHCP handshake completing
 * (DISCOVER -> OFFER -> REQUEST -> ACK) on this hardware.
 */
static const unsigned char g_txpd_patch[16] = {
    0x10, 0x21,
    0xa8, 0xf8, 0x08, 0x10,
    0x01, 0x21,
    0x88, 0xf8, 0x04, 0x10,
    0xcb, 0x43,
    0x00, 0xbf
};

/* mwifiex host command IDs */
#define CMD_UAP_SYS_CONFIG 0x00b0
#define CMD_UAP_BSS_START  0x00b1
#define CMD_UAP_BSS_STOP   0x00b2

#define ACT_GEN_SET 0x0001

/* uAP TLV type IDs (PROPRIETARY_TLV_BASE_ID = 0x0100) */
#define TLV_UAP_MAC_ADDRESS 0x012b
#define TLV_UAP_SSID        0x0000
#define TLV_UAP_BCAST_SSID  0x0130
#define TLV_CHANNELBANDLIST 0x012a
#define TLV_UAP_ENCRY_PROTO 0x0140
#define TLV_UAP_AKMP        0x0141
#define TLV_UAP_WPA_PASSPHRASE 0x013c
#define TLV_PWK_CIPHER      0x0191
#define TLV_GWK_CIPHER      0x0192

/* encryption protocol bitmask */
#define PROTOCOL_NO_SECURITY 0x01
#define PROTOCOL_WPA2        0x20

/* AKMP / cipher values (mwifiex fw.h) */
#define KEY_MGMT_PSK    0x02
#define CIPHER_AES_CCMP 0x08

/* ---- AP parameters ---- */
#define AP_SSID    "VitaPlay-CP"
#define AP_SSID_LEN 11
#define AP_CHANNEL  6
#define AP_BAND     0x00   /* 2.4 GHz */

/* A trigger older than this is stale (a leftover from a crashed run). */
#define TRIGGER_POLL_US 250000

typedef void *(*alloc_fn)(void *adapter, int size);
typedef int (*enqueue_fn)(void *adapter, void *node, int opcode, int len);

static alloc_fn g_alloc;
static enqueue_fn g_enqueue;
static tai_hook_ref_t g_enq_ref, g_resp_ref, g_sub_ref, g_dtx_ref;
static SceUID g_enq_hook = -1, g_resp_hook = -1, g_sub_hook = -1, g_dtx_hook = -1;
static SceUID g_worker = -1;
static SceUID g_txpd_inject = -1; /* taiInjectData handle for the TxPD bss_type patch */
static SceUID g_modid; /* SceWlanBt module id (seg0 offsets are relative to it) */
static volatile void *g_adapter;
static volatile int g_exiting;

/* response ring: packs code (hi 16) | result (lo 16); g_dump keeps the first bytes of the
 * message so the log can show what an unknown event actually carries. */
#define RING_SIZE 256
#define DUMP_WORDS 6
static volatile unsigned g_ring[RING_SIZE];
static volatile unsigned g_dump[RING_SIZE][DUMP_WORDS];
static volatile unsigned g_rw, g_rr;
static volatile unsigned g_enq_count;
static volatile unsigned g_tx_count;
static volatile unsigned g_dtx_count;

static void logln(const char *fmt, ...) {
    char line[224];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(line) - 2) n = (int)sizeof(line) - 2;
    line[n++] = '\n';
    SceUID fd = ksceIoOpen(LOG, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_APPEND, 0666);
    if (fd < 0) return;
    ksceIoWrite(fd, line, n);
    ksceIoClose(fd);
}

static int hk_enqueue(void *adapter, void *node, int opcode, int len) {
    if (!g_adapter) g_adapter = adapter;
    unsigned n = g_enq_count;
    g_enq_count = n + 1;
    if (n < 64) {
        /* Header as the caller left it, BEFORE the driver masks the bss byte. */
        unsigned char *cmdbuf = node ? *(unsigned char **)((char *)node + 4) : NULL;
        if (cmdbuf)
            logln("  enq #%u opcode=0x%04x len=%d seq=%02x bss=%02x %02x %02x", n, opcode, len,
                  cmdbuf[8], cmdbuf[9], cmdbuf[10], cmdbuf[11]);
        else
            logln("  enq #%u opcode=0x%04x len=%d (no cmdbuf)", n, opcode, len);
    }
    return TAI_CONTINUE(int, g_enq_ref, adapter, node, opcode, len);
}

static int hk_resp(void *adapter, void *msg, int len, int a3) {
    if (msg) {
        unsigned code = *(unsigned short *)((char *)msg + 4);
        unsigned res  = *(unsigned short *)((char *)msg + 0xa);
        unsigned w = g_rw, slot = w & (RING_SIZE - 1);
        g_ring[slot] = (code << 16) | res;
        int n = len > 0 ? len : 0;
        if (n > DUMP_WORDS * 4) n = DUMP_WORDS * 4;
        unsigned char tmp[DUMP_WORDS * 4];
        for (int i = 0; i < (int)sizeof(tmp); i++) tmp[i] = i < n ? ((unsigned char *)msg)[i] : 0;
        for (int i = 0; i < DUMP_WORDS; i++)
            memcpy((void *)&g_dump[slot][i], tmp + i * 4, 4);
        g_rw = w + 1;
    }
    return TAI_CONTINUE(int, g_resp_ref, adapter, msg, len, a3);
}

static unsigned rdword(const unsigned char *p, int len, int off) {
    unsigned v = 0;
    if (off >= 0 && off + 4 <= len) memcpy(&v, p + off, 4);
    return v;
}

/* ---- runtime map of the driver <-> net-stack interface ----
 * The stack calls into SceWlanBt (and SceWlanBt calls back) through function
 * pointers stored in module data, so the names are stripped but the POINTERS
 * are not: scan the segments of SceNetPs (and SceWlanBt's own data segment) for
 * words that fall inside SceWlanBt's text range, and dump the callback tables
 * around the adapter. That tells us which driver functions the stack knows -
 * including the netdev transmit entry - so we can hook the right one. */
#define SCAN_CAP 300
static unsigned g_seg0_lo, g_seg0_hi;
static unsigned g_scan_hits;

static void scan_words(const char *tag, int segidx, const void *seg, unsigned memsz) {
    const unsigned *p = (const unsigned *)seg;
    for (unsigned i = 0; i < memsz / 4; i++) {
        unsigned v = p[i];
        if (v >= g_seg0_lo && v < g_seg0_hi) {
            if (g_scan_hits < SCAN_CAP)
                logln("  %s seg%d +0x%05x -> drv+0x%05x", tag, segidx, i * 4, v - g_seg0_lo);
            g_scan_hits++;
        }
    }
}

static void scan_module(const char *name, int min_seg) {
    tai_module_info_t info;
    info.size = sizeof(info);
    if (taiGetModuleInfoForKernel(KERNEL_PID, name, &info) < 0) {
        logln("scan: module '%s' not found", name);
        return;
    }
    SceKernelModuleInfo mi;
    memset(&mi, 0, sizeof(mi));
    mi.size = sizeof(mi);
    if (ksceKernelGetModuleInfo(KERNEL_PID, info.modid, &mi) < 0) {
        logln("scan: '%s' module info failed", name);
        return;
    }
    unsigned before = g_scan_hits;
    int segs = 0;
    for (int s = min_seg; s < 4; s++) {
        if (!mi.segments[s].memsz) continue;
        scan_words(name, s, mi.segments[s].vaddr, mi.segments[s].memsz);
        segs++;
    }
    logln("scan: '%s' segs=%d -> %u pointers into SceWlanBt", name, segs,
          g_scan_hits - before);
}

static void dump_words(const char *tag, const void *base, int lo, int hi) {
    if (!base) { logln("  %s: null", tag); return; }
    const unsigned char *b = (const unsigned char *)base;
    for (int off = lo; off < hi; off += 4) {
        unsigned v;
        memcpy(&v, b + off, 4);
        if (!v) continue;
        if (v >= g_seg0_lo && v < g_seg0_hi)
            logln("  %s+0x%03x = %08x  (drv+0x%05x)", tag, off, v, v - g_seg0_lo);
        else
            logln("  %s+0x%03x = %08x", tag, off, v);
    }
}

/* Dump the interesting parts of the two per-interface structs: the queues and
 * adapter handle, the method table at +0x630 the RX glue lives in, and the
 * state word at card+0x704. */
static void dump_tables(void) {
    void *priv = (void *)g_adapter;
    void *card = priv ? *(void **)((char *)priv + 0x28) : 0;
    logln("tables: priv=%p card=%p", priv, card);
    dump_words("priv", priv, 0x60, 0xb0);
    dump_words("priv", priv, 0x620, 0x720);
    dump_words("card", card, 0x620, 0x720);
}

/* Every host->firmware transfer (commands, firmware download AND data frames) ends up in
 * sub_02f44(priv, node, a2, a3): it fills the SDIO buffer header at node->cmdbuf (node+4) and
 * rings the doorbell. Hooking it at entry shows the header BEFORE the driver masks the
 * bss_type nibble (cmdbuf[9]), so we can tell which BSS a data frame is addressed to, and
 * whether the DHCP OFFER even gets this far. For each submit we log the header, and when the
 * buffer carries an IPv4 broadcast (the OFFER) we also log its UDP ports. */
static int hk_submit(void *priv, void *node, int a2, int a3) {
    unsigned n = g_tx_count++;
    const unsigned char *d = node ? *(const unsigned char **)((char *)node + 4) : 0;
    if (d && n < 400) {
        int blen = d[6] | (d[7] << 8);          /* total buffer length the driver set */
        int lim = blen > 12 && blen < 1600 ? blen - 12 : 200;
        /* Any Ethernet header (IPv4 / ARP / IPv6), not just the DHCP broadcast: an ARP
         * request from the stack also proves the transmit path works end to end. */
        int eth = -1;
        unsigned et = 0;
        for (int i = 12; i + 14 <= 12 + lim; i++) {
            unsigned t = ((unsigned)d[i+12] << 8) | d[i+13];
            if ((t == 0x0800 || t == 0x0806 || t == 0x86dd) &&
                (d[i] | d[i+1] | d[i+2] | d[i+3] | d[i+4] | d[i+5]) != 0) {
                eth = i; et = t;
                break;
            }
        }
        if (eth >= 0 || n < 24) {
            unsigned ra = (unsigned)__builtin_return_address(0);
            unsigned sport = 0, dport = 0;
            if (eth >= 0 && et == 0x0800) {
                sport = ((unsigned)d[eth+34] << 8) | d[eth+35];
                dport = ((unsigned)d[eth+36] << 8) | d[eth+37];
            }
            logln("SUB#%u ra=%08x a2=%d a3=%d hdr=%02x%02x %02x%02x %02x%02x seq=%02x bss=%02x "
                  "eth@%d et=%04x udp=%u>%u | %08x %08x %08x %08x",
                  n, ra, a2, a3, d[0], d[1], d[2], d[3], d[4], d[5], d[8], d[9], eth, et, sport,
                  dport, rdword(d, blen, 12), rdword(d, blen, 16), rdword(d, blen, 20),
                  rdword(d, blen, 24));
        }
    }
    return TAI_CONTINUE(int, g_sub_ref, priv, node, a2, a3);
}

/* Data TX from the host stack enters sub_0b8e8(adapter, desc, len): it sends two 0x28 host
 * commands around the frame, then 0x3a3c(priv, desc, len) which builds the TxPD and submits it.
 * Hooking it at entry shows whether an app frame (e.g. the DHCP OFFER) reaches SceWlanBt at all,
 * what interface state the driver sees (priv+0x704, desc+0x4c/0xbf), and the return code that
 * tells us which internal check rejected it. Payload layout in the descriptor: data at +0x98
 * (length +0x94), 6 header bytes at +0xb8; we scan the payload for an Ethernet broadcast frame. */
static int hk_data_tx(void *adapter, void *desc, int len) {
    unsigned n = g_dtx_count++;
    if (n < 80) {
        void *priv = adapter ? *(void **)adapter : 0;
        unsigned st = priv ? *(unsigned *)((char *)priv + 0x704) : 0;
        const unsigned char *d = (const unsigned char *)desc;
        unsigned ra = (unsigned)__builtin_return_address(0);
        if (d) {
            unsigned f4c = d[0x4c] | (d[0x4d] << 8);
            int dlen = d[0x94] | (d[0x95] << 8) | (d[0x96] << 16) | ((unsigned)d[0x97] << 24);
            const unsigned char *p = d + 0x98;
            int lim = dlen > 0 && dlen < 200 ? dlen : 64;
            int eth = -1;
            for (int i = 0; i + 14 <= lim; i++)
                if (p[i] == 0xff && p[i+1] == 0xff && p[i+2] == 0xff && p[i+3] == 0xff &&
                    p[i+4] == 0xff && p[i+5] == 0xff && p[i+12] == 0x08 && p[i+13] == 0x00) {
                    eth = i;
                    break;
                }
            unsigned sport = 0, dport = 0, proto = 0;
            if (eth >= 0 && eth + 38 <= lim) {
                proto = p[eth + 23];
                sport = (p[eth + 34] << 8) | p[eth + 35];
                dport = (p[eth + 36] << 8) | p[eth + 37];
            }
            logln("DTX#%u ra=%08x len=%d st=%08x f4c=%04x bf=%02x dlen=%d mac=%02x:%02x:%02x:%02x:%02x:%02x "
                  "eth@%d proto=%u udp=%u>%u | %08x %08x %08x",
                  n, ra, len, st, f4c, d[0xbf], dlen, d[0xb8], d[0xb9], d[0xba], d[0xbb], d[0xbc],
                  d[0xbd], eth, proto, sport, dport, rdword(p, lim, 0), rdword(p, lim, 4),
                  rdword(p, lim, 8));
        } else {
            logln("DTX#%u ra=%08x len=%d st=%08x desc=NULL", n, ra, len, st);
        }
    }
    int rc = TAI_CONTINUE(int, g_dtx_ref, adapter, desc, len);
    if (n < 80) logln("DTX#%u -> rc=0x%08x", n, (unsigned)rc);
    return rc;
}

/* Append a TLV (type,len + payload) to buf at *off; returns pointer to the value area. */
static unsigned char *put_tlv(unsigned char *buf, int *off, unsigned type, unsigned vlen) {
    buf[*off + 0] = type & 0xff;
    buf[*off + 1] = (type >> 8) & 0xff;
    buf[*off + 2] = vlen & 0xff;
    buf[*off + 3] = (vlen >> 8) & 0xff;
    unsigned char *v = buf + *off + 4;
    *off += 4 + (int)vlen;
    return v;
}

/*
 * Send one command. The driver's enqueue (sub_02db4) force-zeroes cmdbuf[9] (the seq_num high
 * byte = bss_num/bss_type), so it always addresses the STA engine. Before the bss patch we
 * re-stamp cmdbuf[9] = 0x10 (bss_type=uAP) AFTER enqueue returns, before the send-worker DMAs
 * the buffer, with a tight re-write spin to cover the window. Once the send functions are
 * patched the driver stamps bss_type itself and the spin is a harmless repeat.
 * bss9=0x00 -> STA, 0x10 -> uAP (bss_type=1). Returns the enqueue rc.
 */
static int send_cmd(int opcode, const unsigned char *body, int bodylen, unsigned bss9) {
    void *node = g_alloc((void *)g_adapter, bodylen > 8 ? bodylen : 8);
    if (!node) { logln("  alloc failed for cmd 0x%04x", opcode); return -1; }
    unsigned char *cmdbuf  = *(unsigned char **)((char *)node + 4);
    unsigned char *payload = *(unsigned char **)((char *)node + 8);
    if (!payload) { logln("  null payload for cmd 0x%04x", opcode); return -1; }
    for (int i = 0; i < bodylen; i++) payload[i] = body ? body[i] : 0;
    int rc = g_enqueue((void *)g_adapter, node, opcode, bodylen);
    /* The driver's send path force-zeroes the bss byte, so re-stamp it during the enqueue->DMA
     * race. Only OUR uAP commands get 0x10 - stamping every command would feed station traffic
     * to the uAP engine and it rejects the following SYS_CONFIG (result=1). */
    if (bss9 && cmdbuf) {
        for (int i = 0; i < 2000; i++) cmdbuf[9] = (unsigned char)bss9; /* win the race to the DMA */
        logln("  (stamped bss_type: cmdbuf[9]=0x%02x readback=0x%02x)", bss9, cmdbuf[9]);
    }
    return rc;
}

/* Drain the response ring for `ms` ms. Returns the result status of want_code if seen (>=0),
 * else -1. If verbose, logs EVERY response code (to catch association/event traffic when a
 * client joins); otherwise logs only want_code and uAP-range (0xb0..0xb2) codes. */
static int watch(int ms, unsigned want_code, int verbose) {
    int result = -1;
    for (int t = 0; t < ms / 100 && !g_exiting; t++) {
        while (g_rr != g_rw) {
            unsigned slot = g_rr & (RING_SIZE - 1);
            unsigned e = g_ring[slot]; g_rr++;
            unsigned code = e >> 16, res = e & 0xffff;
            if (code == want_code) {
                result = (int)res;
                logln("  <= resp 0x%04x result=%u  %s", code, res,
                      res == 0 ? "*** SUCCESS ***" : "(nonzero = firmware rejected)");
            } else if (verbose) {
                logln("  <= resp 0x%04x result=%u [%08x %08x %08x %08x %08x %08x]", code, res,
                      g_dump[slot][0], g_dump[slot][1], g_dump[slot][2], g_dump[slot][3],
                      g_dump[slot][4], g_dump[slot][5]);
            } else if ((code & 0xff) == 0xb0 || (code & 0xff) == 0xb1 || (code & 0xff) == 0xb2) {
                logln("  <= resp 0x%04x result=%u (uAP)", code, res);
            }
        }
        ksceKernelDelayThread(100000);
    }
    return result;
}

#define BSS9_UAP 0x10  /* seq_num high byte: bss_num=0, bss_type=1 (UAP) */

/* WPA2 passphrase for the AP, read from ap_pass.txt (written by the app before the trigger).
 * Empty/short = open network. 8..63 bytes = WPA2-PSK with AES-CCMP. */
static char g_pass[64];
static int g_pass_len;

static void read_pass(void) {
    g_pass_len = 0;
    SceUID fd = ksceIoOpen(PASSFILE, SCE_O_RDONLY, 0);
    if (fd < 0) return;
    int n = ksceIoRead(fd, g_pass, sizeof(g_pass) - 1);
    ksceIoClose(fd);
    while (n > 0 && (g_pass[n - 1] == '\n' || g_pass[n - 1] == '\r' || g_pass[n - 1] == ' ')) n--;
    if (n < 0) n = 0;
    g_pass[n] = 0;
    g_pass_len = n >= 8 && n <= 63 ? n : 0;
}

/* Build a UAP_SYS_CONFIG SET body. variant 0 = full (SSID+BCAST+CHAN), variant 1 = minimal
 * (SSID only); both carry the security TLVs (open, or WPA2-PSK when a passphrase is loaded).
 * Returns body length. */
static int build_set(unsigned char *body, int variant) {
    int off = 0;
    body[off++] = ACT_GEN_SET & 0xff;
    body[off++] = (ACT_GEN_SET >> 8) & 0xff;
    {
        unsigned char *v = put_tlv(body, &off, TLV_UAP_SSID, AP_SSID_LEN);
        const char *s = AP_SSID;
        for (int i = 0; i < AP_SSID_LEN; i++) v[i] = (unsigned char)s[i];
    }
    if (variant == 0) {
        unsigned char *v = put_tlv(body, &off, TLV_UAP_BCAST_SSID, 1);
        v[0] = 1;
        v = put_tlv(body, &off, TLV_CHANNELBANDLIST, 2);
        v[0] = AP_BAND; v[1] = AP_CHANNEL;
    }
    if (g_pass_len) {
        /* WPA2-PSK, AES-CCMP, same TLVs mwifiex sends for a hostapd AP. key_mgmt_operation
         * stays 0: that asks the firmware to run the 4-way handshake itself. */
        unsigned char *v = put_tlv(body, &off, TLV_UAP_AKMP, 4);
        v[0] = KEY_MGMT_PSK; v[1] = 0; /* le16 key_mgmt */
        v[2] = 0; v[3] = 0;            /* le16 key_mgmt_operation */
        v = put_tlv(body, &off, TLV_PWK_CIPHER, 4);
        v[0] = PROTOCOL_WPA2; v[1] = 0; /* le16 proto */
        v[2] = CIPHER_AES_CCMP; v[3] = 0;
        v = put_tlv(body, &off, TLV_GWK_CIPHER, 2);
        v[0] = CIPHER_AES_CCMP; v[1] = 0;
        v = put_tlv(body, &off, TLV_UAP_WPA_PASSPHRASE, g_pass_len);
        for (int i = 0; i < g_pass_len; i++) v[i] = (unsigned char)g_pass[i];
    }
    {
        unsigned char *v = put_tlv(body, &off, TLV_UAP_ENCRY_PROTO, 2);
        v[0] = g_pass_len ? PROTOCOL_WPA2 : PROTOCOL_NO_SECURITY;
        v[1] = 0;
    }
    return off;
}

/* Try one SYS_CONFIG variant with uAP bss_type, log result. Returns 0 on success (result==0).
 * The command can be silently dropped while the firmware is still initializing (it answered
 * nothing in that window), so retry a few times before giving up. */
#define SYS_CONFIG_ATTEMPTS 4
static int try_config(int variant) {
    unsigned char body[256];
    int off = build_set(body, variant);
    for (int attempt = 0; attempt < SYS_CONFIG_ATTEMPTS && !g_exiting; attempt++) {
        logln("=> UAP_SYS_CONFIG (SET) variant=%d (%s, %s) body=%d bytes, bss_type=UAP attempt=%d",
              variant, variant == 0 ? "ssid+bcast+chan" : "minimal ssid",
              g_pass_len ? "wpa2-psk" : "open", off, attempt);
        int rc = send_cmd(CMD_UAP_SYS_CONFIG, body, off, BSS9_UAP);
        logln("   enqueue rc=%d; watching 5s for 0x80b0 ...", rc);
        int res = watch(5000, 0x80b0, 0);
        if (res >= 0) return res == 0 ? 0 : 1;
        logln("   (no 0x80b0 response; retrying in 2 s)");
        ksceKernelDelayThread(2000000);
    }
    return -1;
}

/* Seconds since the epoch for a calendar date (proleptic Gregorian, no timezone math:
 * FAT mtimes and the RTC local clock share the same local-time basis). */
static long long epoch_from(int year, int month, int day, int hour, int min, int sec) {
    long long y = year - (month <= 2);
    long long era = (y >= 0 ? y : y - 399) / 400;
    long long yoe = y - era * 400;
    long long doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    long long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long long days = era * 146097 + doe - 719468;
    return days * 86400 + hour * 3600 + min * 60 + sec;
}

/* Stat a file's mtime (epoch seconds); returns 0 when it exists. */
static int file_mtime(const char *path, long long *mtime) {
    SceIoStat st;
    memset(&st, 0, sizeof(st));
    if (ksceIoGetstat(path, &st) < 0) return -1;
    SceDateTime *t = &st.st_mtime;
    *mtime = epoch_from(t->year, t->month, t->day, t->hour, t->minute, t->second);
    return 0;
}

/* Wait for the app's trigger. module_start removed any leftover trigger at boot, so one that
 * appears now was written by a running app; log.txt (recreated on every app start) must be no
 * newer than the trigger, proving the trigger was written after that start. No RTC comparison:
 * the Vita clock is often wrong and would reject a perfectly good trigger. */
static int wait_for_trigger(void) {
    long long log_m = 0;
    int have_log = file_mtime(APPLOG, &log_m) == 0;
    logln("waiting for %s (app running: %s)", TRIGGER, have_log ? "yes" : "no log yet");
    while (!g_exiting) {
        long long t_m;
        if (file_mtime(TRIGGER, &t_m) == 0) {
            if (file_mtime(APPLOG, &log_m) == 0 && t_m >= log_m) {
                ksceIoRemove(TRIGGER);
                logln("trigger accepted (trigger=%lld log=%lld)", t_m, log_m);
                return 0;
            }
            logln("trigger ignored (trigger=%lld log=%lld)", t_m, log_m);
        }
        ksceKernelDelayThread(TRIGGER_POLL_US);
    }
    return -1;
}

static void write_ready(int cfg, int start) {
    char line[64];
    /* sec= is the security the AP actually came up with (the WPA2 TLVs may have been
     * rejected and retried open), so the app hands the phone matching credentials. */
    int n = snprintf(line, sizeof(line), "config=%d start=%d sec=%d\n", cfg, start,
                     g_pass_len ? 2 : 0);
    ksceIoRemove(READY);
    SceUID fd = ksceIoOpen(READY, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (fd < 0) { logln("cannot write %s", READY); return; }
    ksceIoWrite(fd, line, n);
    ksceIoClose(fd);
}

static int worker(SceSize argc, void *argp) {
    (void)argc; (void)argp;
    /* Wait for a live Wi-Fi command so we capture a valid adapter. Keep waiting: the Wi-Fi
     * driver may be idle for a while right after boot, and giving up early looks exactly like
     * "plugin not loaded" from the app's side. */
    int waited = 0;
    while (!g_adapter && !g_exiting) {
        ksceKernelDelayThread(1000000);
        if (!g_adapter && ++waited % 30 == 0)
            logln("no adapter after %d s - touch Wi-Fi so the driver issues a command", waited);
    }
    if (!g_adapter) return 0;
    logln("adapter=%p after %u enqueues", (void *)g_adapter, g_enq_count);

    for (;;) {
        if (wait_for_trigger() < 0) break;
        /* The app is up: give the Wi-Fi firmware a few seconds, then raise the AP under it. */
        for (int i = 0; i < 50 && !g_exiting; i++) ksceKernelDelayThread(100000);
        read_pass();
        logln("AP security: %s (pass %d bytes)",
              g_pass_len ? "WPA2-PSK/AES" : "open", g_pass_len);

        int cfg = try_config(0);              /* full: SSID + BCAST + CHAN + security */
        if (cfg != 0) cfg = try_config(1);    /* fallback: minimal SSID + security */
        if (cfg != 0 && g_pass_len) {
            /* The firmware rejected the WPA2 TLVs: keep the AP usable as an open network. */
            logln("---- WPA2 config rejected; retrying open ----");
            g_pass_len = 0;
            cfg = try_config(0);
        }
        if (cfg != 0) {
            logln("---- SYS_CONFIG not result=0; BSS_START skipped ----");
            write_ready(cfg, -1);
            continue; /* allow another trigger */
        }
        logln("=> UAP_BSS_START (bss_type=UAP)");
        int rc = send_cmd(CMD_UAP_BSS_START, NULL, 0, BSS9_UAP);
        logln("   enqueue rc=%d; watching 5s for 0x80b1 ...", rc);
        int startres = watch(5000, 0x80b1, 0);
        write_ready(cfg, startres);
        if (startres < 0) { logln("   (no 0x80b1 seen)"); continue; }
        if (startres != 0) { logln("   BSS_START result=%d", startres); continue; }

        logln("*** BSS_START result=0 - AP '%s' SHOULD BE BEACONING ***", AP_SSID);
        /* Downlink fix: without it the firmware drops every TX data frame (bss_type=STA). */
        if (g_txpd_inject < 0) {
            g_txpd_inject = taiInjectDataForKernel(KERNEL_PID, g_modid, 0, OFF_TXPD_PATCH,
                                                  g_txpd_patch, sizeof(g_txpd_patch));
            logln("   TxPD downlink patch at 0x%04x: uid=0x%08x (bss_type=uAP)", OFF_TXPD_PATCH,
                  (unsigned)g_txpd_inject);
        }
        logln(">> the phone should now see '%s' (%s). Watching for assoc/DHCP traffic.", AP_SSID,
              g_pass_len ? "wpa2" : "open");
        dump_tables();
        scan_module("SceNetPs", 0);
        scan_module("SceWlanBt", 1); /* own data segment: internal dispatch tables */
        /* Keep logging firmware traffic in 30 s windows; a client association shows up as
         * uAP events (0x002c/0x002d/0x0043/0x0044). */
        for (int i = 0; i < 20 && !g_exiting; i++) watch(30000, 0xffff, 1);
        logln("---- softap watch done ----");
    }
    logln("---- softap worker exits ----");
    return 0;
}

/* Count resident modules named "softap" (this module is already registered when module_start
 * runs, so a count > 1 means another instance, e.g. one loaded at boot). */
static int softap_instances(void) {
    SceUID ids[96];
    SceSize num = 96;
    int same = 0;
    if (ksceKernelGetModuleList(KERNEL_PID, 0x7FFFFFFF, 1, ids, &num) < 0) return 1;
    for (SceSize i = 0; i < num; i++) {
        SceKernelModuleInfo mi;
        memset(&mi, 0, sizeof(mi));
        mi.size = sizeof(mi);
        if (ksceKernelGetModuleInfo(KERNEL_PID, ids[i], &mi) >= 0 &&
            strncmp(mi.module_name, "softap", sizeof(mi.module_name)) == 0)
            same++;
    }
    return same;
}

int module_start(SceSize argc, const void *args) {
    (void)argc; (void)args;
    ksceIoMkdir(DIR, 0777);
    int instances = softap_instances();
    if (instances > 1) {
        /* Loaded twice (boot config + the app): stay inert, the first instance does the work. */
        logln("---- softap instance #%d: inert (singleton) ----", instances);
        return SCE_KERNEL_START_SUCCESS;
    }
    /* Drop a trigger left over from a crashed run: the AP must never come up before the app. */
    ksceIoRemove(TRIGGER);
    /* Start each boot's log from scratch so one run's lines are not mixed with older runs. */
    {
        SceUID fd = ksceIoOpen(LOG, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
        if (fd >= 0) ksceIoClose(fd);
    }
    logln("---- softap loaded ----");

    tai_module_info_t info;
    info.size = sizeof(info);
    if (taiGetModuleInfoForKernel(KERNEL_PID, "SceWlanBt", &info) < 0) {
        logln("SceWlanBt not found");
        return SCE_KERNEL_START_SUCCESS;
    }
    g_modid = info.modid;
    SceKernelModuleInfo mi;
    memset(&mi, 0, sizeof(mi));
    mi.size = sizeof(mi);
    if (ksceKernelGetModuleInfo(KERNEL_PID, info.modid, &mi) < 0) {
        logln("GetModuleInfo failed");
        return SCE_KERNEL_START_SUCCESS;
    }
    uintptr_t seg0 = (uintptr_t)mi.segments[0].vaddr;
    g_seg0_lo = (unsigned)seg0;
    g_seg0_hi = (unsigned)(seg0 + mi.segments[0].memsz);
    g_alloc = (alloc_fn)((seg0 + OFF_ALLOC) | 1);
    g_enqueue = (enqueue_fn)((seg0 + OFF_ENQUEUE) | 1);
    logln("SceWlanBt modid=0x%08x seg0=0x%08x alloc=%p enqueue=%p",
          (unsigned)info.modid, (unsigned)seg0, (void *)g_alloc, (void *)g_enqueue);

    g_enq_hook = taiHookFunctionOffsetForKernel(KERNEL_PID, &g_enq_ref, info.modid, 0, OFF_ENQUEUE, 1, hk_enqueue);
    g_resp_hook = taiHookFunctionOffsetForKernel(KERNEL_PID, &g_resp_ref, info.modid, 0, OFF_RESP, 1, hk_resp);
    g_sub_hook = taiHookFunctionOffsetForKernel(KERNEL_PID, &g_sub_ref, info.modid, 0, OFF_SUBMIT, 1, hk_submit);
    g_dtx_hook = taiHookFunctionOffsetForKernel(KERNEL_PID, &g_dtx_ref, info.modid, 0, OFF_DATA_TX, 1, hk_data_tx);
    logln("hooks: enqueue=0x%08x resp=0x%08x submit=0x%08x data_tx=0x%08x", (unsigned)g_enq_hook,
          (unsigned)g_resp_hook, (unsigned)g_sub_hook, (unsigned)g_dtx_hook);

    g_worker = ksceKernelCreateThread("softap", worker, 0x40, 0x2000, 0, 0x10000, 0);
    if (g_worker >= 0) ksceKernelStartThread(g_worker, 0, NULL);
    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize argc, const void *args) {
    (void)argc; (void)args;
    g_exiting = 1;
    if (g_txpd_inject >= 0) {
        taiInjectReleaseForKernel(g_txpd_inject);
        g_txpd_inject = -1;
    }
    if (g_enq_hook >= 0) taiHookReleaseForKernel(g_enq_hook, g_enq_ref);
    if (g_resp_hook >= 0) taiHookReleaseForKernel(g_resp_hook, g_resp_ref);
    if (g_sub_hook >= 0) taiHookReleaseForKernel(g_sub_hook, g_sub_ref);
    if (g_dtx_hook >= 0) taiHookReleaseForKernel(g_dtx_hook, g_dtx_ref);
    ksceKernelDelayThread(200000);
    return SCE_KERNEL_STOP_SUCCESS;
}
