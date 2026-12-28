#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <wchar.h>
#include <stdarg.h>
#include <stdio.h>
#include <iphlpapi.h>
#include "windivert.h"
#include "engine.h"
#include "config.h"
#include "bypass.h"
#include "dns.h"
#include "tls.h"
#include "ttl.h"

/* ---------- WinDivert fonksiyon isaretcileri (dinamik yukleme) ---------- */
typedef HANDLE (*pfn_WinDivertOpen)(const char *, WINDIVERT_LAYER, INT16, UINT64);
typedef BOOL (*pfn_WinDivertRecv)(HANDLE, VOID *, UINT, UINT *, WINDIVERT_ADDRESS *);
typedef BOOL (*pfn_WinDivertSend)(HANDLE, const VOID *, UINT, UINT *, const WINDIVERT_ADDRESS *);
typedef BOOL (*pfn_WinDivertShutdown)(HANDLE, WINDIVERT_SHUTDOWN);
typedef BOOL (*pfn_WinDivertClose)(HANDLE);
typedef BOOL (*pfn_WinDivertSetParam)(HANDLE, WINDIVERT_PARAM, UINT64);

/* ---------- Filtreler ---------- */
/* TCP: yalnizca ilgili portlara giden, veri tasiyan ve asiri buyuk olmayan paketler */
#define FILTER_TCP_OUT \
    "outbound and tcp and tcp.PayloadLength > 0 and tcp.PayloadLength <= 1600 and " \
    "(tcp.DstPort == 443 or tcp.DstPort == 80 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or " \
    "tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443)"

/* UDP: yalnizca Discord ses portlari (kaynak veya hedef) */
#define FILTER_UDP_OUT \
    "outbound and udp and udp.PayloadLength > 0 and (" \
    "(udp.SrcPort >= 19294 and udp.SrcPort <= 19344) or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or " \
    "(udp.SrcPort >= 50000 and udp.SrcPort <= 50100) or (udp.DstPort >= 50000 and udp.DstPort <= 50100))"

/* TTL ogrenme: gelen SYN-ACK ve ses UDP paketlerinin kopyasi (SNIFF: paket dusurmez) */
#define FILTER_TTL_IN \
    "inbound and (" \
    "(tcp.Syn and tcp.Ack and (tcp.SrcPort == 443 or tcp.SrcPort == 80 or tcp.SrcPort == 2053 or " \
    "tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443)) or " \
    "(udp and ((udp.SrcPort >= 19294 and udp.SrcPort <= 19344) or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or " \
    "(udp.SrcPort >= 50000 and udp.SrcPort <= 50100) or (udp.DstPort >= 50000 and udp.DstPort <= 50100))))"

/* DNS: yalnizca giden 53/UDP sorgulari ve 1.1.1.1'den gelen yanitlar.
 * (Sorgular yalnizca Discord alan adlari icin yeniden yonlendirilir.) */
#define FILTER_DNS \
    "udp and udp.PayloadLength >= 12 and (" \
    "(outbound and udp.DstPort == 53) or " \
    "(inbound and ip.SrcAddr == 1.1.1.1 and udp.SrcPort == 53))"

/* Discord alan adi DNS sorgulari icin kullanilan genel cozucu (sistem DNS ayari degismez). */
static const uint8_t k_dns_resolver[4] = { 1, 1, 1, 1 };

static struct {
    HMODULE dll;
    pfn_WinDivertOpen wd_open;
    pfn_WinDivertRecv wd_recv;
    pfn_WinDivertSend wd_send;
    pfn_WinDivertShutdown wd_shutdown;
    pfn_WinDivertClose wd_close;
    pfn_WinDivertSetParam wd_setparam;

    HWND notify_wnd;
    UINT notify_msg;

    HANDLE h_tcp, h_udp, h_ttl, h_dns;
    HANDLE th_tcp, th_udp, th_ttl, th_dns;

    volatile LONG running;
    volatile LONG stop;
    volatile LONG failed_reported;
    int profile;

    sd_ttl_table_t ttl;
    CRITICAL_SECTION ttl_lock;
    int ttl_lock_inited;
    sd_udp_flow_cache_t udp_flows;
    sd_dns_flow_cache_t dns_flows;

    wchar_t last_error[512];
} g;

void engine_set_notify(HWND hwnd, UINT msg)
{
    g.notify_wnd = hwnd;
    g.notify_msg = msg;
}

const wchar_t *engine_last_error(void)
{
    return g.last_error;
}

static void set_error(const wchar_t *fmt, ...)
{
    wchar_t buf[512];
    va_list ap;

    va_start(ap, fmt);
    _vsnwprintf(buf, 511, fmt, ap);
    va_end(ap);
    buf[511] = 0;
    wcsncpy(g.last_error, buf, 511);
    g.last_error[511] = 0;
}

static void report_failure(const wchar_t *msg)
{
    if (!g.last_error[0])
        set_error(L"%ls", msg);
    if (InterlockedCompareExchange(&g.failed_reported, 1, 0) == 0 &&
        g.notify_wnd && g.notify_msg) {
        PostMessageW(g.notify_wnd, g.notify_msg, SD_ENGINE_EVENT_FAILED, 0);
    }
}

static int is_handle(HANDLE h)
{
    return h != NULL && h != INVALID_HANDLE_VALUE;
}

/* Windows DNS çözümleyici önbelleğini temizler (kalıcı ayar değiştirmez).
 * Filtre etkinleşmeden önce önbelleğe alınmış zehirli Discord yanıtları
 * kalmasın diye "Aç" işleminde bir kez çağrılır. */
static void flush_dns_cache(void)
{
    HMODULE dns = LoadLibraryW(L"dnsapi.dll");
    if (!dns)
        return;
    {
        typedef BOOL (WINAPI *pfn_DnsFlushResolverCache)(void);
        pfn_DnsFlushResolverCache fn =
            (pfn_DnsFlushResolverCache)(void *)GetProcAddress(dns, "DnsFlushResolverCache");
        if (fn)
            fn();
    }
    FreeLibrary(dns);
}

#define SD_RECV_BUF (65536 + 64) /* IPv4/IPv6 tek parca maksimum paket + pay */

static void send_raw(HANDLE h, const uint8_t *data, size_t len, const WINDIVERT_ADDRESS *addr)
{
    UINT sent = 0;
    if (!g.wd_send || !is_handle(h) || len == 0 || len > SD_RECV_BUF)
        return;
    g.wd_send(h, data, (UINT)len, &sent, addr);
}

/* Uretilmis (degistirilmis) paketleri gonderir. Checksum'i kasten bozuk olan
 * paketlerde WINDIVERT_ADDRESS.TCPChecksum bayragi temizlenir; aksi halde
 * WinDivert gecersiz checksum'lu paketi reddedebilir. */
static void send_out(HANDLE h, const sd_out_pkt_t *p, const WINDIVERT_ADDRESS *addr)
{
    WINDIVERT_ADDRESS a;
    if (!g.wd_send || !is_handle(h) || !p || p->len == 0 || p->len > 0xffff)
        return;
    a = *addr;
    if (p->bad_tcp_csum)
        a.TCPChecksum = 0;
    send_raw(h, p->data, p->len, &a);
}

/* ---------- WinDivert.dll yukleme ---------- */
static int load_windivert(void)
{
    wchar_t path[MAX_PATH];
    DWORD n, err;
    wchar_t *slash;

    if (g.dll)
        return 0;

    n = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        set_error(L"Uygulama yolu bulunamadı (hata %lu).", GetLastError());
        return 1;
    }
    slash = wcsrchr(path, L'\\');
    if (!slash) {
        set_error(L"Uygulama klasörü bulunamadı.");
        return 1;
    }
    if ((size_t)(slash + 1 - path) + wcslen(L"WinDivert.dll") + 1 > MAX_PATH) {
        set_error(L"Uygulama yolu çok uzun.");
        return 1;
    }
    wcscpy(slash + 1, L"WinDivert.dll");

    g.dll = LoadLibraryW(path);
    if (!g.dll) {
        err = GetLastError();
        set_error(L"WinDivert.dll yüklenemedi (hata %lu). Dosyanın uygulamanın yanında olduğundan emin olun.", err);
        return 1;
    }

    g.wd_open = (pfn_WinDivertOpen)(void *)GetProcAddress(g.dll, "WinDivertOpen");
    g.wd_recv = (pfn_WinDivertRecv)(void *)GetProcAddress(g.dll, "WinDivertRecv");
    g.wd_send = (pfn_WinDivertSend)(void *)GetProcAddress(g.dll, "WinDivertSend");
    g.wd_shutdown = (pfn_WinDivertShutdown)(void *)GetProcAddress(g.dll, "WinDivertShutdown");
    g.wd_close = (pfn_WinDivertClose)(void *)GetProcAddress(g.dll, "WinDivertClose");
    g.wd_setparam = (pfn_WinDivertSetParam)(void *)GetProcAddress(g.dll, "WinDivertSetParam");

    if (!g.wd_open || !g.wd_recv || !g.wd_send || !g.wd_shutdown || !g.wd_close) {
        FreeLibrary(g.dll);
        g.dll = NULL;
        set_error(L"WinDivert.dll sürümü uyumsuz veya bozuk (gerekli fonksiyonlar bulunamadı).");
        return 1;
    }
    return 0;
}

/* ---------- TCP thread ---------- */
static DWORD WINAPI tcp_thread(LPVOID arg)
{
    uint8_t *packet;
    static const DWORD k_pkt_buf = SD_RECV_BUF;

    (void)arg;
    packet = (uint8_t *)malloc(k_pkt_buf);
    if (!packet) {
        report_failure(L"Bellek ayrılamadı.");
        return 1;
    }

    for (;;) {
        WINDIVERT_ADDRESS addr;
        UINT recv_len = 0;
        DWORD err;
        int handled = 0;

        if (!g.wd_recv(g.h_tcp, packet, k_pkt_buf, &recv_len, &addr)) {
            err = GetLastError();
            if (g.stop)
                break;
            set_error(L"TCP motoru durdu (WinDivert hata %lu).", err);
            report_failure(g.last_error);
            break;
        }

        if (recv_len > 0 && recv_len <= SD_MAX_PACKET) {
            sd_pkt_view_t v;
            if (sd_pkt_parse(packet, recv_len, &v) && v.proto == 6 &&
                v.payload_len > 0 && v.payload_len <= SD_MAX_TLS_PAYLOAD) {
                const uint8_t *host = NULL;
                size_t host_len = 0;
                if (tls_extract_sni(v.payload, v.payload_len, &host, &host_len) &&
                    host_is_discord(host, host_len)) {
                    sd_out_pkt_t outs[SD_MAX_OUTS];
                    int n = sd_build_tcp(sd_profile_cfg(g.profile), packet, recv_len, &v,
                                         outs, SD_MAX_OUTS);
                    if (n > 0) {
                        int i;
                        for (i = 0; i < n; i++)
                            send_out(g.h_tcp, &outs[i], &addr);
                        handled = 1;
                    }
                }
            }
        }

        if (!handled)
            send_raw(g.h_tcp, packet, recv_len, &addr);
    }

    free(packet);
    return 0;
}

/* ---------- UDP (ses) thread ---------- */
static DWORD WINAPI udp_thread(LPVOID arg)
{
    uint8_t *packet;
    static const DWORD k_pkt_buf = SD_RECV_BUF;

    (void)arg;
    packet = (uint8_t *)malloc(k_pkt_buf);
    if (!packet) {
        report_failure(L"Bellek ayrılamadı.");
        return 1;
    }

    for (;;) {
        WINDIVERT_ADDRESS addr;
        UINT recv_len = 0;
        DWORD err;
        int handled = 0;

        if (!g.wd_recv(g.h_udp, packet, k_pkt_buf, &recv_len, &addr)) {
            err = GetLastError();
            if (g.stop)
                break;
            set_error(L"UDP ses motoru durdu (WinDivert hata %lu).", err);
            report_failure(g.last_error);
            break;
        }

        if (recv_len > 0 && recv_len <= SD_MAX_PACKET) {
            sd_pkt_view_t v;
            if (sd_pkt_parse(packet, recv_len, &v) && v.proto == 17 &&
                (sd_udp_port_is_voice(v.sport) || sd_udp_port_is_voice(v.dport))) {
                uint32_t now = (uint32_t)GetTickCount64();
                if (sd_udp_flow_check(&g.udp_flows, &v, now)) {
                    uint8_t ttl = 0;
                    uint8_t fake_ttl = 5;
                    int have_ttl;
                    EnterCriticalSection(&g.ttl_lock);
                    have_ttl = sd_ttl_lookup(&g.ttl, v.is_v6, v.dst, v.src,
                                             v.dport, v.sport, now, &ttl);
                    LeaveCriticalSection(&g.ttl_lock);
                    if (have_ttl) {
                        uint8_t a = sd_auto_ttl(ttl, 1, 4, 0, 10);
                        if (a)
                            fake_ttl = a;
                    }
                    {
                        sd_out_pkt_t outs[SD_MAX_OUTS];
                        int n = sd_build_udp(sd_profile_cfg(g.profile), packet, recv_len, &v,
                                             fake_ttl, outs, SD_MAX_OUTS);
                        if (n > 0) {
                            int i;
                            for (i = 0; i < n; i++)
                                send_out(g.h_udp, &outs[i], &addr);
                            handled = 1;
                        }
                    }
                }
            }
        }

        if (!handled)
            send_raw(g.h_udp, packet, recv_len, &addr);
    }

    free(packet);
    return 0;
}

/* ---------- TTL ogrenme thread'i (yalnizca SNIFF kopyasi; pakete dokunmaz) ---------- */
static int is_bypass_port(uint16_t port)
{
    return port == 443 || port == 80 || port == 2053 || port == 2083 ||
           port == 2087 || port == 2096 || port == 8443;
}

static DWORD WINAPI ttl_thread(LPVOID arg)
{
    uint8_t *packet;
    static const DWORD k_pkt_buf = SD_RECV_BUF;

    (void)arg;
    packet = (uint8_t *)malloc(k_pkt_buf);
    if (!packet) {
        report_failure(L"Bellek ayrılamadı.");
        return 1;
    }

    for (;;) {
        WINDIVERT_ADDRESS addr;
        UINT recv_len = 0;
        DWORD err;

        if (!g.wd_recv(g.h_ttl, packet, k_pkt_buf, &recv_len, &addr)) {
            err = GetLastError();
            if (g.stop)
                break;
            set_error(L"TTL izleyici durdu (WinDivert hata %lu).", err);
            report_failure(g.last_error);
            break;
        }

        if (recv_len > 0 && recv_len <= SD_MAX_PACKET) {
            sd_pkt_view_t v;
            if (sd_pkt_parse(packet, recv_len, &v)) {
                int accept = 0;
                if (v.proto == 6) {
                    /* inbound SYN+ACK: TCP bayraklari l4+13, kaynak port sunucu portu */
                    uint8_t flags = packet[v.ip_hdr_len + 13];
                    if ((flags & 0x12) == 0x12 && is_bypass_port(v.sport))
                        accept = 1;
                } else if (v.proto == 17) {
                    if (sd_udp_port_is_voice(v.sport) || sd_udp_port_is_voice(v.dport))
                        accept = 1;
                }
                if (accept) {
                    uint32_t now = (uint32_t)GetTickCount64();
                    EnterCriticalSection(&g.ttl_lock);
                    sd_ttl_add(&g.ttl, v.is_v6, v.src, v.dst, v.sport, v.dport, v.ttl, now);
                    LeaveCriticalSection(&g.ttl_lock);
                }
            }
        }
        /* SNIFF modunda paket zaten kopyadir; geri gonderilmez. */
    }

    free(packet);
    return 0;
}

/* ---------- DNS yonlendirme thread'i ----------
 * Sistem DNS ayarlari degistirilmez. Uygulama acikken yalnizca Discord alan
 * adlarina ait UDP/53 sorgulari 1.1.1.1'e yonlendirilir; yanit, istemciye
 * sorguladigi DNS sunucusundan gelmis gibi geri verilir. Boylece ISS'nin
 * DNS zehirlemesi (ornek: Discord -> 195.175.254.2 engel sayfasi) devre disi
 * kalir. IPv6 DNS sorgulari da gecici olarak IPv4 sorgusuna cevrilir. */
static int local_ipv4_for_if(DWORD ifidx, uint8_t out[4])
{
    PMIB_IPADDRTABLE table;
    DWORD size = 0;
    DWORD ret;
    DWORD i;
    int found = 0;

    if (!out)
        return 0;
    ret = GetIpAddrTable(NULL, &size, FALSE);
    if (ret != ERROR_INSUFFICIENT_BUFFER || size == 0)
        return 0;
    table = (PMIB_IPADDRTABLE)malloc(size);
    if (!table)
        return 0;
    ret = GetIpAddrTable(table, &size, FALSE);
    if (ret == NO_ERROR) {
        for (i = 0; i < table->dwNumEntries; i++) {
            const MIB_IPADDRROW *r = &table->table[i];
            if (r->dwIndex == ifidx && r->dwAddr != 0 && (r->dwAddr & 0xff) != 127) {
                memcpy(out, &r->dwAddr, 4); /* dwAddr ag bayt sirasindadir */
                found = 1;
                break;
            }
        }
    }
    free(table);
    return found;
}

static DWORD WINAPI dns_thread(LPVOID arg)
{
    uint8_t *packet;
    uint8_t *synth;
    static const DWORD k_pkt_buf = SD_RECV_BUF;

    (void)arg;
    packet = (uint8_t *)malloc(k_pkt_buf);
    synth = (uint8_t *)malloc(k_pkt_buf);
    if (!packet || !synth) {
        free(packet);
        free(synth);
        report_failure(L"Bellek ayrılamadı.");
        return 1;
    }

    for (;;) {
        WINDIVERT_ADDRESS addr;
        UINT recv_len = 0;
        DWORD err;
        int handled = 0;

        if (!g.wd_recv(g.h_dns, packet, k_pkt_buf, &recv_len, &addr)) {
            err = GetLastError();
            if (g.stop)
                break;
            set_error(L"DNS yönlendirici durdu (WinDivert hata %lu).", err);
            report_failure(g.last_error);
            break;
        }

        if (recv_len > 0) {
            sd_pkt_view_t v;
            if (sd_pkt_parse(packet, recv_len, &v) && v.proto == 17 && v.payload_len >= 12) {
                uint32_t now = (uint32_t)GetTickCount64();
                uint16_t txid = dns_txid(v.payload, v.payload_len);

                if (addr.Outbound) {
                    /* Giden DNS sorgusu: yalnizca Discord alan adi ise ele al. */
                    if (v.dport == 53 && dns_query_is_discord(v.payload, v.payload_len)) {
                        uint8_t wire_src[4];
                        int have_src = 1;

                        if (!v.is_v6) {
                            memcpy(wire_src, v.src, 4);
                        } else {
                            have_src = local_ipv4_for_if((DWORD)addr.Network.IfIdx, wire_src);
                        }
                        if (have_src) {
                            sd_dns_flow_t *f = sd_dns_flow_query(&g.dns_flows, &v, txid,
                                                                 wire_src, now);
                            if (f) {
                                if (!v.is_v6) {
                                    if (sd_pkt_ipv4_udp_rewrite(packet, recv_len, NULL,
                                                                k_dns_resolver)) {
                                        send_raw(g.h_dns, packet, recv_len, &addr);
                                        handled = 1;
                                    }
                                } else {
                                    size_t slen = 0;
                                    if (sd_build_ipv4_udp(wire_src, k_dns_resolver,
                                                          v.sport, 53, 64,
                                                          v.payload, v.payload_len,
                                                          synth, k_pkt_buf, &slen)) {
                                        WINDIVERT_ADDRESS sa = addr;
                                        sa.Outbound = 1;
                                        sa.IPv6 = 0;
                                        sa.IPChecksum = 1;
                                        sa.UDPChecksum = 1;
                                        sa.TCPChecksum = 0;
                                        send_raw(g.h_dns, synth, slen, &sa);
                                        handled = 1; /* orijinal IPv6 sorgusu gonderilmez */
                                    }
                                }
                            }
                        }
                    }
                } else {
                    /* 1.1.1.1'den gelen DNS yaniti: eslesen sorguyu bul ve kaynagi geri yaz. */
                    if (v.sport == 53 && !v.is_v6 &&
                        memcmp(v.src, k_dns_resolver, 4) == 0 &&
                        dns_is_response(v.payload, v.payload_len)) {
                        sd_dns_flow_t *f = sd_dns_flow_response(&g.dns_flows, &v, txid,
                                                                v.dst, now);
                        if (f) {
                            if (!f->orig_is_v6) {
                                if (sd_pkt_ipv4_udp_rewrite(packet, recv_len, f->orig_dns,
                                                            f->orig_client)) {
                                    send_raw(g.h_dns, packet, recv_len, &addr);
                                    handled = 1;
                                }
                            } else {
                                size_t slen = 0;
                                if (sd_build_ipv6_udp(f->orig_dns, f->orig_client,
                                                      53, f->client_port, 64,
                                                      v.payload, v.payload_len,
                                                      synth, k_pkt_buf, &slen)) {
                                    WINDIVERT_ADDRESS sa = addr;
                                    sa.Outbound = 0;
                                    sa.IPv6 = 1;
                                    sa.IPChecksum = 0;
                                    sa.UDPChecksum = 1;
                                    sa.TCPChecksum = 0;
                                    send_raw(g.h_dns, synth, slen, &sa);
                                    handled = 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (!handled)
            send_raw(g.h_dns, packet, recv_len, &addr);
    }

    free(packet);
    free(synth);
    return 0;
}

/* ---------- Baslatma / durdurma ---------- */
static void close_handle(HANDLE *h)
{
    if (is_handle(*h)) {
        if (g.wd_shutdown)
            g.wd_shutdown(*h, WINDIVERT_SHUTDOWN_BOTH);
        if (g.wd_close)
            g.wd_close(*h);
    }
    *h = NULL;
}

static void join_and_close(HANDLE *th, HANDLE *h)
{
    if (is_handle(*th)) {
        if (WaitForSingleObject(*th, 5000) == WAIT_TIMEOUT) {
            TerminateThread(*th, 1);
            WaitForSingleObject(*th, 1000);
        }
        CloseHandle(*th);
    }
    *th = NULL;
    close_handle(h);
}

int engine_is_running(void)
{
    return g.running != 0;
}

int engine_start(int profile, wchar_t *errbuf, size_t errcap)
{
    DWORD err;

    if (errbuf && errcap)
        errbuf[0] = 0;

    if (InterlockedCompareExchange(&g.running, 1, 0) != 0)
        return 0; /* zaten calisiyor */

    g.stop = 0;
    g.failed_reported = 0;
    g.profile = profile;
    g.last_error[0] = 0;
    g.h_tcp = g.h_udp = g.h_ttl = g.h_dns = NULL;
    g.th_tcp = g.th_udp = g.th_ttl = g.th_dns = NULL;

    if (load_windivert() != 0)
        goto fail;
    if (!g.ttl_lock_inited) {
        InitializeCriticalSection(&g.ttl_lock);
        g.ttl_lock_inited = 1;
    }
    sd_ttl_init(&g.ttl);

    g.h_tcp = g.wd_open(FILTER_TCP_OUT, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (!is_handle(g.h_tcp)) {
        err = GetLastError();
        set_error(L"WinDivert açılamadı (hata %lu). Yönetici olarak çalıştırdığınızdan ve antivirüsün engellemediğinden emin olun.", err);
        goto fail;
    }
    g.wd_setparam(g.h_tcp, WINDIVERT_PARAM_QUEUE_SIZE, 8 * 1024 * 1024);
    g.wd_setparam(g.h_tcp, WINDIVERT_PARAM_QUEUE_TIME, 2000);

    g.h_udp = g.wd_open(FILTER_UDP_OUT, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (!is_handle(g.h_udp)) {
        err = GetLastError();
        set_error(L"WinDivert (UDP ses filtresi) açılamadı (hata %lu).", err);
        goto fail;
    }
    g.wd_setparam(g.h_udp, WINDIVERT_PARAM_QUEUE_SIZE, 8 * 1024 * 1024);
    g.wd_setparam(g.h_udp, WINDIVERT_PARAM_QUEUE_TIME, 2000);

    g.h_dns = g.wd_open(FILTER_DNS, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (!is_handle(g.h_dns)) {
        err = GetLastError();
        set_error(L"WinDivert (DNS yönlendirme filtresi) açılamadı (hata %lu).", err);
        goto fail;
    }
    g.wd_setparam(g.h_dns, WINDIVERT_PARAM_QUEUE_SIZE, 1024 * 1024);
    g.wd_setparam(g.h_dns, WINDIVERT_PARAM_QUEUE_TIME, 2000);

    g.h_ttl = g.wd_open(FILTER_TTL_IN, WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF);
    if (!is_handle(g.h_ttl)) {
        err = GetLastError();
        set_error(L"WinDivert (TTL izleyici) açılamadı (hata %lu).", err);
        goto fail;
    }

    sd_udp_flow_init(&g.udp_flows);
    sd_dns_flow_init(&g.dns_flows);

    g.th_tcp = CreateThread(NULL, 0, tcp_thread, NULL, 0, NULL);
    g.th_udp = CreateThread(NULL, 0, udp_thread, NULL, 0, NULL);
    g.th_ttl = CreateThread(NULL, 0, ttl_thread, NULL, 0, NULL);
    g.th_dns = CreateThread(NULL, 0, dns_thread, NULL, 0, NULL);
    if (!is_handle(g.th_tcp) || !is_handle(g.th_udp) ||
        !is_handle(g.th_ttl) || !is_handle(g.th_dns)) {
        err = GetLastError();
        set_error(L"İşlem parçacığı başlatılamadı (hata %lu).", err);
        goto fail;
    }

    /* Önbellekteki eski (zehirli) Discord çözümlemelerini temizle. */
    flush_dns_cache();

    InterlockedExchange(&g.running, 1);
    return 0;

fail:
    InterlockedExchange(&g.stop, 1);
    /* Once recv'de bekleyen thread'leri uyandir, sonra birlestir ve kapat. */
    if (g.wd_shutdown) {
        if (is_handle(g.h_tcp))
            g.wd_shutdown(g.h_tcp, WINDIVERT_SHUTDOWN_BOTH);
        if (is_handle(g.h_udp))
            g.wd_shutdown(g.h_udp, WINDIVERT_SHUTDOWN_BOTH);
        if (is_handle(g.h_dns))
            g.wd_shutdown(g.h_dns, WINDIVERT_SHUTDOWN_BOTH);
        if (is_handle(g.h_ttl))
            g.wd_shutdown(g.h_ttl, WINDIVERT_SHUTDOWN_BOTH);
    }
    join_and_close(&g.th_tcp, &g.h_tcp);
    join_and_close(&g.th_udp, &g.h_udp);
    join_and_close(&g.th_ttl, &g.h_ttl);
    join_and_close(&g.th_dns, &g.h_dns);
    InterlockedExchange(&g.running, 0);
    if (errbuf && errcap) {
        wcsncpy(errbuf, g.last_error[0] ? g.last_error : L"Bilinmeyen hata.", errcap - 1);
        errbuf[errcap - 1] = 0;
    }
    return 1;
}

void engine_stop(void)
{
    if (!g.running && !is_handle(g.h_tcp) && !is_handle(g.h_udp) &&
        !is_handle(g.h_ttl) && !is_handle(g.h_dns))
        return;

    InterlockedExchange(&g.stop, 1);
    if (g.wd_shutdown) {
        if (is_handle(g.h_tcp))
            g.wd_shutdown(g.h_tcp, WINDIVERT_SHUTDOWN_BOTH);
        if (is_handle(g.h_udp))
            g.wd_shutdown(g.h_udp, WINDIVERT_SHUTDOWN_BOTH);
        if (is_handle(g.h_dns))
            g.wd_shutdown(g.h_dns, WINDIVERT_SHUTDOWN_BOTH);
        if (is_handle(g.h_ttl))
            g.wd_shutdown(g.h_ttl, WINDIVERT_SHUTDOWN_BOTH);
    }
    join_and_close(&g.th_tcp, &g.h_tcp);
    join_and_close(&g.th_udp, &g.h_udp);
    join_and_close(&g.th_ttl, &g.h_ttl);
    join_and_close(&g.th_dns, &g.h_dns);
    InterlockedExchange(&g.running, 0);
}
