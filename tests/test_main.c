/* SadeceDiscord birim testleri — Windows API'sine ihtiyac duymaz.
 * Derleme: gcc -std=gnu11 -O2 -Isrc tests/test_main.c src/tls.c src/ttl.c src/bypass.c src/fake_payloads.c -o build/tests.exe
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "config.h"
#include "tls.h"
#include "ttl.h"
#include "bypass.h"
#include "dns.h"
#include "fake_payloads.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond) do { \
    if (cond) g_pass++; \
    else { g_fail++; printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* ---------- Sentetik TLS ClientHello ---------- */
static size_t build_client_hello(uint8_t *out, const char *host, size_t *host_off)
{
    size_t n = 0, hs_len_pos, ext_total_pos, ext_start, ext_len_pos, list_len_pos, host_start;
    size_t hlen = strlen(host);
    uint16_t v;
    size_t hs_len, ext_len, list_len, rec_len;
    int i;

    out[n++] = 0x16; out[n++] = 0x03; out[n++] = 0x01; out[n++] = 0; out[n++] = 0; /* record */
    out[n++] = 0x01; /* ClientHello */
    hs_len_pos = n; n += 3;
    out[n++] = 0x03; out[n++] = 0x03;
    for (i = 0; i < 32; i++) out[n++] = (uint8_t)(i + 1);
    out[n++] = 0; /* session id len */
    out[n++] = 0; out[n++] = 2; out[n++] = 0x13; out[n++] = 0x01; /* cipher suites */
    out[n++] = 1; out[n++] = 0; /* compression */

    ext_total_pos = n; n += 2;
    ext_start = n;

    /* server_name (0x0000) */
    out[n++] = 0x00; out[n++] = 0x00;
    ext_len_pos = n; n += 2;
    list_len_pos = n; n += 2;
    out[n++] = 0x00; /* host_name */
    out[n++] = (uint8_t)(hlen >> 8); out[n++] = (uint8_t)(hlen & 0xff);
    host_start = n;
    memcpy(out + n, host, hlen); n += hlen;

    list_len = n - (list_len_pos + 2);
    put16(out + list_len_pos, (uint16_t)list_len);
    ext_len = n - (list_len_pos);
    put16(out + ext_len_pos, (uint16_t)ext_len);

    /* baska bir uzanti: supported_versions (0x002b) - parser bunu atlamali */
    out[n++] = 0x00; out[n++] = 0x2b; out[n++] = 0x00; out[n++] = 0x03;
    out[n++] = 0x02; out[n++] = 0x03; out[n++] = 0x04;

    /* sonda baska bir uzanti: ec_point_formats (0x000b) */
    out[n++] = 0x00; out[n++] = 0x0b; out[n++] = 0x00; out[n++] = 0x02; out[n++] = 0x01; out[n++] = 0x00;

    v = (uint16_t)(n - ext_start);
    put16(out + ext_total_pos, v);

    hs_len = n - (hs_len_pos + 3);
    out[hs_len_pos] = (uint8_t)(hs_len >> 16);
    out[hs_len_pos + 1] = (uint8_t)(hs_len >> 8);
    out[hs_len_pos + 2] = (uint8_t)(hs_len & 0xff);

    rec_len = n - 5;
    put16(out + 3, (uint16_t)rec_len);

    if (host_off)
        *host_off = host_start;
    return n;
}

/* ---------- Sentetik IP/TCP/UDP paketleri (checksum'siz; parse icin) ---------- */
static size_t mk_tcp4(uint8_t *pkt, const uint8_t *pl, size_t plen, uint32_t seq, uint32_t ack,
                      uint16_t sport, uint16_t dport)
{
    size_t total = 40 + plen;
    memset(pkt, 0, total);
    pkt[0] = 0x45;
    put16(pkt + 2, (uint16_t)total);
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12] = 10; pkt[15] = 1;       /* 10.0.0.1 */
    pkt[16] = 20; pkt[19] = 2;       /* 20.0.0.2 */
    put16(pkt + 20, sport);
    put16(pkt + 22, dport);
    put32(pkt + 24, seq);
    put32(pkt + 28, ack);
    pkt[32] = 0x50;                  /* data offset 5 */
    pkt[33] = 0x18;                  /* PSH+ACK */
    put16(pkt + 34, 0xffff);
    if (plen)
        memcpy(pkt + 40, pl, plen);
    return total;
}

static size_t mk_udp4(uint8_t *pkt, const uint8_t *pl, size_t plen, uint16_t sport, uint16_t dport)
{
    size_t total = 28 + plen;
    memset(pkt, 0, total);
    pkt[0] = 0x45;
    put16(pkt + 2, (uint16_t)total);
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12] = 10; pkt[15] = 1;
    pkt[16] = 20; pkt[19] = 2;
    put16(pkt + 20, sport);
    put16(pkt + 22, dport);
    put16(pkt + 24, (uint16_t)(8 + plen));
    if (plen)
        memcpy(pkt + 28, pl, plen);
    return total;
}

static size_t mk_udp6(uint8_t *pkt, const uint8_t *pl, size_t plen, uint16_t sport, uint16_t dport)
{
    size_t total = 48 + plen;
    int i;
    memset(pkt, 0, total);
    pkt[0] = 0x60;
    put16(pkt + 4, (uint16_t)(8 + plen));
    pkt[6] = 17;
    pkt[7] = 64;
    for (i = 0; i < 16; i++) pkt[8 + i] = (uint8_t)(0x20 + i);
    for (i = 0; i < 16; i++) pkt[24 + i] = (uint8_t)(0x40 + i);
    put16(pkt + 40, sport);
    put16(pkt + 42, dport);
    put16(pkt + 44, (uint16_t)(8 + plen));
    if (plen)
        memcpy(pkt + 48, pl, plen);
    return total;
}

static const uint8_t k_stun[] = {
    0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b
};

/* ---------- Testler ---------- */
static void test_host_matching(void)
{
    CHECK(host_matches_suffix((const uint8_t *)"discord.com", 11, "discord.com"));
    CHECK(host_matches_suffix((const uint8_t *)"gateway.discord.gg", 18, "discord.gg"));
    CHECK(host_matches_suffix((const uint8_t *)"GATEWAY.DISCORD.GG", 18, "discord.gg"));
    CHECK(!host_matches_suffix((const uint8_t *)"notdiscord.com", 14, "discord.com"));
    CHECK(!host_matches_suffix((const uint8_t *)"discord.com.evil.net", 21, "discord.com"));
    CHECK(!host_matches_suffix((const uint8_t *)"xdiscord.gg", 11, "discord.gg"));

    CHECK(host_is_discord((const uint8_t *)"discord.com", 11));
    CHECK(host_is_discord((const uint8_t *)"DISCORD.COM", 11));
    CHECK(host_is_discord((const uint8_t *)"cdn.discordapp.com", 18));
    CHECK(host_is_discord((const uint8_t *)"media.discordapp.net", 20));
    CHECK(host_is_discord((const uint8_t *)"discord.media", 13));
    CHECK(host_is_discord((const uint8_t *)"discord-attachments-uploads-prd.storage.googleapis.com", 54));
    CHECK(!host_is_discord((const uint8_t *)"example.com", 11));
    CHECK(!host_is_discord((const uint8_t *)"notdiscord.com", 14));
    CHECK(!host_is_discord((const uint8_t *)"discord.com.evil.net", 21));
    CHECK(!host_is_discord((const uint8_t *)"evil-discord.gg", 15));
    CHECK(!host_is_discord((const uint8_t *)"", 0));
    CHECK(!host_is_discord((const uint8_t *)"cloudflare-ech.com", 18));
}

static void test_tls_sni(void)
{
    uint8_t ch[1024];
    size_t n, host_off = 0;
    const uint8_t *host = NULL;
    size_t host_len = 0;

    n = build_client_hello(ch, "gateway.discord.gg", &host_off);
    CHECK(tls_extract_sni(ch, n, &host, &host_len));
    CHECK(host_len == strlen("gateway.discord.gg"));
    CHECK(host && memcmp(host, "gateway.discord.gg", host_len) == 0);
    CHECK(host && host_is_discord(host, host_len));

    n = build_client_hello(ch, "example.com", &host_off);
    CHECK(tls_extract_sni(ch, n, &host, &host_len));
    CHECK(host_len == strlen("example.com"));
    CHECK(!host_is_discord(host, host_len));

    /* SNI'in bir kismi kesikse bulunmamali (host_off-1'e kadar kes) */
    n = build_client_hello(ch, "gateway.discord.gg", &host_off);
    CHECK(!tls_extract_sni(ch, host_off - 1, &host, &host_len));

    /* Tam SNI baslangicina kadar kesilirse uzanti basligi var ama isim yok */
    CHECK(!tls_extract_sni(ch, host_off, &host, &host_len));

    /* Bozuk/alakasiz veri */
    {
        uint8_t junk[32];
        memset(junk, 0x41, sizeof(junk));
        CHECK(!tls_extract_sni(junk, sizeof(junk), &host, &host_len));
    }
    {
        uint8_t not_ch[] = {0x16, 0x03, 0x01, 0x00, 0x10, 0x02, 0x00, 0x00, 0x0c, 0x03, 0x03};
        CHECK(!tls_extract_sni(not_ch, sizeof(not_ch), &host, &host_len));
    }
    CHECK(!tls_extract_sni(ch, 9, &host, &host_len));
}

static void test_stun(void)
{
    uint8_t rtp[24] = {0x80, 0x60, 0x00, 0x01};
    uint8_t bad[20];

    CHECK(is_stun(k_stun, sizeof(k_stun)));
    CHECK(!is_stun(k_stun, 19));
    CHECK(!is_stun(rtp, sizeof(rtp)));
    memcpy(bad, k_stun, sizeof(bad));
    bad[4] = 0x22;
    CHECK(!is_stun(bad, sizeof(bad)));
    memcpy(bad, k_stun, sizeof(bad));
    bad[0] = 0x80;
    CHECK(!is_stun(bad, sizeof(bad)));
}

static void test_auto_ttl(void)
{
    /* GoodbyeDPI formulu, varsayilan 1-4-10 */
    CHECK(sd_auto_ttl(123, 1, 4, 0, 10) == 3);  /* nhops=5 -> 5-4=1 -> 5-1-trunc(1.5)=3 */
    CHECK(sd_auto_ttl(116, 1, 4, 0, 10) == 8);  /* nhops=12 -> 8 */
    CHECK(sd_auto_ttl(125, 1, 4, 0, 10) == 2);  /* nhops=3 -> 3-1-0=2 */
    CHECK(sd_auto_ttl(54, 1, 4, 0, 10) == 6);   /* nhops=10 -> 6 */
    CHECK(sd_auto_ttl(127, 1, 4, 0, 10) == 0);  /* nhops=1 <= a1 */
    CHECK(sd_auto_ttl(200, 1, 4, 0, 10) == 0);  /* bilinmeyen TTL */
    CHECK(sd_auto_ttl(128, 1, 4, 0, 10) == 0);
    CHECK(sd_auto_ttl(50, 1, 4, 3, 10) == 10);  /* nhops=14 -> 10, maxttl=10 */
}

static void test_ttl_table(void)
{
    sd_ttl_table_t t;
    uint8_t remote[16] = {1, 2, 3, 4}, local[16] = {5, 6, 7, 8};
    uint8_t ttl = 0;

    sd_ttl_init(&t);
    sd_ttl_add(&t, 0, remote, local, 443, 5555, 117, 1000);
    CHECK(sd_ttl_lookup(&t, 0, remote, local, 443, 5555, 2000, &ttl));
    CHECK(ttl == 117);
    CHECK(!sd_ttl_lookup(&t, 0, local, remote, 443, 5555, 2000, &ttl));
    CHECK(!sd_ttl_lookup(&t, 0, remote, local, 444, 5555, 2000, &ttl));
    CHECK(sd_ttl_lookup(&t, 0, remote, local, 443, 5555, 60999, &ttl));
    CHECK(!sd_ttl_lookup(&t, 0, remote, local, 443, 5555, 61001, &ttl));

    /* guncelleme */
    sd_ttl_add(&t, 0, remote, local, 443, 5555, 118, 5000);
    CHECK(sd_ttl_lookup(&t, 0, remote, local, 443, 5555, 5000, &ttl) && ttl == 118);
}

static void test_parse(void)
{
    uint8_t pkt[256];
    uint8_t pl[40];
    uint8_t ip6[16], remote[16];
    size_t n;
    sd_pkt_view_t v;

    memset(pl, 0xAB, sizeof(pl));
    n = mk_tcp4(pkt, pl, sizeof(pl), 1000, 500, 5555, 443);
    CHECK(sd_pkt_parse(pkt, n, &v));
    CHECK(v.is_v6 == 0 && v.proto == 6 && v.sport == 5555 && v.dport == 443);
    CHECK(v.payload_len == sizeof(pl) && v.payload == pkt + 40);
    CHECK(v.ip_hdr_len == 20 && v.l4_hdr_len == 20);
    CHECK(v.ttl == 64);
    CHECK(v.src[0] == 10 && v.src[3] == 1 && v.dst[0] == 20 && v.dst[3] == 2);
    for (int i = 4; i < 16; i++) { CHECK(v.src[i] == 0); CHECK(v.dst[i] == 0); }

    /* bozuk uzunluk / versiyon */
    pkt[2] = 0xff; pkt[3] = 0xff;
    CHECK(!sd_pkt_parse(pkt, n, &v));
    n = mk_tcp4(pkt, pl, sizeof(pl), 1000, 500, 5555, 443);
    pkt[0] = 0x55;
    CHECK(!sd_pkt_parse(pkt, n, &v));

    n = mk_udp6(pkt, k_stun, sizeof(k_stun), 50000, 50001);
    CHECK(sd_pkt_parse(pkt, n, &v));
    CHECK(v.is_v6 == 1 && v.proto == 17 && v.sport == 50000 && v.dport == 50001);
    CHECK(v.payload_len == sizeof(k_stun) && v.ip_hdr_len == 40 && v.l4_hdr_len == 8);
    CHECK(v.ttl == 64);
    for (int i = 0; i < 16; i++) { ip6[i] = (uint8_t)(0x20 + i); remote[i] = (uint8_t)(0x40 + i); }
    CHECK(memcmp(v.src, ip6, 16) == 0 && memcmp(v.dst, remote, 16) == 0);

    /* kisa paket */
    CHECK(!sd_pkt_parse(pkt, 10, &v));
}

static void test_tcp_bypass(void)
{
    uint8_t ch[1024], pkt[2048];
    size_t ch_len, pkt_len, host_off;
    sd_pkt_view_t v;
    sd_out_pkt_t outs[SD_MAX_OUTS];
    const sd_bypass_cfg_t *cfg;
    int n;

    ch_len = build_client_hello(ch, "gateway.discord.gg", &host_off);
    pkt_len = mk_tcp4(pkt, ch, ch_len, 1000, 500, 5555, 443);
    CHECK(sd_pkt_parse(pkt, pkt_len, &v));

    /* --- Varsayilan profil: fake + tail + head --- */
    cfg = sd_profile_cfg(SD_PROFILE_DEFAULT);
    n = sd_build_tcp(cfg, pkt, pkt_len, &v, outs, SD_MAX_OUTS);
    CHECK(n == 3);
    if (n == 3) {
        sd_pkt_view_t f, t, h;

        /* 0: sahte paket */
        CHECK(sd_pkt_parse(outs[0].data, outs[0].len, &f));
        CHECK(outs[0].len == 40 + g_fake_tls_ch_len);
        CHECK(f.payload_len == g_fake_tls_ch_len);
        CHECK(memcmp(f.payload, g_fake_tls_ch, g_fake_tls_ch_len) == 0);
        CHECK(f.sport == 5555 && f.dport == 443);
        CHECK(get32(outs[0].data + 24) == (uint32_t)(1000 - 10000));
        CHECK(get32(outs[0].data + 28) == (uint32_t)(500 - 66000));
        CHECK(sd_pkt_checksums_valid(outs[0].data, outs[0].len));
        CHECK(outs[0].bad_tcp_csum == 0);

        /* 1: tail (ilk 2 bayt cikarilmis), seq+2 */
        CHECK(sd_pkt_parse(outs[1].data, outs[1].len, &t));
        CHECK(t.payload_len == ch_len - 2);
        CHECK(memcmp(t.payload, ch + 2, ch_len - 2) == 0);
        CHECK(get32(outs[1].data + 24) == 1002);
        CHECK(sd_pkt_checksums_valid(outs[1].data, outs[1].len));

        /* 2: head (ilk 2 bayt), seq ayni */
        CHECK(sd_pkt_parse(outs[2].data, outs[2].len, &h));
        CHECK(h.payload_len == 2);
        CHECK(memcmp(h.payload, ch, 2) == 0);
        CHECK(get32(outs[2].data + 24) == 1000);
        CHECK(sd_pkt_checksums_valid(outs[2].data, outs[2].len));

        /* head + tail = orijinal payload */
        CHECK(h.payload_len + t.payload_len == ch_len);
        CHECK(memcmp(outs[2].data + 40, ch, 2) == 0);
    }

    /* --- Agresif profil: sahte paketin checksum'i bozuk --- */
    cfg = sd_profile_cfg(SD_PROFILE_AGGRESSIVE);
    n = sd_build_tcp(cfg, pkt, pkt_len, &v, outs, SD_MAX_OUTS);
    CHECK(n == 3);
    if (n == 3) {
        CHECK(outs[0].bad_tcp_csum == 1);
        CHECK(outs[1].bad_tcp_csum == 0);
        CHECK(outs[2].bad_tcp_csum == 0);
        CHECK(sd_pkt_checksums_valid(outs[0].data, outs[0].len) == 0);
        CHECK(sd_pkt_checksums_valid(outs[1].data, outs[1].len) == 1);
        CHECK(sd_pkt_checksums_valid(outs[2].data, outs[2].len) == 1);
    }

    /* Kucuk payload (<= frag_size): sadece fake */
    {
        uint8_t tiny[2] = {0x16, 0x03};
        pkt_len = mk_tcp4(pkt, tiny, 2, 1000, 500, 5555, 443);
        CHECK(sd_pkt_parse(pkt, pkt_len, &v));
        n = sd_build_tcp(sd_profile_cfg(SD_PROFILE_DEFAULT), pkt, pkt_len, &v, outs, SD_MAX_OUTS);
        CHECK(n == 1);
    }
}

static void test_udp_bypass(void)
{
    uint8_t pkt[2048];
    size_t pkt_len;
    sd_pkt_view_t v;
    sd_out_pkt_t outs[SD_MAX_OUTS];
    const sd_bypass_cfg_t *cfg = sd_profile_cfg(SD_PROFILE_DEFAULT);
    int n, i;

    /* IPv4 */
    pkt_len = mk_udp4(pkt, k_stun, sizeof(k_stun), 50000, 50001);
    CHECK(sd_pkt_parse(pkt, pkt_len, &v));
    n = sd_build_udp(cfg, pkt, pkt_len, &v, 5, outs, SD_MAX_OUTS);
    CHECK(n == (int)cfg->udp_repeats + 1);
    if (n == (int)cfg->udp_repeats + 1) {
        for (i = 0; i < (int)cfg->udp_repeats; i++) {
            sd_pkt_view_t f;
            CHECK(sd_pkt_parse(outs[i].data, outs[i].len, &f));
            CHECK(f.proto == 17 && f.sport == 50000 && f.dport == 50001);
            CHECK(f.ttl == 5);
            CHECK(f.payload_len == g_fake_udp_payload_len);
            CHECK(memcmp(f.payload, g_fake_udp_payload, g_fake_udp_payload_len) == 0);
            CHECK(outs[i].len == 28 + g_fake_udp_payload_len);
            CHECK(sd_pkt_checksums_valid(outs[i].data, outs[i].len));
            CHECK(outs[i].bad_tcp_csum == 0);
        }
        CHECK(outs[n - 1].len == pkt_len);
        CHECK(outs[n - 1].bad_tcp_csum == 0);
        CHECK(memcmp(outs[n - 1].data, pkt, pkt_len) == 0);
        CHECK(sd_pkt_checksums_valid(outs[n - 1].data, outs[n - 1].len) == 0); /* orijinal checksum'siz */
    }

    /* IPv6 */
    pkt_len = mk_udp6(pkt, k_stun, sizeof(k_stun), 19295, 19296);
    CHECK(sd_pkt_parse(pkt, pkt_len, &v));
    n = sd_build_udp(cfg, pkt, pkt_len, &v, 7, outs, SD_MAX_OUTS);
    CHECK(n == (int)cfg->udp_repeats + 1);
    if (n == (int)cfg->udp_repeats + 1) {
        sd_pkt_view_t f;
        CHECK(sd_pkt_parse(outs[0].data, outs[0].len, &f));
        CHECK(f.is_v6 == 1 && f.ttl == 7 && f.payload_len == g_fake_udp_payload_len);
        CHECK(outs[0].len == 48 + g_fake_udp_payload_len);
        CHECK(outs[0].data[4] == 0x04 && outs[0].data[5] == (uint8_t)((8 + g_fake_udp_payload_len) & 0xff));
        CHECK(sd_pkt_checksums_valid(outs[0].data, outs[0].len));
        CHECK(memcmp(outs[n - 1].data, pkt, pkt_len) == 0);
    }

    /* fake_ttl=0 -> yalniz orijinal */
    n = sd_build_udp(cfg, pkt, pkt_len, &v, 0, outs, SD_MAX_OUTS);
    CHECK(n == 1);
}

static void test_udp_flow_cache(void)
{
    sd_udp_flow_cache_t c;
    uint8_t pkt[256];
    uint8_t nonstun[16] = {0x80, 0x60, 0, 1, 2, 3, 4, 5};
    size_t len;
    sd_pkt_view_t v, v2;

    sd_udp_flow_init(&c);

    len = mk_udp4(pkt, k_stun, sizeof(k_stun), 50000, 50001);
    CHECK(sd_pkt_parse(pkt, len, &v));
    CHECK(sd_udp_flow_check(&c, &v, 1000) == 1);       /* STUN goruldu */

    len = mk_udp4(pkt, nonstun, sizeof(nonstun), 50000, 50001);
    CHECK(sd_pkt_parse(pkt, len, &v2));
    CHECK(sd_udp_flow_check(&c, &v2, 2000) == 1);      /* ayni 5'li, isaretli */

    /* farkli hedef port, STUN degil -> ilgilenilmez */
    len = mk_udp4(pkt, nonstun, sizeof(nonstun), 50000, 50002);
    CHECK(sd_pkt_parse(pkt, len, &v2));
    CHECK(sd_udp_flow_check(&c, &v2, 3000) == 0);

    /* expire sonrasi ayni 5'li STUN degil -> 0 */
    CHECK(sd_udp_flow_check(&c, &v, 2000 + SD_UDP_FLOW_EXPIRE_MS + 1) == 0);
}

static void test_udp_ports(void)
{
    CHECK(sd_udp_port_is_voice(19294));
    CHECK(sd_udp_port_is_voice(19344));
    CHECK(sd_udp_port_is_voice(50000));
    CHECK(sd_udp_port_is_voice(50100));
    CHECK(!sd_udp_port_is_voice(19293));
    CHECK(!sd_udp_port_is_voice(19345));
    CHECK(!sd_udp_port_is_voice(49999));
    CHECK(!sd_udp_port_is_voice(50101));
    CHECK(!sd_udp_port_is_voice(443));
    CHECK(!sd_udp_port_is_voice(80));
}

static void test_checksum_tamper(void)
{
    uint8_t ch[1024], pkt[2048];
    size_t ch_len, pkt_len, host_off;
    sd_pkt_view_t v;
    sd_out_pkt_t outs[SD_MAX_OUTS];
    int n;

    ch_len = build_client_hello(ch, "discord.com", &host_off);
    pkt_len = mk_tcp4(pkt, ch, ch_len, 1000, 500, 5555, 443);
    CHECK(sd_pkt_parse(pkt, pkt_len, &v));
    n = sd_build_tcp(sd_profile_cfg(SD_PROFILE_DEFAULT), pkt, pkt_len, &v, outs, SD_MAX_OUTS);
    CHECK(n == 3);
    if (n == 3) {
        CHECK(sd_pkt_checksums_valid(outs[2].data, outs[2].len));
        outs[2].data[40] ^= 0x01; /* payload bozuldu */
        CHECK(!sd_pkt_checksums_valid(outs[2].data, outs[2].len));
        outs[2].data[40] ^= 0x01;
        outs[2].data[10] ^= 0x01; /* IPv4 baslik checksum bozuldu */
        CHECK(!sd_pkt_checksums_valid(outs[2].data, outs[2].len));
    }
}

/* ---------- DNS (gecici yonlendirme) ---------- */
static size_t mk_dns(uint8_t *out, uint16_t txid, int qr, const char *name, uint16_t qtype)
{
    size_t n = 0;
    const char *p = name;

    out[n++] = (uint8_t)(txid >> 8);
    out[n++] = (uint8_t)(txid & 0xff);
    out[n++] = (uint8_t)(qr ? 0x81 : 0x01);
    out[n++] = 0x00;
    out[n++] = 0; out[n++] = 1; /* QDCOUNT */
    out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 0;
    out[n++] = 0; out[n++] = 0;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63)
            break;
        out[n++] = (uint8_t)l;
        memcpy(out + n, p, l);
        n += l;
        p += l;
        if (*p == '.')
            p++;
    }
    out[n++] = 0;
    out[n++] = (uint8_t)(qtype >> 8);
    out[n++] = (uint8_t)(qtype & 0xff);
    out[n++] = 0; out[n++] = 1; /* QCLASS IN */
    return n;
}

static void test_dns_names(void)
{
    uint8_t msg[300];
    size_t n;
    char name[256];

    n = mk_dns(msg, 0x1234, 0, "Updates.Discord.COM", 1);
    CHECK(dns_parse_qname(msg, n, name, sizeof(name)) == 1);
    CHECK(strcmp(name, "updates.discord.com") == 0);
    CHECK(dns_query_is_discord(msg, n) == 1);
    CHECK(dns_is_response(msg, n) == 0);
    CHECK(dns_txid(msg, n) == 0x1234);

    n = mk_dns(msg, 0xabcd, 0, "gateway.discord.gg", 28);
    CHECK(dns_query_is_discord(msg, n) == 1);
    CHECK(dns_parse_qname(msg, n, name, sizeof(name)) == 1);
    CHECK(strcmp(name, "gateway.discord.gg") == 0);
    CHECK(dns_txid(msg, n) == 0xabcd);

    n = mk_dns(msg, 1, 0, "cdn.discordapp.com", 1);
    CHECK(dns_query_is_discord(msg, n) == 1);
    n = mk_dns(msg, 1, 0, "api.discordapp.net", 1);
    CHECK(dns_query_is_discord(msg, n) == 1);
    n = mk_dns(msg, 1, 0, "discord.com", 1);
    CHECK(dns_query_is_discord(msg, n) == 1);
    n = mk_dns(msg, 1, 0, "discord-attachments-uploads-prd.storage.googleapis.com", 1);
    CHECK(dns_query_is_discord(msg, n) == 1);

    /* Yanit: sorgu degil */
    n = mk_dns(msg, 0x1234, 1, "updates.discord.com", 1);
    CHECK(dns_is_response(msg, n) == 1);
    CHECK(dns_query_is_discord(msg, n) == 0);
    CHECK(dns_txid(msg, n) == 0x1234);

    /* Discord olmayan / benzer adlar */
    n = mk_dns(msg, 7, 0, "example.com", 1);
    CHECK(dns_query_is_discord(msg, n) == 0);
    n = mk_dns(msg, 7, 0, "notdiscord.com", 1);
    CHECK(dns_query_is_discord(msg, n) == 0);
    n = mk_dns(msg, 7, 0, "mydiscord.com", 1);
    CHECK(dns_query_is_discord(msg, n) == 0);
    n = mk_dns(msg, 7, 0, "discord.com.evil.example", 1);
    CHECK(dns_query_is_discord(msg, n) == 0);
    n = mk_dns(msg, 7, 0, "updates.discord.com.tr", 1);
    CHECK(dns_query_is_discord(msg, n) == 0);

    /* Bozuk / kesik mesajlar */
    n = mk_dns(msg, 7, 0, "discord.com", 1);
    CHECK(dns_parse_qname(msg, 11, name, sizeof(name)) == 0);
    CHECK(dns_query_is_discord(msg, 11) == 0);
    CHECK(dns_parse_qname(msg, n - 6, name, sizeof(name)) == 0);
    CHECK(dns_query_is_discord(msg, n - 6) == 0);
    CHECK(dns_parse_qname(msg, n, name, 4) == 0);
    CHECK(dns_parse_qname(msg, n, NULL, 256) == 0);
    CHECK(dns_parse_qname(NULL, n, name, sizeof(name)) == 0);
    CHECK(dns_txid(msg, 1) == 0);
    CHECK(dns_txid(NULL, 4) == 0);
    CHECK(dns_is_response(msg, 4) == 0);
    CHECK(dns_is_response(NULL, 12) == 0);

    /* QDCOUNT = 0 */
    msg[4] = 0; msg[5] = 0;
    CHECK(dns_parse_qname(msg, n, name, sizeof(name)) == 0);
    CHECK(dns_query_is_discord(msg, n) == 0);

    /* Kok ad (tek 0 bayt) */
    {
        uint8_t rootq[17] = {0};
        rootq[0] = 0; rootq[1] = 1; rootq[2] = 1; rootq[3] = 0;
        rootq[4] = 0; rootq[5] = 1;
        rootq[13] = 0; rootq[14] = 1; rootq[15] = 0; rootq[16] = 1;
        CHECK(dns_parse_qname(rootq, sizeof(rootq), name, sizeof(name)) == 0);
        CHECK(dns_query_is_discord(rootq, sizeof(rootq)) == 0);
    }
    /* Etiket uzunlugu 63'ten buyuk: bozuk */
    {
        uint8_t bad[96];
        memset(bad, 0, sizeof(bad));
        bad[1] = 1; bad[2] = 1; bad[5] = 1;
        bad[12] = 64;
        memset(bad + 13, 'a', 64);
        bad[77] = 0;
        CHECK(dns_parse_qname(bad, 78, name, sizeof(name)) == 0);
    }
    /* Sikistirma isaretcisi soru adinda: reddet */
    {
        uint8_t ptr[16] = {0};
        ptr[1] = 1; ptr[2] = 1; ptr[5] = 1;
        ptr[12] = 0xC0; ptr[13] = 0x0C;
        CHECK(dns_parse_qname(ptr, sizeof(ptr), name, sizeof(name)) == 0);
    }

    /* Soru ozeti: ad + QTYPE + QCLASS; txid ve QR'dan bagimsiz, harf duyarsiz */
    {
        uint8_t a[300], b[300];
        size_t an, bn;
        uint32_t h;

        an = mk_dns(a, 0x1234, 0, "Updates.Discord.COM", 1);
        h = dns_question_hash(a, an);
        CHECK(h != 0);
        CHECK(dns_question_hash(a, an) == h);
        bn = mk_dns(b, 0x9999, 0, "updates.discord.com", 1);
        CHECK(dns_question_hash(b, bn) == h);          /* txid farkli, ayni soru */
        bn = mk_dns(b, 0x1234, 1, "updates.discord.com", 1);
        CHECK(dns_question_hash(b, bn) == h);          /* yanit ayni soruyu tasir */
        bn = mk_dns(b, 0x1234, 0, "updates.discord.com", 28);
        CHECK(dns_question_hash(b, bn) != 0 && dns_question_hash(b, bn) != h); /* AAAA != A */
        bn = mk_dns(b, 0x1234, 0, "updates.discord.org", 1);
        CHECK(dns_question_hash(b, bn) != 0 && dns_question_hash(b, bn) != h);
        bn = mk_dns(b, 0x1234, 0, "pdates.discord.com", 1);
        CHECK(dns_question_hash(b, bn) != 0 && dns_question_hash(b, bn) != h);
        CHECK(dns_question_hash(a, an - 2) == 0);      /* eksik QCLASS */
        CHECK(dns_question_hash(a, 11) == 0);
        CHECK(dns_question_hash(NULL, 20) == 0);
    }
}

static void test_udp_builders(void)
{
    static const uint8_t src4[4] = {192, 168, 1, 6};
    static const uint8_t dst4[4] = {1, 1, 1, 1};
    static const uint8_t src6[16] = {0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x01};
    static const uint8_t dst6[16] = {0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x02};
    static const uint8_t payload[12] = "hello-dns!!!";
    uint8_t pkt[160], synth[160];
    size_t len = 0, slen = 0;
    sd_pkt_view_t v;

    CHECK(sd_build_ipv4_udp(NULL, dst4, 50000, 53, 64, payload, 12, pkt, sizeof(pkt), &len) == 0);
    CHECK(sd_build_ipv4_udp(src4, dst4, 50000, 53, 64, payload, 12, pkt, 39, &len) == 0);
    CHECK(sd_build_ipv4_udp(src4, dst4, 50000, 53, 64, payload, 12, pkt, sizeof(pkt), &len) == 1);
    CHECK(len == 20 + 8 + 12);
    CHECK(sd_pkt_checksums_valid(pkt, len) == 1);
    CHECK(sd_pkt_parse(pkt, len, &v));
    CHECK(!v.is_v6 && v.proto == 17 && v.sport == 50000 && v.dport == 53);
    CHECK(v.ttl == 64 && v.payload_len == 12 && memcmp(v.payload, payload, 12) == 0);
    CHECK(memcmp(v.src, src4, 4) == 0 && memcmp(v.dst, dst4, 4) == 0);

    /* IPv6 UDP olustur */
    CHECK(sd_build_ipv6_udp(src6, dst6, 53, 50000, 64, payload, 12, synth, 59, &slen) == 0);
    CHECK(sd_build_ipv6_udp(src6, dst6, 53, 50000, 64, payload, 12, synth, sizeof(synth), &slen) == 1);
    CHECK(slen == 40 + 8 + 12);
    CHECK(sd_pkt_checksums_valid(synth, slen) == 1);
    CHECK(sd_pkt_parse(synth, slen, &v));
    CHECK(v.is_v6 && v.proto == 17 && v.sport == 53 && v.dport == 50000);
    CHECK(v.ttl == 64 && v.payload_len == 12 && memcmp(v.payload, payload, 12) == 0);
    CHECK(memcmp(v.src, src6, 16) == 0 && memcmp(v.dst, dst6, 16) == 0);
    CHECK(!(synth[46] == 0 && synth[47] == 0)); /* IPv6 UDP checksum zorunlu */

    /* IPv6 paketi IPv4 yardimcisiyla yeniden yazilmaz */
    CHECK(sd_pkt_ipv4_udp_rewrite(synth, slen, src4, dst4) == 0);

    /* IPv4 UDP adres yeniden yazimi + checksum gecerliligi */
    CHECK(sd_build_ipv4_udp(src4, dst4, 50000, 53, 64, payload, 12, pkt, sizeof(pkt), &len) == 1);
    {
        static const uint8_t new_src[4] = {192, 168, 1, 1};
        static const uint8_t new_dst[4] = {8, 8, 8, 8};
        CHECK(sd_pkt_ipv4_udp_rewrite(pkt, len, new_src, new_dst) == 1);
        CHECK(sd_pkt_checksums_valid(pkt, len) == 1);
        CHECK(sd_pkt_parse(pkt, len, &v));
        CHECK(memcmp(v.src, new_src, 4) == 0 && memcmp(v.dst, new_dst, 4) == 0);
        CHECK(v.payload_len == 12 && memcmp(v.payload, payload, 12) == 0);
        CHECK(v.sport == 50000 && v.dport == 53 && v.ttl == 64);

        CHECK(sd_pkt_ipv4_udp_rewrite(pkt, len, NULL, dst4) == 1);
        CHECK(sd_pkt_checksums_valid(pkt, len) == 1);
        CHECK(sd_pkt_parse(pkt, len, &v));
        CHECK(memcmp(v.src, new_src, 4) == 0 && memcmp(v.dst, dst4, 4) == 0);
    }
    CHECK(sd_pkt_ipv4_udp_rewrite(NULL, 28, src4, dst4) == 0);
}

static void test_dns_flow_cache(void)
{
    static const uint8_t src4[4] = {192, 168, 1, 6};
    static const uint8_t dns4[4] = {192, 168, 1, 1};
    static const uint8_t other4[4] = {192, 168, 1, 7};
    static const uint8_t src6[16] = {0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x99};
    static const uint8_t dns6[16] = {0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x01};
    static const uint8_t wire4[4] = {192, 168, 1, 6};
    uint8_t q[300], pkt[400];
    size_t qn, len;
    sd_dns_flow_cache_t c;
    sd_dns_flow_t *f;
    sd_pkt_view_t v;
    int i;

    sd_dns_flow_init(&c);
    CHECK(c.e[0].used == 0);

    /* IPv4 sorgusu: 192.168.1.6:53000 -> 192.168.1.1:53, txid 0x1111 */
    qn = mk_dns(q, 0x1111, 0, "updates.discord.com", 1);
    CHECK(sd_build_ipv4_udp(src4, dns4, 53000, 53, 128, q, qn, pkt, sizeof(pkt), &len) == 1);
    CHECK(sd_pkt_parse(pkt, len, &v));
    f = sd_dns_flow_query(&c, &v, 0x1111, v.src, 1000);
    CHECK(f != NULL);
    if (f) {
        CHECK(f->used == 1 && f->orig_is_v6 == 0);
        CHECK(memcmp(f->orig_client, src4, 4) == 0);
        CHECK(memcmp(f->orig_dns, dns4, 4) == 0);
        CHECK(memcmp(f->wire_src, wire4, 4) == 0);
        CHECK(f->client_port == 53000 && f->txid == 0x1111);
    }
    /* Ayni sorgunun tekrari ayni kaydi dondurur, yeni kayit acmaz */
    f = sd_dns_flow_query(&c, &v, 0x1111, wire4, 2000);
    CHECK(f != NULL && f->last_ms == 2000);
    CHECK(c.e[1].used == 0);
    /* txid farkli -> yeni kayit */
    f = sd_dns_flow_query(&c, &v, 0x2222, wire4, 2000);
    CHECK(f != NULL && c.e[1].used == 1 && c.e[0].txid == 0x1111);

    /* Yanit: 1.1.1.1:53 -> 192.168.1.6:53000, txid 0x1111 */
    qn = mk_dns(q, 0x1111, 1, "updates.discord.com", 1);
    CHECK(sd_build_ipv4_udp(dns4, src4, 53, 53000, 64, q, qn, pkt, sizeof(pkt), &len) == 1);
    CHECK(sd_pkt_parse(pkt, len, &v));
    f = sd_dns_flow_response(&c, &v, 0x1111, v.dst, 3000);
    CHECK(f != NULL);
    if (f) {
        CHECK(f->orig_is_v6 == 0);
        CHECK(memcmp(f->orig_dns, dns4, 4) == 0);
        CHECK(memcmp(f->orig_client, src4, 4) == 0);
        CHECK(f->txid == 0x1111 && f->client_port == 53000);
    }
    /* Yanlis txid / yanlis hedef / yanlis port eslesmez */
    CHECK(sd_dns_flow_response(&c, &v, 0x1112, v.dst, 3000) == NULL);
    CHECK(sd_dns_flow_response(&c, &v, 0x1111, other4, 3000) == NULL);
    {
        uint8_t p2[400];
        size_t l2;
        sd_pkt_view_t v2;
        CHECK(sd_build_ipv4_udp(dns4, src4, 53, 53001, 64, q, qn, p2, sizeof(p2), &l2) == 1);
        CHECK(sd_pkt_parse(p2, l2, &v2));
        CHECK(sd_dns_flow_response(&c, &v2, 0x1111, v2.dst, 3000) == NULL);
        /* dogru port ama baska istemci adresi (wire4 degil) */
        CHECK(sd_dns_flow_response(&c, &v2, 0x1111, other4, 3000) == NULL);
    }

    /* Zaman asimi: 0x1111 kaydinin son islemi 3000; 13001'de (10001 ms) olmus olmali.
     * Basarisiz eslesme kaydi yenilemez. */
    CHECK(sd_dns_flow_response(&c, &v, 0x1111, v.dst, 13001) == NULL);
    /* Sinir: 0x2222 kaydi 2000'de olusturuldu, hic yenilenmedi; 12000'de (10000 ms) hala gecerli. */
    CHECK(sd_dns_flow_response(&c, &v, 0x2222, v.dst, 12000) != NULL);

    /* IPv6 istemci sorgusu: fe80::99:5353 -> fe80::1:53, wire_src = 192.168.1.6 */
    qn = mk_dns(q, 0x3333, 0, "gateway.discord.gg", 28);
    CHECK(sd_build_ipv6_udp(src6, dns6, 5353, 53, 64, q, qn, pkt, sizeof(pkt), &len) == 1);
    CHECK(sd_pkt_parse(pkt, len, &v));
    f = sd_dns_flow_query(&c, &v, 0x3333, wire4, 20000);
    CHECK(f != NULL);
    if (f) {
        CHECK(f->orig_is_v6 == 1);
        CHECK(memcmp(f->orig_client, src6, 16) == 0);
        CHECK(memcmp(f->orig_dns, dns6, 16) == 0);
        CHECK(memcmp(f->wire_src, wire4, 4) == 0);
        CHECK(f->client_port == 5353 && f->txid == 0x3333);
    }
    /* Sentetik IPv4 yaniti: 1.1.1.1:53 -> 192.168.1.6:5353, txid 0x3333 */
    qn = mk_dns(q, 0x3333, 1, "gateway.discord.gg", 28);
    CHECK(sd_build_ipv4_udp(dns6, wire4, 53, 5353, 64, q, qn, pkt, sizeof(pkt), &len) == 1);
    CHECK(sd_pkt_parse(pkt, len, &v));
    f = sd_dns_flow_response(&c, &v, 0x3333, v.dst, 21000);
    CHECK(f != NULL && f->orig_is_v6 == 1);
    /* Zaman asimi: 21000 + 10001 ms sonra eslesmez */
    CHECK(sd_dns_flow_response(&c, &v, 0x3333, v.dst, 31001) == NULL);

    /* Ayni istemci portu ve txid, farkli QTYPE (A/AAAA) -> ayri kayitlar.
     * Yanit, yalnizca kendi sorusunun ozetine sahip kayda eslesmelidir. */
    sd_dns_flow_init(&c);
    {
        uint8_t qa[64], qaaaa[64], pa[160], paaaa[160], pr[160];
        size_t la, laaaa, lpa, lpaaaa, lpr;
        sd_pkt_view_t va, vaaaa, vr;
        uint32_t now = 50000;

        la = mk_dns(qa, 0x5555, 0, "discord.com", 1);
        laaaa = mk_dns(qaaaa, 0x5555, 0, "discord.com", 28);
        CHECK(sd_build_ipv4_udp(src4, dns4, 55000, 53, 64, qa, la, pa, sizeof(pa), &lpa) == 1);
        CHECK(sd_build_ipv4_udp(src4, dns4, 55000, 53, 64, qaaaa, laaaa, paaaa, sizeof(paaaa), &lpaaaa) == 1);
        CHECK(sd_pkt_parse(pa, lpa, &va));
        CHECK(sd_pkt_parse(paaaa, lpaaaa, &vaaaa));
        f = sd_dns_flow_query(&c, &va, 0x5555, src4, now);
        CHECK(f != NULL && f->qhash != 0);
        f = sd_dns_flow_query(&c, &vaaaa, 0x5555, src4, now);
        CHECK(f != NULL);
        CHECK(c.e[0].used && c.e[1].used);
        CHECK(c.e[0].qhash != c.e[1].qhash);

        la = mk_dns(qa, 0x5555, 1, "discord.com", 1);
        CHECK(sd_build_ipv4_udp(dns4, src4, 53, 55000, 64, qa, la, pr, sizeof(pr), &lpr) == 1);
        CHECK(sd_pkt_parse(pr, lpr, &vr));
        f = sd_dns_flow_response(&c, &vr, 0x5555, src4, now + 1);
        CHECK(f != NULL && f->qhash == c.e[0].qhash);

        laaaa = mk_dns(qaaaa, 0x5555, 1, "discord.com", 28);
        CHECK(sd_build_ipv4_udp(dns4, src4, 53, 55000, 64, qaaaa, laaaa, pr, sizeof(pr), &lpr) == 1);
        CHECK(sd_pkt_parse(pr, lpr, &vr));
        f = sd_dns_flow_response(&c, &vr, 0x5555, src4, now + 2);
        CHECK(f != NULL && f->qhash == c.e[1].qhash);
    }

    /* Tablo dolunca en eski kayit atilir; yeni kayit eklenir */
    sd_dns_flow_init(&c);
    {
        uint8_t base[400], resp[400];
        size_t blen, rlen;
        sd_pkt_view_t qv, rv;
        uint8_t qpayload[32];
        size_t qplen = mk_dns(qpayload, 1, 0, "x", 1);

        CHECK(sd_build_ipv4_udp(src4, dns4, 54000, 53, 64, qpayload, qplen, base, sizeof(base), &blen) == 1);
        CHECK(sd_pkt_parse(base, blen, &qv));
        CHECK(sd_build_ipv4_udp(dns4, src4, 53, 54000, 64, qpayload, qplen, resp, sizeof(resp), &rlen) == 1);
        CHECK(sd_pkt_parse(resp, rlen, &rv));
        for (i = 0; i < SD_DNS_FLOW_TABLE; i++) {
            uint8_t w[4] = {10, 0, 0, (uint8_t)(i + 1)};
            CHECK(sd_dns_flow_query(&c, &qv, (uint16_t)(i + 1), w, (uint32_t)(1000 + i)) != NULL);
        }
        for (i = 0; i < SD_DNS_FLOW_TABLE; i++)
            CHECK(c.e[i].used == 1);
        {
            static const uint8_t wnew[4] = {10, 0, 0, 99};
            static const uint8_t wold[4] = {10, 0, 0, 1};
            int used = 0;
            CHECK(sd_dns_flow_query(&c, &qv, 0x7777, wnew, 5000) != NULL);
            for (i = 0; i < SD_DNS_FLOW_TABLE; i++)
                used += c.e[i].used ? 1 : 0;
            CHECK(used == SD_DNS_FLOW_TABLE);
            /* En eski (txid 1, last_ms 1000) atildi; en yeni bulunur */
            CHECK(sd_dns_flow_response(&c, &rv, 1, wold, 5001) == NULL);
            CHECK(sd_dns_flow_response(&c, &rv, 0x7777, wnew, 5001) != NULL);
        }
    }
}

int main(void)
{
    test_host_matching();
    test_tls_sni();
    test_stun();
    test_auto_ttl();
    test_ttl_table();
    test_parse();
    test_tcp_bypass();
    test_udp_bypass();
    test_udp_flow_cache();
    test_udp_ports();
    test_checksum_tamper();
    test_dns_names();
    test_udp_builders();
    test_dns_flow_cache();

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
