#include "bypass.h"
#include "tls.h"
#include "fake_payloads.h"
#include <string.h>

/* Varsayilan profil: GoodbyeDPI -6 (wrong-seq + reverse-frag) esdegeri.
 * Agresif profil: GoodbyeDPI -8 (wrong-seq + wrong-chksum + reverse-frag) esdegeri. */
static const sd_bypass_cfg_t g_profiles[SD_PROFILE_COUNT] = {
    /* PROFILE_DEFAULT    */ { 1, 1, 0, 1, 2, 4 },
    /* PROFILE_AGGRESSIVE */ { 1, 1, 1, 1, 2, 8 },
};

const sd_bypass_cfg_t *sd_profile_cfg(int profile)
{
    if (profile < 0 || profile >= SD_PROFILE_COUNT)
        profile = SD_PROFILE_DEFAULT;
    return &g_profiles[profile];
}

int sd_udp_port_is_voice(uint16_t port)
{
    return (port >= 19294 && port <= 19344) || (port >= 50000 && port <= 50100);
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

static uint32_t csum_bytes(uint32_t sum, const uint8_t *p, size_t n)
{
    while (n >= 2) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        n -= 2;
    }
    if (n)
        sum += (uint32_t)p[0] << 8;
    return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)(~sum & 0xffff);
}

int sd_pkt_parse(uint8_t *packet, size_t len, sd_pkt_view_t *v)
{
    uint8_t ver;
    size_t l4len;
    uint8_t *l4;

    if (!packet || !v || len < 20)
        return 0;
    memset(v, 0, sizeof(*v));

    ver = (uint8_t)(packet[0] >> 4);
    if (ver == 4) {
        size_t ihl = (size_t)(packet[0] & 0x0f) * 4;
        size_t total;
        if (ihl < 20 || len < ihl)
            return 0;
        total = rd16(packet + 2);
        if (total < ihl || total > len)
            return 0;
        v->is_v6 = 0;
        v->ip_hdr_len = ihl;
        v->total_len = total;
        v->proto = packet[9];
        v->ttl = packet[8];
        memcpy(v->src, packet + 12, 4);
        memcpy(v->dst, packet + 16, 4);
    } else if (ver == 6) {
        size_t plen;
        if (len < 48)
            return 0;
        plen = rd16(packet + 4);
        if (40 + plen > len)
            return 0;
        v->is_v6 = 1;
        v->ip_hdr_len = 40;
        v->total_len = 40 + plen;
        v->proto = packet[6];
        v->ttl = packet[7];
        memcpy(v->src, packet + 8, 16);
        memcpy(v->dst, packet + 24, 16);
    } else {
        return 0;
    }

    l4len = v->total_len - v->ip_hdr_len;
    l4 = packet + v->ip_hdr_len;

    if (v->proto == 6) {
        size_t doff;
        if (l4len < 20)
            return 0;
        doff = (size_t)(l4[12] >> 4) * 4;
        if (doff < 20 || doff > l4len)
            return 0;
        v->l4_hdr_len = doff;
        v->sport = rd16(l4);
        v->dport = rd16(l4 + 2);
    } else if (v->proto == 17) {
        size_t ulen;
        if (l4len < 8)
            return 0;
        ulen = rd16(l4 + 4);
        if (ulen < 8)
            return 0;
        if (ulen > l4len)
            ulen = l4len;
        l4len = ulen;
        v->l4_hdr_len = 8;
        v->sport = rd16(l4);
        v->dport = rd16(l4 + 2);
    } else {
        return 0;
    }

    v->payload = l4 + v->l4_hdr_len;
    v->payload_len = l4len - v->l4_hdr_len;
    return 1;
}

static uint32_t pseudo_hdr_sum(const uint8_t *ip_hdr, int is_v6, uint8_t proto, size_t l4_len)
{
    uint32_t sum = 0;
    if (!is_v6) {
        sum = csum_bytes(sum, ip_hdr + 12, 8);
        sum += proto;
        sum += (uint32_t)(l4_len & 0xffff);
    } else {
        sum = csum_bytes(sum, ip_hdr + 8, 32);
        sum += (uint32_t)(l4_len & 0xffffffff);
        sum += proto;
    }
    return sum;
}

/* IP boyut alanlari ve UDP uzunluk alani coktan yazilmis olmalidir. */
static void recalc_l4(uint8_t *pkt, int is_v6, size_t ip_hdr_len, size_t l4_len, uint8_t proto)
{
    uint8_t *l4 = pkt + ip_hdr_len;
    uint32_t sum;
    uint16_t c;

    if (proto == 6) {
        l4[16] = 0;
        l4[17] = 0;
    } else if (proto == 17) {
        l4[6] = 0;
        l4[7] = 0;
    }

    if (!is_v6) {
        pkt[10] = 0;
        pkt[11] = 0;
        wr16(pkt + 10, csum_fold(csum_bytes(0, pkt, ip_hdr_len)));
    }

    sum = pseudo_hdr_sum(pkt, is_v6, proto, l4_len);
    sum = csum_bytes(sum, l4, l4_len);
    c = csum_fold(sum);
    if (proto == 17 && c == 0)
        c = 0xffff;
    if (proto == 6)
        wr16(l4 + 16, c);
    else if (proto == 17)
        wr16(l4 + 6, c);
}

int sd_pkt_checksums_valid(const uint8_t *packet, size_t len)
{
    sd_pkt_view_t v;
    const uint8_t *l4;
    size_t l4len;
    uint32_t sum;

    if (!sd_pkt_parse((uint8_t *)packet, len, &v))
        return 0;

    if (!v.is_v6) {
        if (csum_fold(csum_bytes(0, packet, v.ip_hdr_len)) != 0)
            return 0;
    }

    l4 = packet + v.ip_hdr_len;
    l4len = v.l4_hdr_len + v.payload_len;

    if (v.proto == 17 && !v.is_v6 && rd16(l4 + 6) == 0)
        return 1; /* IPv4 UDP checksum opsiyonel */

    sum = pseudo_hdr_sum(packet, v.is_v6, v.proto, l4len);
    sum = csum_bytes(sum, l4, l4len);
    return csum_fold(sum) == 0;
}

int sd_pkt_ipv4_udp_rewrite(uint8_t *packet, size_t len,
                            const uint8_t *new_src, const uint8_t *new_dst)
{
    sd_pkt_view_t v;

    if (!packet || !sd_pkt_parse(packet, len, &v) || v.is_v6 || v.proto != 17)
        return 0;
    if (new_src)
        memcpy(packet + 12, new_src, 4);
    if (new_dst)
        memcpy(packet + 16, new_dst, 4);
    recalc_l4(packet, 0, v.ip_hdr_len, v.l4_hdr_len + v.payload_len, 17);
    return 1;
}

int sd_build_ipv4_udp(const uint8_t src[4], const uint8_t dst[4],
                      uint16_t sport, uint16_t dport, uint8_t ttl,
                      const uint8_t *payload, size_t payload_len,
                      uint8_t *out, size_t outcap, size_t *out_len)
{
    size_t l4len, total;

    if (!src || !dst || !out || !out_len || (payload_len > 0 && !payload))
        return 0;
    l4len = 8 + payload_len;
    total = 20 + l4len;
    if (payload_len > 65535 - 8 - 20 || total > outcap)
        return 0;

    memset(out, 0, 20);
    out[0] = 0x45;
    wr16(out + 2, (uint16_t)total);
    wr16(out + 6, 0x4000); /* DF */
    out[8] = ttl;
    out[9] = 17;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    wr16(out + 20, sport);
    wr16(out + 22, dport);
    wr16(out + 24, (uint16_t)l4len);
    if (payload_len)
        memcpy(out + 28, payload, payload_len);
    recalc_l4(out, 0, 20, l4len, 17);
    *out_len = total;
    return 1;
}

int sd_build_ipv6_udp(const uint8_t src[16], const uint8_t dst[16],
                      uint16_t sport, uint16_t dport, uint8_t hop_limit,
                      const uint8_t *payload, size_t payload_len,
                      uint8_t *out, size_t outcap, size_t *out_len)
{
    size_t l4len, total;

    if (!src || !dst || !out || !out_len || (payload_len > 0 && !payload))
        return 0;
    l4len = 8 + payload_len;
    total = 40 + l4len;
    if (l4len > 65535 || total > outcap)
        return 0;

    memset(out, 0, 40);
    out[0] = 0x60;
    wr16(out + 4, (uint16_t)l4len);
    out[6] = 17; /* Next Header: UDP */
    out[7] = hop_limit;
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    wr16(out + 40, sport);
    wr16(out + 42, dport);
    wr16(out + 44, (uint16_t)l4len);
    if (payload_len)
        memcpy(out + 48, payload, payload_len);
    recalc_l4(out, 1, 40, l4len, 17);
    *out_len = total;
    return 1;
}

/* Tek bir TCP varyanti (payload + seq/ack farki + bozuk checksum) uretir. */
static int build_tcp_variant(const uint8_t *orig, const sd_pkt_view_t *v,
                             const uint8_t *payload, size_t payload_len,
                             uint32_t seq_delta, uint32_t ack_delta, int wrong_chksum,
                             sd_out_pkt_t *out)
{
    size_t hdr_len;
    size_t total;
    size_t l4len;
    uint8_t *pkt;
    uint8_t *tcp;

    if (v->proto != 6)
        return 0;
    hdr_len = v->ip_hdr_len + v->l4_hdr_len;
    total = hdr_len + payload_len;
    if (total > SD_MAX_PACKET)
        return 0;

    pkt = out->data;
    memset(out, 0, sizeof(*out));
    memcpy(pkt, orig, hdr_len);
    if (payload_len)
        memcpy(pkt + hdr_len, payload, payload_len);
    out->len = total;

    l4len = v->l4_hdr_len + payload_len;
    if (!v->is_v6)
        wr16(pkt + 2, (uint16_t)(v->ip_hdr_len + l4len));
    else
        wr16(pkt + 4, (uint16_t)l4len);

    tcp = pkt + v->ip_hdr_len;
    if (seq_delta)
        wr32(tcp + 4, rd32(tcp + 4) + seq_delta);
    if (ack_delta)
        wr32(tcp + 8, rd32(tcp + 8) + ack_delta);

    recalc_l4(pkt, v->is_v6, v->ip_hdr_len, l4len, 6);

    if (wrong_chksum) {
        uint16_t c = rd16(tcp + 16);
        wr16(tcp + 16, (uint16_t)(c - 1));
        out->bad_tcp_csum = 1;
    }
    return 1;
}

int sd_build_tcp(const sd_bypass_cfg_t *cfg, const uint8_t *packet, size_t len,
                 const sd_pkt_view_t *v, sd_out_pkt_t *outs, int max_outs)
{
    int n = 0;

    (void)len;
    if (!cfg || !v || !outs || v->proto != 6 || v->payload_len == 0)
        return 0;

    /* 1) Sahte (decoy) paket: gercek basliklar + sahte ClientHello govdesi */
    if (cfg->tcp_fake && n < max_outs) {
        int ok = build_tcp_variant(packet, v, g_fake_tls_ch, g_fake_tls_ch_len,
                                   cfg->wrong_seq ? (uint32_t)-10000 : 0,
                                   cfg->wrong_seq ? (uint32_t)-66000 : 0,
                                   cfg->wrong_chksum, &outs[n]);
        if (ok)
            n++;
    }

    /* 2) Native fragmentasyon: ilk tcp_frag_size bayt "head", kalani "tail" */
    if (cfg->tcp_frag_size > 0 && v->payload_len > cfg->tcp_frag_size && max_outs - n >= 2) {
        size_t fs = cfg->tcp_frag_size;
        sd_out_pkt_t head, tail;
        int ok_head = build_tcp_variant(packet, v, v->payload, fs, 0, 0, 0, &head);
        int ok_tail = build_tcp_variant(packet, v, v->payload + fs, v->payload_len - fs,
                                        (uint32_t)fs, 0, 0, &tail);
        if (ok_head && ok_tail) {
            if (cfg->reverse_frag) {
                outs[n++] = tail;
                outs[n++] = head;
            } else {
                outs[n++] = head;
                outs[n++] = tail;
            }
        }
    }

    return n;
}

int sd_build_udp(const sd_bypass_cfg_t *cfg, const uint8_t *packet, size_t len,
                 const sd_pkt_view_t *v, uint8_t fake_ttl,
                 sd_out_pkt_t *outs, int max_outs)
{
    int n = 0;
    size_t fake_total;

    if (!cfg || !v || !outs || max_outs < 1 || v->proto != 17 || packet == NULL)
        return 0;

    fake_total = v->ip_hdr_len + 8 + g_fake_udp_payload_len;

    if (fake_ttl > 0 && fake_total <= SD_MAX_PACKET && max_outs >= 2) {
        sd_out_pkt_t fake;
        size_t l4len = 8 + g_fake_udp_payload_len;
        uint8_t *pkt = fake.data;

        memcpy(pkt, packet, v->ip_hdr_len + 8);
        memcpy(pkt + v->ip_hdr_len + 8, g_fake_udp_payload, g_fake_udp_payload_len);
        fake.len = fake_total;
        fake.bad_tcp_csum = 0;

        if (!v->is_v6) {
            wr16(pkt + 2, (uint16_t)fake_total);
            pkt[8] = fake_ttl;
        } else {
            wr16(pkt + 4, (uint16_t)l4len);
            pkt[7] = fake_ttl;
        }
        wr16(pkt + v->ip_hdr_len + 4, (uint16_t)l4len);
        recalc_l4(pkt, v->is_v6, v->ip_hdr_len, l4len, 17);

        while ((unsigned)n < cfg->udp_repeats && n < max_outs - 1) {
            outs[n] = fake;
            n++;
        }
    }

    /* Orijinal paket en sona: gercek baglanti devam eder. */
    if (n < max_outs && len <= SD_MAX_PACKET) {
        memcpy(outs[n].data, packet, len);
        outs[n].len = len;
        outs[n].bad_tcp_csum = 0;
        n++;
    }
    return n;
}

void sd_udp_flow_init(sd_udp_flow_cache_t *c)
{
    if (c)
        memset(c, 0, sizeof(*c));
}

int sd_udp_flow_check(sd_udp_flow_cache_t *c, const sd_pkt_view_t *v, uint32_t now_ms)
{
    int i;
    int found = -1;
    int free_i = -1;
    int oldest = -1;
    int stun;

    if (!c || !v)
        return 0;
    stun = is_stun(v->payload, v->payload_len);

    for (i = 0; i < SD_UDP_FLOW_TABLE; i++) {
        sd_udp_flow_t *e = &c->e[i];
        if (!e->used) {
            if (free_i < 0)
                free_i = i;
            continue;
        }
        if ((uint32_t)(now_ms - e->last_ms) > SD_UDP_FLOW_EXPIRE_MS) {
            if (free_i < 0)
                free_i = i;
            continue;
        }
        if (e->is_v6 == (uint8_t)(v->is_v6 ? 1 : 0) &&
            e->sport == v->sport && e->dport == v->dport &&
            memcmp(e->src, v->src, 16) == 0 && memcmp(e->dst, v->dst, 16) == 0) {
            found = i;
            break;
        }
        if (oldest < 0 || (int32_t)(e->last_ms - c->e[oldest].last_ms) < 0)
            oldest = i;
    }

    if (found >= 0) {
        c->e[found].last_ms = now_ms;
        return 1;
    }
    if (!stun)
        return 0;

    i = free_i >= 0 ? free_i : (oldest >= 0 ? oldest : 0);
    {
        sd_udp_flow_t *e = &c->e[i];
        memset(e, 0, sizeof(*e));
        e->used = 1;
        e->is_v6 = (uint8_t)(v->is_v6 ? 1 : 0);
        memcpy(e->src, v->src, 16);
        memcpy(e->dst, v->dst, 16);
        e->sport = v->sport;
        e->dport = v->dport;
        e->last_ms = now_ms;
    }
    return 1;
}
