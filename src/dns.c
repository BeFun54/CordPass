#include "dns.h"
#include "tls.h"
#include <string.h>

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static int ascii_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

int dns_parse_qname(const uint8_t *msg, size_t len, char *out, size_t outcap)
{
    size_t pos, o = 0;
    int labels = 0;

    if (!msg || !out || outcap == 0 || len < 12)
        return 0;
    if (rd16(msg + 4) == 0) /* QDCOUNT */
        return 0;

    pos = 12;
    for (;;) {
        uint8_t l;
        size_t i;

        if (pos >= len)
            return 0;
        l = msg[pos++];
        if (l == 0)
            break;
        /* Etiket uzunlugu en fazla 63; isaretci (0xC0) sorgu adinda beklenmez. */
        if (l > 63 || (l & 0xC0) != 0)
            return 0;
        if (pos + l > len)
            return 0;
        if (labels > 0) {
            if (o + 1 >= outcap)
                return 0;
            out[o++] = '.';
        }
        if (o + l >= outcap)
            return 0;
        for (i = 0; i < l; i++)
            out[o++] = (char)ascii_lower(msg[pos + i]);
        pos += l;
        labels++;
        if (labels > 127)
            return 0;
    }
    if (labels == 0) /* kok ad */
        return 0;
    out[o] = 0;
    return 1;
}

int dns_is_response(const uint8_t *msg, size_t len)
{
    return msg && len >= 12 && (rd16(msg + 2) & 0x8000) != 0;
}

uint16_t dns_txid(const uint8_t *msg, size_t len)
{
    if (!msg || len < 2)
        return 0;
    return rd16(msg);
}

int dns_query_is_discord(const uint8_t *msg, size_t len)
{
    char name[256];

    if (!msg || len < 12)
        return 0;
    if ((rd16(msg + 2) & 0x8000) != 0) /* QR = 1: yanit */
        return 0;
    if (rd16(msg + 4) == 0)
        return 0;
    if (!dns_parse_qname(msg, len, name, sizeof(name)))
        return 0;
    return host_is_discord((const uint8_t *)name, strlen(name));
}

uint32_t dns_question_hash(const uint8_t *msg, size_t len)
{
    size_t pos, i;
    uint32_t h = 2166136261u; /* FNV-1a */
    int labels = 0;

    if (!msg || len < 12 || rd16(msg + 4) == 0)
        return 0;
    pos = 12;
    for (;;) {
        uint8_t l;
        if (pos >= len)
            return 0;
        l = msg[pos++];
        if (l == 0)
            break;
        if (l > 63 || (l & 0xC0) != 0 || pos + l > len)
            return 0;
        h ^= l;
        h *= 16777619u;
        for (i = 0; i < l; i++) {
            h ^= (uint32_t)ascii_lower(msg[pos + i]);
            h *= 16777619u;
        }
        pos += l;
        if (++labels > 127)
            return 0;
    }
    if (labels == 0 || pos + 4 > len) /* kok ad veya eksik QTYPE/QCLASS */
        return 0;
    for (i = 0; i < 4; i++) {
        h ^= msg[pos + i];
        h *= 16777619u;
    }
    return h ? h : 1u;
}

void sd_dns_flow_init(sd_dns_flow_cache_t *c)
{
    if (c)
        memset(c, 0, sizeof(*c));
}

static int flow_alive(const sd_dns_flow_t *e, uint32_t now_ms)
{
    return e->used && (uint32_t)(now_ms - e->last_ms) <= SD_DNS_FLOW_EXPIRE_MS;
}

static int flow_key_matches(const sd_dns_flow_t *e, const uint8_t wire_src[4],
                            uint16_t port, uint16_t txid, uint32_t qhash)
{
    return memcmp(e->wire_src, wire_src, 4) == 0 &&
           e->client_port == port && e->txid == txid && e->qhash == qhash;
}

sd_dns_flow_t *sd_dns_flow_query(sd_dns_flow_cache_t *c, const sd_pkt_view_t *v,
                                 uint16_t txid, const uint8_t wire_src[4],
                                 uint32_t now_ms)
{
    int i, free_i = -1, oldest_i = -1;
    sd_dns_flow_t *e;
    uint32_t qhash;

    if (!c || !v || !wire_src || v->proto != 17)
        return NULL;
    qhash = dns_question_hash(v->payload, v->payload_len);
    if (!qhash)
        return NULL;

    for (i = 0; i < SD_DNS_FLOW_TABLE; i++) {
        e = &c->e[i];
        if (!flow_alive(e, now_ms)) {
            if (free_i < 0)
                free_i = i;
            continue;
        }
        if (flow_key_matches(e, wire_src, v->sport, txid, qhash)) {
            e->last_ms = now_ms;
            return e;
        }
        if (oldest_i < 0 || (int32_t)(e->last_ms - c->e[oldest_i].last_ms) < 0)
            oldest_i = i;
    }

    i = free_i >= 0 ? free_i : (oldest_i >= 0 ? oldest_i : 0);
    e = &c->e[i];
    memset(e, 0, sizeof(*e));
    e->used = 1;
    e->orig_is_v6 = (uint8_t)(v->is_v6 ? 1 : 0);
    memcpy(e->orig_client, v->src, 16);
    memcpy(e->orig_dns, v->dst, 16);
    memcpy(e->wire_src, wire_src, 4);
    e->client_port = v->sport;
    e->txid = txid;
    e->qhash = qhash;
    e->last_ms = now_ms;
    return e;
}

sd_dns_flow_t *sd_dns_flow_response(sd_dns_flow_cache_t *c, const sd_pkt_view_t *v,
                                    uint16_t txid, const uint8_t wire_dst[4],
                                    uint32_t now_ms)
{
    int i;
    uint32_t qhash;

    if (!c || !v || !wire_dst || v->proto != 17)
        return NULL;
    qhash = dns_question_hash(v->payload, v->payload_len);
    if (!qhash)
        return NULL;

    for (i = 0; i < SD_DNS_FLOW_TABLE; i++) {
        sd_dns_flow_t *e = &c->e[i];
        if (!flow_alive(e, now_ms))
            continue;
        if (flow_key_matches(e, wire_dst, v->dport, txid, qhash)) {
            e->last_ms = now_ms;
            return e;
        }
    }
    return NULL;
}
