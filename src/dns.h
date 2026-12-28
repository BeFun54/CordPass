#ifndef SD_DNS_H
#define SD_DNS_H

#include <stddef.h>
#include <stdint.h>
#include "bypass.h"

/* DNS mesajinin ilk soru adini kucuk harfli "a.b.c" biciminde yazar.
 * Basarili olursa 1 dondurur. Sikistirilmis ad ve kok ad kabul edilmez. */
int dns_parse_qname(const uint8_t *msg, size_t len, char *out, size_t outcap);

/* DNS yaniti mi? (QR biti 1) */
int dns_is_response(const uint8_t *msg, size_t len);

/* DNS mesajinin transaction ID'si (en az 2 bayt). */
uint16_t dns_txid(const uint8_t *msg, size_t len);

/* Giden DNS sorgusu (QR=0) Discord alan adlarindan birine mi ait? */
int dns_query_is_discord(const uint8_t *msg, size_t len);

/* DNS soru bolumunun (ad + QTYPE + QCLASS) buyuk/kucuk harf duyarsiz ozeti.
 * Ayni transaction ID ve istemci portunu paylasan A/AAAA sorgularini ayirt eder.
 * Gecersiz veya soru icermeyen mesajda 0 dondurur. */
uint32_t dns_question_hash(const uint8_t *msg, size_t len);

/* DNS yonlendirme akis onbellegi: sorgu ile yaniti eslestirir. */
#define SD_DNS_FLOW_TABLE 64
#define SD_DNS_FLOW_EXPIRE_MS 10000

typedef struct {
    int used;
    uint8_t orig_is_v6;        /* istemcinin kullandigi orijinal aile (0/1) */
    uint8_t orig_client[16];   /* istemci adresi (IPv4 ise ilk 4 bayt) */
    uint8_t orig_dns[16];      /* istemcinin sorguladigi DNS sunucusu */
    uint8_t wire_src[4];       /* 1.1.1.1'e giden sorgunun IPv4 kaynak adresi */
    uint16_t client_port;      /* istemcinin UDP kaynak portu */
    uint16_t txid;             /* DNS transaction ID */
    uint32_t qhash;            /* soru ozeti (ad + QTYPE + QCLASS) */
    uint32_t last_ms;
} sd_dns_flow_t;

typedef struct {
    sd_dns_flow_t e[SD_DNS_FLOW_TABLE];
} sd_dns_flow_cache_t;

void sd_dns_flow_init(sd_dns_flow_cache_t *c);

/* Giden sorgu icin akis kaydini bulur veya olusturur.
 * v: sorgu paketi gorunumu; txid: DNS transaction ID;
 * wire_src: sorgunun 1.1.1.1'e giderken kullanacagi IPv4 kaynak adresi. */
sd_dns_flow_t *sd_dns_flow_query(sd_dns_flow_cache_t *c, const sd_pkt_view_t *v,
                                 uint16_t txid, const uint8_t wire_src[4],
                                 uint32_t now_ms);

/* 1.1.1.1'den gelen yanit icin eslesen akis kaydini dondurur.
 * wire_dst: yanitin hedef IPv4 adresi. */
sd_dns_flow_t *sd_dns_flow_response(sd_dns_flow_cache_t *c, const sd_pkt_view_t *v,
                                    uint16_t txid, const uint8_t wire_dst[4],
                                    uint32_t now_ms);

#endif
