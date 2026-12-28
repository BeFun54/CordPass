#ifndef SD_BYPASS_H
#define SD_BYPASS_H

#include <stddef.h>
#include <stdint.h>
#include "config.h"

/* Profil parametreleri (config.h icindeki sd_profile_t ile eslesir). */
typedef struct {
    int tcp_fake;          /* sahte ClientHello paketi gonder */
    int wrong_seq;         /* sahte pakette Seq/Ack "gecmiste" olsun */
    int wrong_chksum;      /* sahte pakette TCP checksum bozuk olsun */
    int reverse_frag;      /* parcalari ters sirada gonder (tail, head) */
    unsigned tcp_frag_size;/* HTTPS bolme boyutu (bayt) */
    unsigned udp_repeats;  /* ses icin kac sahte UDP kopyasi */
} sd_bypass_cfg_t;

/* Ham paketin basit gorunumu (IPv6 uzanti basliklari desteklenmez). */
typedef struct {
    int is_v6;
    size_t ip_hdr_len;
    size_t l4_hdr_len;
    size_t total_len;
    size_t payload_len;
    uint8_t *payload;
    uint8_t ttl;
    uint8_t proto;       /* 6 = TCP, 17 = UDP */
    uint8_t src[16];     /* giden pakette yerel; IPv4 ise ilk 4 bayt */
    uint8_t dst[16];     /* giden pakette uzak; IPv4 ise ilk 4 bayt */
    uint16_t sport;
    uint16_t dport;
} sd_pkt_view_t;

typedef struct {
    uint8_t data[SD_MAX_PACKET];
    size_t len;
    uint8_t bad_tcp_csum; /* 1 ise TCP checksum kasten bozuktur; addr.TCPChecksum=0 gerekir */
} sd_out_pkt_t;

#define SD_MAX_OUTS 12

const sd_bypass_cfg_t *sd_profile_cfg(int profile);
int sd_udp_port_is_voice(uint16_t port);

int sd_pkt_parse(uint8_t *packet, size_t len, sd_pkt_view_t *v);

/* Giden TCP paketi icin gonderilecek paketleri uretir.
 * Donus: uretilen paket sayisi. 0 ise orijinal paket oldugu gibi gonderilmelidir.
 * Bu fonksiyon yalnizca SNI'i Discord'a ait bir ClientHello icin cagrilmalidir. */
int sd_build_tcp(const sd_bypass_cfg_t *cfg, const uint8_t *packet, size_t len,
                 const sd_pkt_view_t *v, sd_out_pkt_t *outs, int max_outs);

/* Giden UDP ses paketi icin sahte kopyalar + orijinal paketi uretir. */
int sd_build_udp(const sd_bypass_cfg_t *cfg, const uint8_t *packet, size_t len,
                 const sd_pkt_view_t *v, uint8_t fake_ttl,
                 sd_out_pkt_t *outs, int max_outs);

/* Test yardimcisi: paketin IP (v4) ve TCP/UDP checksum'lari gecerli mi? */
int sd_pkt_checksums_valid(const uint8_t *packet, size_t len);

/* IPv4 UDP paketinin kaynak/hedef adresini degistirir (NULL olan degismez)
 * ve IPv4 + UDP checksum'larini yeniden hesaplar. */
int sd_pkt_ipv4_udp_rewrite(uint8_t *packet, size_t len,
                            const uint8_t *new_src, const uint8_t *new_dst);

/* Sifirdan IPv4 veya IPv6 UDP paketi (IP + UDP + payload) olusturur.
 * Checksum'lar hesaplanmis olarak yazilir. Basarili olursa 1 dondurur. */
int sd_build_ipv4_udp(const uint8_t src[4], const uint8_t dst[4],
                      uint16_t sport, uint16_t dport, uint8_t ttl,
                      const uint8_t *payload, size_t payload_len,
                      uint8_t *out, size_t outcap, size_t *out_len);

int sd_build_ipv6_udp(const uint8_t src[16], const uint8_t dst[16],
                      uint16_t sport, uint16_t dport, uint8_t hop_limit,
                      const uint8_t *payload, size_t payload_len,
                      uint8_t *out, size_t outcap, size_t *out_len);

/* UDP ses akis onbellegi: STUN gorulen 5'liler isaretlenir. */
#define SD_UDP_FLOW_TABLE 256
#define SD_UDP_FLOW_EXPIRE_MS 120000

typedef struct {
    int used;
    uint8_t is_v6;
    uint8_t src[16];
    uint8_t dst[16];
    uint16_t sport;
    uint16_t dport;
    uint32_t last_ms;
} sd_udp_flow_t;

typedef struct {
    sd_udp_flow_t e[SD_UDP_FLOW_TABLE];
} sd_udp_flow_cache_t;

void sd_udp_flow_init(sd_udp_flow_cache_t *c);

/* Bu paket STUN ise veya ayni 5'li daha once STUN gormusse 1 dondurur. */
int sd_udp_flow_check(sd_udp_flow_cache_t *c, const sd_pkt_view_t *v, uint32_t now_ms);

#endif
