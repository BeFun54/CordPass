#ifndef SD_TLS_H
#define SD_TLS_H

#include <stddef.h>
#include <stdint.h>

/* TLS ClientHello icindeki SNI host_name'i cikarir.
 * Basarili olursa 1 dondurur; host ve host_len isaretcileri buf icine isaret eder. */
int tls_extract_sni(const uint8_t *buf, size_t len, const uint8_t **host, size_t *host_len);

/* STUN mesajı mi? (ilk iki bit 00 ve 0x2112A442 magic cookie) */
int is_stun(const uint8_t *buf, size_t len);

/* host, suffix ile ayni mi ya da onun alt alani mi? (ASCII, buyuk/kucuk harf duyarsiz) */
int host_matches_suffix(const uint8_t *host, size_t len, const char *suffix);

/* host, Discord alan adlarindan biri mi? */
int host_is_discord(const uint8_t *host, size_t len);

#endif
