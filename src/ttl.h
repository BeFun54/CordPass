#ifndef SD_TTL_H
#define SD_TTL_H

#include <stdint.h>

#define SD_TTL_TABLE_SIZE 512
#define SD_TTL_EXPIRE_MS 60000

typedef struct {
    int used;
    uint8_t is_v6;
    uint8_t ttl;       /* uzaktan gozlenen TTL */
    uint8_t remote[16];/* uzak IP (IPv4 ise ilk 4 bayt) */
    uint8_t local[16]; /* yerel IP */
    uint16_t remote_port;
    uint16_t local_port;
    uint32_t last_ms;
} sd_ttl_entry_t;

typedef struct {
    sd_ttl_entry_t e[SD_TTL_TABLE_SIZE];
} sd_ttl_table_t;

void sd_ttl_init(sd_ttl_table_t *t);

/* Gelen (inbound) paketten uzak TTL'i kaydeder. remote = paketin kaynagi. */
void sd_ttl_add(sd_ttl_table_t *t, int is_v6,
                const uint8_t *remote_ip, const uint8_t *local_ip,
                uint16_t remote_port, uint16_t local_port,
                uint8_t ttl, uint32_t now_ms);

/* Giden paket icin uzak TTL'i bulur. remote = paketin hedefi. Basariliysa 1. */
int sd_ttl_lookup(const sd_ttl_table_t *t, int is_v6,
                  const uint8_t *remote_ip, const uint8_t *local_ip,
                  uint16_t remote_port, uint16_t local_port,
                  uint32_t now_ms, uint8_t *ttl_out);

/* GoodbyeDPI --auto-ttl formulu (1-4-10 varsayilanlariyla). 0 = hesaplanamadi. */
uint8_t sd_auto_ttl(uint8_t observed_ttl, uint8_t a1, uint8_t a2, uint8_t minhops, uint8_t maxttl);

#endif
