#include "ttl.h"
#include <string.h>

static int same_ip(const uint8_t *a, const uint8_t *b, int is_v6)
{
    return memcmp(a, b, is_v6 ? 16 : 4) == 0;
}

static int key_matches(const sd_ttl_entry_t *e, int is_v6,
                       const uint8_t *remote_ip, const uint8_t *local_ip,
                       uint16_t remote_port, uint16_t local_port)
{
    return e->used &&
           e->is_v6 == (uint8_t)is_v6 &&
           e->remote_port == remote_port &&
           e->local_port == local_port &&
           same_ip(e->remote, remote_ip, is_v6) &&
           same_ip(e->local, local_ip, is_v6);
}

void sd_ttl_init(sd_ttl_table_t *t)
{
    if (t)
        memset(t, 0, sizeof(*t));
}

void sd_ttl_add(sd_ttl_table_t *t, int is_v6,
                const uint8_t *remote_ip, const uint8_t *local_ip,
                uint16_t remote_port, uint16_t local_port,
                uint8_t ttl, uint32_t now_ms)
{
    size_t i;
    int found = -1;
    int free_i = -1;
    int oldest = -1;
    size_t alen = is_v6 ? 16 : 4;

    if (!t || !remote_ip || !local_ip)
        return;

    for (i = 0; i < SD_TTL_TABLE_SIZE; i++) {
        sd_ttl_entry_t *e = &t->e[i];
        if (!e->used) {
            if (free_i < 0)
                free_i = (int)i;
            continue;
        }
        if ((uint32_t)(now_ms - e->last_ms) > SD_TTL_EXPIRE_MS) {
            if (free_i < 0)
                free_i = (int)i;
            continue;
        }
        if (key_matches(e, is_v6, remote_ip, local_ip, remote_port, local_port)) {
            found = (int)i;
            break;
        }
        if (oldest < 0 || (int32_t)(e->last_ms - t->e[oldest].last_ms) < 0)
            oldest = (int)i;
    }

    i = (size_t)(found >= 0 ? found : (free_i >= 0 ? free_i : (oldest >= 0 ? oldest : 0)));
    {
        sd_ttl_entry_t *e = &t->e[i];
        e->used = 1;
        e->is_v6 = (uint8_t)(is_v6 ? 1 : 0);
        e->ttl = ttl;
        memset(e->remote, 0, 16);
        memset(e->local, 0, 16);
        memcpy(e->remote, remote_ip, alen);
        memcpy(e->local, local_ip, alen);
        e->remote_port = remote_port;
        e->local_port = local_port;
        e->last_ms = now_ms;
    }
}

int sd_ttl_lookup(const sd_ttl_table_t *t, int is_v6,
                  const uint8_t *remote_ip, const uint8_t *local_ip,
                  uint16_t remote_port, uint16_t local_port,
                  uint32_t now_ms, uint8_t *ttl_out)
{
    size_t i;

    if (!t || !remote_ip || !local_ip)
        return 0;
    for (i = 0; i < SD_TTL_TABLE_SIZE; i++) {
        const sd_ttl_entry_t *e = &t->e[i];
        if (!e->used)
            continue;
        if ((uint32_t)(now_ms - e->last_ms) > SD_TTL_EXPIRE_MS)
            continue;
        if (key_matches(e, is_v6, remote_ip, local_ip, remote_port, local_port)) {
            if (ttl_out)
                *ttl_out = e->ttl;
            return 1;
        }
    }
    return 0;
}

uint8_t sd_auto_ttl(uint8_t observed_ttl, uint8_t a1, uint8_t a2, uint8_t minhops, uint8_t maxttl)
{
    int nhops = 0;
    int ft;

    if (observed_ttl > 98 && observed_ttl < 128)
        nhops = 128 - observed_ttl;
    else if (observed_ttl > 34 && observed_ttl < 64)
        nhops = 64 - observed_ttl;
    else
        return 0;

    if (nhops <= a1 || nhops < minhops)
        return 0;

    ft = nhops - a2;
    if (ft < a2 && nhops <= 9)
        ft = nhops - a1 - (int)(((a2 - a1) * (double)nhops) / 10.0);

    if (maxttl && ft > maxttl)
        ft = maxttl;
    if (ft < 1)
        return 0;
    if (ft > 255)
        ft = 255;
    return (uint8_t)ft;
}
