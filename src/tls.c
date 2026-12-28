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

/* Skiplen: eleman sayisi. Cursor sinir kontrolu ile ilerletir. */
static int skip_bytes(size_t *pos, size_t len, size_t n)
{
    if (n > len - *pos)
        return 0;
    *pos += n;
    return 1;
}

int tls_extract_sni(const uint8_t *buf, size_t len, const uint8_t **host, size_t *host_len)
{
    size_t pos = 0;
    size_t rec_len;
    size_t hs_start;
    size_t end;

    if (!buf || !host || !host_len || len < 9)
        return 0;
    *host = NULL;
    *host_len = 0;

    /* TLS kayit basligi: 0x16 0x03 0x0X [len:2] */
    if (buf[0] != 0x16 || buf[1] != 0x03)
        return 0;
    if (buf[2] > 0x04)
        return 0;
    rec_len = rd16(buf + 3);
    end = 5 + rec_len;
    if (end > len)
        end = len; /* paket kesik/parcali olabilir; mevcut kadarini incele */

    hs_start = 5;
    if (hs_start + 4 > end)
        return 0;
    /* Handshake: ClientHello (0x01) + 3 bayt uzunluk */
    if (buf[hs_start] != 0x01)
        return 0;

    pos = hs_start + 4; /* handshake tipi + uzunluk */

    if (!skip_bytes(&pos, end, 2 + 32)) /* istemci surumu + random */
        return 0;

    {
        uint8_t sid_len;
        if (pos + 1 > end)
            return 0;
        sid_len = buf[pos];
        if (!skip_bytes(&pos, end, 1 + (size_t)sid_len))
            return 0;
    }
    {
        uint16_t cs_len;
        if (pos + 2 > end)
            return 0;
        cs_len = rd16(buf + pos);
        if (!skip_bytes(&pos, end, 2 + (size_t)cs_len))
            return 0;
    }
    {
        uint8_t comp_len;
        if (pos + 1 > end)
            return 0;
        comp_len = buf[pos];
        if (!skip_bytes(&pos, end, 1 + (size_t)comp_len))
            return 0;
    }

    /* Uzantilar */
    if (pos + 2 > end)
        return 0;
    {
        uint16_t ext_total = rd16(buf + pos);
        size_t ext_end;
        pos += 2;
        ext_end = pos + ext_total;
        if (ext_end > end)
            ext_end = end;

        while (pos + 4 <= ext_end) {
            uint16_t etype = rd16(buf + pos);
            uint16_t elen = rd16(buf + pos + 2);
            size_t ebody = pos + 4;

            if (ebody + elen > ext_end)
                break;

            if (etype == 0x0000) { /* server_name */
                size_t p = ebody;
                uint16_t list_len;
                if (p + 2 > ebody + elen)
                    return 0;
                list_len = rd16(buf + p);
                p += 2;
                if (p + list_len > ebody + elen)
                    list_len = (uint16_t)((ebody + elen) - p);
                while (p + 3 <= ebody + 2 + list_len) {
                    uint8_t name_type = buf[p];
                    uint16_t name_len = rd16(buf + p + 1);
                    p += 3;
                    if (p + name_len > ebody + 2 + list_len)
                        break;
                    if (name_type == 0x00 && name_len > 0) {
                        *host = buf + p;
                        *host_len = name_len;
                        return 1;
                    }
                    p += name_len;
                }
                return 0;
            }
            pos = ebody + elen;
        }
    }
    return 0;
}

int is_stun(const uint8_t *buf, size_t len)
{
    if (!buf || len < 20)
        return 0;
    if ((buf[0] & 0xC0) != 0)
        return 0;
    if (buf[4] != 0x21 || buf[5] != 0x12 || buf[6] != 0xA4 || buf[7] != 0x42)
        return 0;
    return 1;
}

int host_matches_suffix(const uint8_t *host, size_t len, const char *suffix)
{
    size_t slen;
    size_t i;

    if (!host || !suffix)
        return 0;
    slen = strlen(suffix);
    if (len < slen)
        return 0;

    for (i = 0; i < slen; i++) {
        if (ascii_lower(host[len - slen + i]) != ascii_lower((unsigned char)suffix[i]))
            return 0;
    }
    if (len == slen)
        return 1;
    /* "notdiscord.com" eslesmesin; sadece nokta ile ayrilmis alt alan adi olsun */
    return host[len - slen - 1] == '.';
}

static const char *const k_discord_domains[] = {
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "discord.media",
    "discord.co",
    "discord.app",
    "discordcdn.com",
    "discordstatus.com",
    "discord-activities.com",
    "discordactivities.com",
    "discord.gift",
    "discord.gifts",
    "discord.design",
    "discord.dev",
    "discord.new",
    "discord.store",
    "discord.status",
    "discordmerch.com",
    "discordpartygames.com",
    "discordsays.com",
    "discordsez.com",
    "dis.gd",
    "discord-attachments-uploads-prd.storage.googleapis.com",
};

int host_is_discord(const uint8_t *host, size_t len)
{
    size_t i;

    if (!host || len == 0 || len > 255)
        return 0;
    for (i = 0; i < sizeof(k_discord_domains) / sizeof(k_discord_domains[0]); i++) {
        if (host_matches_suffix(host, len, k_discord_domains[i]))
            return 1;
    }
    return 0;
}
