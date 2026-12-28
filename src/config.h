#ifndef SD_CONFIG_H
#define SD_CONFIG_H

#define SD_APP_NAME L"SadeceDiscord"
#define SD_APP_VERSION L"1.1.0"

/* Buyuk paketlerde SNI aranmaz; WinDivert filtresi de bunu uygular. */
#define SD_MAX_TLS_PAYLOAD 1600

/* Tek bir cikti paketinin sigabilecegi ust sinir. */
#define SD_MAX_PACKET 4096

typedef enum {
    SD_PROFILE_DEFAULT = 0,   /* Wrong-Seq + Reverse-Frag (GoodbyeDPI -6 esdegeri) */
    SD_PROFILE_AGGRESSIVE = 1,/* Wrong-Seq + Wrong-Chksum + Reverse-Frag (-8 esdegeri) */
    SD_PROFILE_COUNT
} sd_profile_t;

#endif
