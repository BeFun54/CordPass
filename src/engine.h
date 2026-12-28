#ifndef SD_ENGINE_H
#define SD_ENGINE_H

#include <windows.h>
#include <stddef.h>

/* Engine bir thread'i beklenmedik sekilde durdugunda notify penceresine bu mesaj gelir. */
#define SD_ENGINE_EVENT_FAILED (WM_APP + 10)

void engine_set_notify(HWND hwnd, UINT msg);

/* 0 = basarili. Aksi halde 1 dondurur ve errbuf'a Turkce aciklama yazar. */
int engine_start(int profile, wchar_t *errbuf, size_t errcap);
void engine_stop(void);
int engine_is_running(void);
const wchar_t *engine_last_error(void);

#endif
