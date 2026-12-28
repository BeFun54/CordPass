/* SadeceDiscord — sistem tepsisi + modern kontrol penceresi (Win32). */
#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <windows.h>
#include <shellapi.h>
#include <wchar.h>
#include <stdio.h>

#include "config.h"
#include "engine.h"
#include "resource.h"

#define SD_WM_TRAYICON    (WM_APP + 1)
#define SD_WM_SHOW_WINDOW (WM_APP + 2)
#define SD_TRAY_UID       1
#define SD_CLASS_NAME     L"SadeceDiscordTrayWnd"

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif

enum {
    IDM_TOGGLE = 1001,
    IDM_PROFILE_DEFAULT,
    IDM_PROFILE_AGGRESSIVE,
    IDM_EXIT,
    IDM_SHOW
};

typedef enum {
    HIT_NONE = 0,
    HIT_PROFILE_DEFAULT,
    HIT_PROFILE_AGGRESSIVE,
    HIT_TOGGLE,
    HIT_HIDE,
    HIT_EXIT
} sd_hit_t;

typedef struct {
    COLORREF bg;
    COLORREF card_bg;
    COLORREF card_border;
    COLORREF text_primary;
    COLORREF text_secondary;
    COLORREF text_muted;
    COLORREF track_bg;
    COLORREF track_border;
    COLORREF pill_active_bg;
    COLORREF pill_active_border;
    COLORREF pill_hover_bg;
    COLORREF badge_on_bg;
    COLORREF badge_on_fg;
    COLORREF badge_off_bg;
    COLORREF badge_off_fg;
    COLORREF accent;
    COLORREF accent_hover;
    COLORREF accent_press;
    COLORREF danger;
    COLORREF danger_hover;
    COLORREF danger_press;
    COLORREF btn_sec_bg;
    COLORREF btn_sec_hover;
    COLORREF btn_sec_press;
    COLORREF btn_sec_border;
    COLORREF focus_ring;
} sd_theme_t;

typedef struct {
    RECT rc_client;
    RECT rc_icon;
    RECT rc_title;
    RECT rc_badge;
    RECT rc_card;
    RECT rc_card_title;
    RECT rc_card_desc;
    RECT rc_profile_label;
    RECT rc_track;
    RECT rc_prof_default;
    RECT rc_prof_aggr;
    RECT rc_toggle;
    RECT rc_hint;
    RECT rc_hide;
    RECT rc_exit;
} sd_layout_t;

static HINSTANCE g_hinst;
static HWND g_hwnd;
static NOTIFYICONDATAW g_nid;
static HICON g_icon_off;
static HICON g_icon_on;
static int g_active = 0;
static int g_profile = SD_PROFILE_DEFAULT;
static UINT g_taskbar_created_msg = 0;

static int g_dark_mode = 0;
static UINT g_dpi = 96;
static sd_hit_t g_hover_id = HIT_NONE;
static sd_hit_t g_press_id = HIT_NONE;
static sd_hit_t g_focus_id = HIT_NONE;
static int g_show_focus = 0;
static int g_tracking_mouse = 0;

static HFONT g_font_title = NULL;
static HFONT g_font_card_title = NULL;
static HFONT g_font_body = NULL;
static HFONT g_font_label = NULL;
static HFONT g_font_btn = NULL;
static HFONT g_font_small = NULL;

static const int SD_BASE_W = 420;
static const int SD_BASE_H = 332;

static int scale_px(int px)
{
    return MulDiv(px, (int)g_dpi, 96);
}

static UINT query_window_dpi(HWND hwnd)
{
    typedef UINT (WINAPI *pfn_GetDpiForWindow)(HWND);
    static pfn_GetDpiForWindow fn = NULL;
    static int checked = 0;
    HDC hdc;
    UINT dpi = 96;

    if (!checked) {
        HMODULE u32 = GetModuleHandleW(L"user32.dll");
        if (u32)
            fn = (pfn_GetDpiForWindow)(void *)GetProcAddress(u32, "GetDpiForWindow");
        checked = 1;
    }
    if (fn && hwnd) {
        dpi = fn(hwnd);
        if (dpi >= 96)
            return dpi;
    }
    hdc = GetDC(hwnd);
    if (hdc) {
        int lpx = GetDeviceCaps(hdc, LOGPIXELSX);
        ReleaseDC(hwnd, hdc);
        if (lpx >= 96)
            return (UINT)lpx;
    }
    return 96;
}

static int is_system_dark_theme(void)
{
    HKEY hkey;
    DWORD val = 1;
    DWORD sz = sizeof(val);
    DWORD type = 0;

    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                      0, KEY_READ, &hkey) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hkey, L"AppsUseLightTheme", NULL, &type,
                             (LPBYTE)&val, &sz) == ERROR_SUCCESS &&
            type == REG_DWORD) {
            RegCloseKey(hkey);
            return val == 0;
        }
        RegCloseKey(hkey);
    }
    return 0;
}

static void get_palette(int dark, sd_theme_t *t)
{
    if (dark) {
        t->bg                 = RGB(17, 19, 24);
        t->card_bg            = RGB(26, 29, 36);
        t->card_border        = RGB(42, 47, 58);
        t->text_primary       = RGB(243, 244, 246);
        t->text_secondary     = RGB(156, 163, 175);
        t->text_muted         = RGB(107, 114, 128);
        t->track_bg           = RGB(20, 23, 29);
        t->track_border       = RGB(42, 47, 58);
        t->pill_active_bg     = RGB(37, 42, 52);
        t->pill_active_border = RGB(62, 70, 86);
        t->pill_hover_bg      = RGB(29, 33, 41);
        t->badge_on_bg        = RGB(6, 78, 59);
        t->badge_on_fg        = RGB(110, 231, 183);
        t->badge_off_bg       = RGB(38, 42, 52);
        t->badge_off_fg       = RGB(156, 163, 175);
        t->accent             = RGB(88, 101, 242);
        t->accent_hover       = RGB(104, 117, 245);
        t->accent_press       = RGB(71, 82, 196);
        t->danger             = RGB(220, 38, 38);
        t->danger_hover       = RGB(239, 68, 68);
        t->danger_press       = RGB(185, 28, 28);
        t->btn_sec_bg         = RGB(26, 29, 36);
        t->btn_sec_hover      = RGB(37, 42, 52);
        t->btn_sec_press      = RGB(45, 51, 63);
        t->btn_sec_border     = RGB(48, 54, 66);
        t->focus_ring         = RGB(129, 140, 248);
    } else {
        t->bg                 = RGB(243, 244, 246);
        t->card_bg            = RGB(255, 255, 255);
        t->card_border        = RGB(229, 231, 235);
        t->text_primary       = RGB(17, 24, 39);
        t->text_secondary     = RGB(75, 85, 99);
        t->text_muted         = RGB(107, 114, 128);
        t->track_bg           = RGB(229, 231, 235);
        t->track_border       = RGB(214, 218, 224);
        t->pill_active_bg     = RGB(255, 255, 255);
        t->pill_active_border = RGB(209, 213, 219);
        t->pill_hover_bg      = RGB(238, 240, 244);
        t->badge_on_bg        = RGB(209, 250, 229);
        t->badge_on_fg        = RGB(6, 95, 70);
        t->badge_off_bg       = RGB(229, 231, 235);
        t->badge_off_fg       = RGB(75, 85, 99);
        t->accent             = RGB(88, 101, 242);
        t->accent_hover       = RGB(71, 82, 196);
        t->accent_press       = RGB(60, 69, 165);
        t->danger             = RGB(220, 38, 38);
        t->danger_hover       = RGB(185, 28, 28);
        t->danger_press       = RGB(153, 27, 27);
        t->btn_sec_bg         = RGB(255, 255, 255);
        t->btn_sec_hover      = RGB(249, 250, 251);
        t->btn_sec_press      = RGB(243, 244, 246);
        t->btn_sec_border     = RGB(209, 213, 219);
        t->focus_ring         = RGB(88, 101, 242);
    }
}

static void apply_app_menu_theme(int dark)
{
    typedef int (WINAPI *pfn_SetPreferredAppMode)(int);
    typedef void (WINAPI *pfn_FlushMenuThemes)(void);
    static pfn_SetPreferredAppMode fn_mode = NULL;
    static pfn_FlushMenuThemes fn_flush = NULL;
    static int loaded = 0;

    if (!loaded) {
        HMODULE ux = LoadLibraryW(L"uxtheme.dll");
        if (ux) {
            fn_mode = (pfn_SetPreferredAppMode)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(135));
            fn_flush = (pfn_FlushMenuThemes)(void *)GetProcAddress(ux, MAKEINTRESOURCEA(136));
        }
        loaded = 1;
    }
    if (fn_mode)
        fn_mode(dark ? 2 : 3); /* ForceDark = 2, ForceLight = 3 */
    if (fn_flush)
        fn_flush();
}

static void apply_window_theme(HWND hwnd, int dark)
{
    typedef HRESULT (WINAPI *pfn_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
    static pfn_DwmSetWindowAttribute fn_dwm = NULL;
    static int loaded = 0;
    BOOL use_dark = dark ? TRUE : FALSE;
    DWORD corner = 2; /* DWMWCP_ROUND */
    COLORREF border;

    apply_app_menu_theme(dark);
    if (!hwnd)
        return;

    if (!loaded) {
        HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
        if (dwm)
            fn_dwm = (pfn_DwmSetWindowAttribute)(void *)GetProcAddress(dwm, "DwmSetWindowAttribute");
        loaded = 1;
    }
    if (!fn_dwm)
        return;

    if (FAILED(fn_dwm(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &use_dark, sizeof(use_dark))))
        fn_dwm(hwnd, 19, &use_dark, sizeof(use_dark));

    fn_dwm(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner, sizeof(corner));
    border = dark ? RGB(42, 47, 58) : RGB(209, 213, 219);
    fn_dwm(hwnd, DWMWA_BORDER_COLOR, &border, sizeof(border));
}

static HFONT make_font(const wchar_t *face, int px, int weight)
{
    return CreateFontW(-scale_px(px), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, face);
}

static void destroy_ui_fonts(void)
{
    HFONT *fonts[] = {
        &g_font_title, &g_font_card_title, &g_font_body,
        &g_font_label, &g_font_btn, &g_font_small
    };
    size_t i;
    for (i = 0; i < sizeof(fonts) / sizeof(fonts[0]); i++) {
        if (*fonts[i]) {
            DeleteObject(*fonts[i]);
            *fonts[i] = NULL;
        }
    }
}

static void create_ui_fonts(void)
{
    destroy_ui_fonts();
    g_font_title      = make_font(L"Segoe UI", 18, FW_SEMIBOLD);
    g_font_card_title = make_font(L"Segoe UI", 14, FW_SEMIBOLD);
    g_font_body       = make_font(L"Segoe UI", 12, FW_NORMAL);
    g_font_label      = make_font(L"Segoe UI", 12, FW_SEMIBOLD);
    g_font_btn        = make_font(L"Segoe UI", 13, FW_SEMIBOLD);
    g_font_small      = make_font(L"Segoe UI", 11, FW_NORMAL);
}

static void compute_layout(HWND hwnd, sd_layout_t *l)
{
    RECT rc;
    int pad = scale_px(20);
    int w, inner_w;
    int track_pad = scale_px(4);
    int seg_w;

    GetClientRect(hwnd, &rc);
    l->rc_client = rc;
    w = rc.right - rc.left;
    inner_w = w - pad * 2;

    /* Header */
    SetRect(&l->rc_icon, pad, scale_px(20), pad + scale_px(24), scale_px(44));
    SetRect(&l->rc_title, pad + scale_px(34), scale_px(18), w - pad - scale_px(96), scale_px(46));
    SetRect(&l->rc_badge, w - pad - scale_px(86), scale_px(20), w - pad, scale_px(44));

    /* Status Card */
    SetRect(&l->rc_card, pad, scale_px(60), w - pad, scale_px(142));
    SetRect(&l->rc_card_title, l->rc_card.left + scale_px(16), l->rc_card.top + scale_px(14),
            l->rc_card.right - scale_px(16), l->rc_card.top + scale_px(36));
    SetRect(&l->rc_card_desc, l->rc_card.left + scale_px(16), l->rc_card.top + scale_px(38),
            l->rc_card.right - scale_px(16), l->rc_card.bottom - scale_px(12));

    /* Profile Segmented Control */
    SetRect(&l->rc_profile_label, pad, scale_px(156), w - pad, scale_px(174));
    SetRect(&l->rc_track, pad, scale_px(178), w - pad, scale_px(216));
    seg_w = (inner_w - track_pad * 2 - scale_px(4)) / 2;
    SetRect(&l->rc_prof_default,
            l->rc_track.left + track_pad,
            l->rc_track.top + track_pad,
            l->rc_track.left + track_pad + seg_w,
            l->rc_track.bottom - track_pad);
    SetRect(&l->rc_prof_aggr,
            l->rc_prof_default.right + scale_px(4),
            l->rc_track.top + track_pad,
            l->rc_track.right - track_pad,
            l->rc_track.bottom - track_pad);

    /* Primary Toggle Button */
    SetRect(&l->rc_toggle, pad, scale_px(230), w - pad, scale_px(274));

    /* Footer */
    SetRect(&l->rc_exit, w - pad - scale_px(68), scale_px(288), w - pad, scale_px(316));
    SetRect(&l->rc_hide, l->rc_exit.left - scale_px(8) - scale_px(106), scale_px(288),
            l->rc_exit.left - scale_px(8), scale_px(316));
    SetRect(&l->rc_hint, pad, scale_px(292), l->rc_hide.left - scale_px(8), scale_px(314));
}

static sd_hit_t hit_test(const sd_layout_t *l, POINT pt)
{
    if (PtInRect(&l->rc_prof_default, pt)) return HIT_PROFILE_DEFAULT;
    if (PtInRect(&l->rc_prof_aggr, pt))    return HIT_PROFILE_AGGRESSIVE;
    if (PtInRect(&l->rc_toggle, pt))       return HIT_TOGGLE;
    if (PtInRect(&l->rc_hide, pt))         return HIT_HIDE;
    if (PtInRect(&l->rc_exit, pt))         return HIT_EXIT;
    return HIT_NONE;
}

static const wchar_t *profile_name(int p)
{
    return p == SD_PROFILE_AGGRESSIVE ? L"Agresif" : L"Varsayılan";
}

static void balloon(const wchar_t *title, const wchar_t *text, DWORD flags)
{
    NOTIFYICONDATAW nid = g_nid;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = flags;
    nid.uTimeout = 5000;
    wcsncpy(nid.szInfoTitle, title, 63);
    nid.szInfoTitle[63] = 0;
    wcsncpy(nid.szInfo, text, 255);
    nid.szInfo[255] = 0;
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

static void update_ui(void)
{
    wchar_t tip[128];

    _snwprintf(tip, 127, L"SadeceDiscord — %ls (%ls)",
               g_active ? L"Açık" : L"Kapalı", profile_name(g_profile));
    tip[127] = 0;

    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    g_nid.hIcon = g_active ? g_icon_on : g_icon_off;
    wcsncpy(g_nid.szTip, tip, 127);
    g_nid.szTip[127] = 0;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);

    if (g_hwnd) {
        SendMessageW(g_hwnd, WM_SETICON, ICON_SMALL, (LPARAM)(g_active ? g_icon_on : g_icon_off));
        InvalidateRect(g_hwnd, NULL, FALSE);
    }
}

static void show_window(void)
{
    if (!g_hwnd)
        return;
    if (IsIconic(g_hwnd))
        ShowWindow(g_hwnd, SW_RESTORE);
    else
        ShowWindow(g_hwnd, SW_SHOW);
    SetForegroundWindow(g_hwnd);
}

static void hide_to_tray(void)
{
    if (!g_hwnd)
        return;
    ShowWindow(g_hwnd, SW_HIDE);
    if (g_active)
        balloon(L"SadeceDiscord tepsiye gizlendi",
                L"Filtre açık ve çalışmaya devam ediyor. Pencereyi geri açmak için tepsi simgesine sağ tıklayıp “Pencereyi Göster” seçin.",
                NIIF_INFO);
    else
        balloon(L"SadeceDiscord tepsiye gizlendi",
                L"Uygulama tepside çalışmaya devam ediyor. Pencereyi geri açmak için tepsi simgesine sağ tıklayıp “Pencereyi Göster” seçin.",
                NIIF_INFO);
}

/* Discord'u yonetici olmayan (normal) yetkiyle baslatir.
 * Uygulama yonetici olarak calistigi icin dogrudan CreateProcess etmez;
 * explorer.exe uzerinden kabuk seviyesinde baslatir. */
static int launch_discord(void)
{
    wchar_t base[MAX_PATH];
    wchar_t pattern[MAX_PATH + 32];
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    wchar_t best_exe[MAX_PATH];
    unsigned best_a = 0, best_b = 0, best_c = 0;
    DWORD n;
    size_t len;

    best_exe[0] = 0;
    n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return 0;

    _snwprintf(pattern, MAX_PATH + 31, L"%ls\\Discord\\app-*", base);
    pattern[MAX_PATH + 31] = 0;

    hf = FindFirstFileW(pattern, &fd);
    if (hf == INVALID_HANDLE_VALUE)
        return 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            wchar_t exe[MAX_PATH];
            unsigned a = 0, b = 0, c = 0;
            int has_ver;

            _snwprintf(exe, MAX_PATH - 1, L"%ls\\Discord\\%ls\\Discord.exe", base, fd.cFileName);
            exe[MAX_PATH - 1] = 0;
            if (GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES)
                continue;

            has_ver = (swscanf(fd.cFileName, L"app-%u.%u.%u", &a, &b, &c) == 3);
            if (!best_exe[0] ||
                (has_ver && (a > best_a ||
                             (a == best_a && (b > best_b ||
                                              (b == best_b && c > best_c)))))) {
                wcsncpy(best_exe, exe, MAX_PATH - 1);
                best_exe[MAX_PATH - 1] = 0;
                best_a = a; best_b = b; best_c = c;
            }
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);

    if (!best_exe[0])
        return 0;

    len = wcslen(best_exe) + 64;
    if (len > 2048)
        return 0;
    {
        wchar_t cmd[2048];
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;

        _snwprintf(cmd, 2047, L"explorer.exe \"%ls\"", best_exe);
        cmd[2047] = 0;

        ZeroMemory(&si, sizeof(si));
        si.cb = sizeof(si);
        ZeroMemory(&pi, sizeof(pi));
        if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
            return 0;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return 1;
}

static void activate_filter(void)
{
    wchar_t err[512];

    if (engine_start(g_profile, err, 512) != 0) {
        g_active = 0;
        update_ui();
        MessageBoxW(g_hwnd, err[0] ? err : L"Filtre başlatılamadı.",
                    SD_APP_NAME L" — Hata", MB_OK | MB_ICONERROR);
        return;
    }

    g_active = 1;
    update_ui();
    if (launch_discord()) {
        balloon(L"SadeceDiscord açık",
                L"Filtre etkin ve Discord başlatılıyor. DNS ve diğer sistem ayarlarınız değiştirilmedi.",
                NIIF_INFO);
    } else {
        balloon(L"SadeceDiscord açık",
                L"Filtre etkin. Discord otomatik başlatılamadı; uygulamayı kendiniz açabilirsiniz.",
                NIIF_INFO);
    }
}

static void toggle_active(void)
{
    if (g_active) {
        engine_stop();
        g_active = 0;
        update_ui();
        balloon(L"SadeceDiscord kapandı",
                L"Filtre kaldırıldı. Hiçbir sistem ayarı değiştirilmedi.", NIIF_INFO);
    } else {
        activate_filter();
    }
}

static void set_profile(int p)
{
    wchar_t msg[160];

    if (p != SD_PROFILE_DEFAULT && p != SD_PROFILE_AGGRESSIVE)
        return;
    if (p == g_profile) {
        update_ui();
        return;
    }

    g_profile = p;
    if (g_active) {
        wchar_t err[512];
        engine_stop();
        g_active = 0;
        if (engine_start(g_profile, err, 512) != 0) {
            update_ui();
            MessageBoxW(g_hwnd, err[0] ? err : L"Filtre başlatılamadı.",
                        SD_APP_NAME L" — Hata", MB_OK | MB_ICONERROR);
            return;
        }
        g_active = 1;
        _snwprintf(msg, 159, L"Profil değiştirildi: %ls", profile_name(g_profile));
        msg[159] = 0;
        balloon(L"SadeceDiscord", msg, NIIF_INFO);
    }
    update_ui();
}

static void exit_application(void)
{
    if (g_active) {
        engine_stop();
        g_active = 0;
    }
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    if (g_hwnd)
        DestroyWindow(g_hwnd);
}

static void handle_command(int cmd)
{
    switch (cmd) {
    case IDM_SHOW:
        show_window();
        break;
    case IDM_TOGGLE:
        toggle_active();
        break;
    case IDM_PROFILE_DEFAULT:
        set_profile(SD_PROFILE_DEFAULT);
        break;
    case IDM_PROFILE_AGGRESSIVE:
        set_profile(SD_PROFILE_AGGRESSIVE);
        break;
    case IDM_EXIT:
        exit_application();
        break;
    default:
        break;
    }
}

static void show_menu(void)
{
    HMENU menu = CreatePopupMenu();
    HMENU pm = CreatePopupMenu();
    wchar_t status[96];
    POINT pt;
    int cmd;

    if (!menu || !pm) {
        if (menu) DestroyMenu(menu);
        if (pm) DestroyMenu(pm);
        return;
    }

    AppendMenuW(menu, MF_STRING, IDM_SHOW,
                IsWindowVisible(g_hwnd) ? L"Pencereyi Öne Getir" : L"Pencereyi Göster");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);

    AppendMenuW(menu, MF_STRING, IDM_TOGGLE,
                g_active ? L"Kapat" : L"Aç — Discord'u Başlat");
    SetMenuDefaultItem(menu, IDM_TOGGLE, FALSE);
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);

    AppendMenuW(pm, MF_STRING | (g_profile == SD_PROFILE_DEFAULT ? MF_CHECKED : 0),
                IDM_PROFILE_DEFAULT, L"Varsayılan (Önerilen)");
    AppendMenuW(pm, MF_STRING | (g_profile == SD_PROFILE_AGGRESSIVE ? MF_CHECKED : 0),
                IDM_PROFILE_AGGRESSIVE, L"Agresif");
    AppendMenuW(menu, MF_POPUP, (UINT_PTR)pm, L"Profil");

    _snwprintf(status, 95, L"Durum: %ls", g_active ? L"Açık" : L"Kapalı");
    status[95] = 0;
    AppendMenuW(menu, MF_STRING | MF_DISABLED | MF_GRAYED, 0, status);
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, IDM_EXIT, L"Çıkış");

    GetCursorPos(&pt);
    SetForegroundWindow(g_hwnd);
    cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                         pt.x, pt.y, 0, g_hwnd, NULL);
    PostMessageW(g_hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
    handle_command(cmd);
}

static void draw_round_rect(HDC hdc, const RECT *rc, int radius,
                            COLORREF fill, COLORREF border, int has_border)
{
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = has_border ? CreatePen(PS_SOLID, 1, border) : (HPEN)GetStockObject(NULL_PEN);
    HGDIOBJ old_br = SelectObject(hdc, br);
    HGDIOBJ old_pen = SelectObject(hdc, pen);
    int d = scale_px(radius) * 2;

    RoundRect(hdc, rc->left, rc->top, rc->right, rc->bottom, d, d);

    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(br);
    if (has_border)
        DeleteObject(pen);
}

static void draw_focus_rect(HDC hdc, const RECT *rc, int radius, COLORREF color)
{
    RECT f = *rc;
    HPEN pen = CreatePen(PS_SOLID, scale_px(2), color);
    HGDIOBJ old_br = SelectObject(hdc, GetStockObject(NULL_BRUSH));
    HGDIOBJ old_pen = SelectObject(hdc, pen);
    int d = scale_px(radius) * 2;

    InflateRect(&f, scale_px(2), scale_px(2));
    RoundRect(hdc, f.left, f.top, f.right, f.bottom, d, d);

    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(pen);
}

static void draw_text_rect(HDC hdc, HFONT font, COLORREF color, const RECT *rc,
                           const wchar_t *text, UINT fmt)
{
    RECT r = *rc;
    HGDIOBJ old_font = SelectObject(hdc, font);
    SetTextColor(hdc, color);
    DrawTextW(hdc, text, -1, &r, fmt);
    SelectObject(hdc, old_font);
}

static void draw_dot(HDC hdc, int cx, int cy, int r, COLORREF color)
{
    HBRUSH br = CreateSolidBrush(color);
    HPEN pen = (HPEN)GetStockObject(NULL_PEN);
    HGDIOBJ old_br = SelectObject(hdc, br);
    HGDIOBJ old_pen = SelectObject(hdc, pen);

    Ellipse(hdc, cx - r, cy - r, cx + r, cy + r);

    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(br);
}

static void paint_window(HWND hwnd)
{
    PAINTSTRUCT ps;
    HDC hdc_win = BeginPaint(hwnd, &ps);
    sd_layout_t l;
    sd_theme_t t;
    HDC hdc;
    HBITMAP bmp, old_bmp;
    int w, h;
    HBRUSH bg_br;
    COLORREF btn_bg, badge_bg, badge_fg;
    wchar_t card_title[128];

    compute_layout(hwnd, &l);
    get_palette(g_dark_mode, &t);

    w = l.rc_client.right - l.rc_client.left;
    h = l.rc_client.bottom - l.rc_client.top;
    if (w <= 0 || h <= 0) {
        EndPaint(hwnd, &ps);
        return;
    }

    hdc = CreateCompatibleDC(hdc_win);
    bmp = CreateCompatibleBitmap(hdc_win, w, h);
    old_bmp = (HBITMAP)SelectObject(hdc, bmp);
    SetBkMode(hdc, TRANSPARENT);

    /* Background */
    bg_br = CreateSolidBrush(t.bg);
    FillRect(hdc, &l.rc_client, bg_br);
    DeleteObject(bg_br);

    /* Header: Icon + Title + Status Pill */
    DrawIconEx(hdc, l.rc_icon.left, l.rc_icon.top,
               g_active ? g_icon_on : g_icon_off,
               l.rc_icon.right - l.rc_icon.left,
               l.rc_icon.bottom - l.rc_icon.top,
               0, NULL, DI_NORMAL);

    draw_text_rect(hdc, g_font_title, t.text_primary, &l.rc_title,
                   SD_APP_NAME, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    badge_bg = g_active ? t.badge_on_bg : t.badge_off_bg;
    badge_fg = g_active ? t.badge_on_fg : t.badge_off_fg;
    draw_round_rect(hdc, &l.rc_badge, 12, badge_bg, badge_bg, 0);
    {
        int dot_x = l.rc_badge.left + scale_px(14);
        int dot_y = (l.rc_badge.top + l.rc_badge.bottom) / 2;
        RECT rc_btxt = l.rc_badge;
        rc_btxt.left += scale_px(14);
        draw_dot(hdc, dot_x, dot_y, scale_px(4), badge_fg);
        draw_text_rect(hdc, g_font_small, badge_fg, &rc_btxt,
                       g_active ? L"Etkin" : L"Kapalı",
                       DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    /* Status Card */
    draw_round_rect(hdc, &l.rc_card, 12, t.card_bg, t.card_border, 1);
    if (g_active)
        _snwprintf(card_title, 127, L"Koruma Etkin · %ls", profile_name(g_profile));
    else
        _snwprintf(card_title, 127, L"Koruma Kapalı");
    card_title[127] = 0;

    draw_text_rect(hdc, g_font_card_title, t.text_primary, &l.rc_card_title,
                   card_title, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    draw_text_rect(hdc, g_font_body, t.text_secondary, &l.rc_card_desc,
                   L"Yalnızca Discord trafiği filtrelenir. DNS, hosts ve diğer sistem ayarları değiştirilmez.",
                   DT_LEFT | DT_WORDBREAK);

    /* Profile Segmented Control */
    draw_text_rect(hdc, g_font_label, t.text_secondary, &l.rc_profile_label,
                   L"Filtre Profili", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    draw_round_rect(hdc, &l.rc_track, 10, t.track_bg, t.track_border, 1);

    /* Default Segment */
    if (g_profile == SD_PROFILE_DEFAULT) {
        draw_round_rect(hdc, &l.rc_prof_default, 7, t.pill_active_bg, t.pill_active_border, 1);
        draw_text_rect(hdc, g_font_label, t.text_primary, &l.rc_prof_default,
                       L"Varsayılan (Önerilen)", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else {
        if (g_hover_id == HIT_PROFILE_DEFAULT || g_press_id == HIT_PROFILE_DEFAULT)
            draw_round_rect(hdc, &l.rc_prof_default, 7, t.pill_hover_bg, t.pill_hover_bg, 0);
        draw_text_rect(hdc, g_font_body, t.text_secondary, &l.rc_prof_default,
                       L"Varsayılan (Önerilen)", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    if (g_show_focus && g_focus_id == HIT_PROFILE_DEFAULT)
        draw_focus_rect(hdc, &l.rc_prof_default, 7, t.focus_ring);

    /* Aggressive Segment */
    if (g_profile == SD_PROFILE_AGGRESSIVE) {
        draw_round_rect(hdc, &l.rc_prof_aggr, 7, t.pill_active_bg, t.pill_active_border, 1);
        draw_text_rect(hdc, g_font_label, t.text_primary, &l.rc_prof_aggr,
                       L"Agresif", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else {
        if (g_hover_id == HIT_PROFILE_AGGRESSIVE || g_press_id == HIT_PROFILE_AGGRESSIVE)
            draw_round_rect(hdc, &l.rc_prof_aggr, 7, t.pill_hover_bg, t.pill_hover_bg, 0);
        draw_text_rect(hdc, g_font_body, t.text_secondary, &l.rc_prof_aggr,
                       L"Agresif", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    if (g_show_focus && g_focus_id == HIT_PROFILE_AGGRESSIVE)
        draw_focus_rect(hdc, &l.rc_prof_aggr, 7, t.focus_ring);

    /* Primary Action Button */
    if (g_active) {
        if (g_press_id == HIT_TOGGLE)      btn_bg = t.danger_press;
        else if (g_hover_id == HIT_TOGGLE) btn_bg = t.danger_hover;
        else                               btn_bg = t.danger;
    } else {
        if (g_press_id == HIT_TOGGLE)      btn_bg = t.accent_press;
        else if (g_hover_id == HIT_TOGGLE) btn_bg = t.accent_hover;
        else                               btn_bg = t.accent;
    }
    draw_round_rect(hdc, &l.rc_toggle, 10, btn_bg, btn_bg, 0);
    draw_text_rect(hdc, g_font_btn, RGB(255, 255, 255), &l.rc_toggle,
                   g_active ? L"Kapat — Filtreyi Durdur" : L"Aç — Discord'u Başlat",
                   DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    if (g_show_focus && g_focus_id == HIT_TOGGLE)
        draw_focus_rect(hdc, &l.rc_toggle, 10, t.focus_ring);

    /* Footer */
    draw_text_rect(hdc, g_font_small, t.text_muted, &l.rc_hint,
                   L"Kapat (X) tepsiye gizler",
                   DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    /* Hide Button */
    if (g_press_id == HIT_HIDE)      btn_bg = t.btn_sec_press;
    else if (g_hover_id == HIT_HIDE) btn_bg = t.btn_sec_hover;
    else                             btn_bg = t.btn_sec_bg;
    draw_round_rect(hdc, &l.rc_hide, 8, btn_bg, t.btn_sec_border, 1);
    draw_text_rect(hdc, g_font_small, t.text_primary, &l.rc_hide,
                   L"Tepsiye Gizle", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    if (g_show_focus && g_focus_id == HIT_HIDE)
        draw_focus_rect(hdc, &l.rc_hide, 8, t.focus_ring);

    /* Exit Button */
    if (g_press_id == HIT_EXIT)      btn_bg = t.btn_sec_press;
    else if (g_hover_id == HIT_EXIT) btn_bg = t.btn_sec_hover;
    else                             btn_bg = t.btn_sec_bg;
    draw_round_rect(hdc, &l.rc_exit, 8, btn_bg, t.btn_sec_border, 1);
    draw_text_rect(hdc, g_font_small, t.text_secondary, &l.rc_exit,
                   L"Çıkış", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    if (g_show_focus && g_focus_id == HIT_EXIT)
        draw_focus_rect(hdc, &l.rc_exit, 8, t.focus_ring);

    BitBlt(hdc_win, 0, 0, w, h, hdc, 0, 0, SRCCOPY);
    SelectObject(hdc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(hdc);
    EndPaint(hwnd, &ps);
}

static void activate_hit(sd_hit_t id)
{
    switch (id) {
    case HIT_PROFILE_DEFAULT:
        set_profile(SD_PROFILE_DEFAULT);
        break;
    case HIT_PROFILE_AGGRESSIVE:
        set_profile(SD_PROFILE_AGGRESSIVE);
        break;
    case HIT_TOGGLE:
        toggle_active();
        break;
    case HIT_HIDE:
        hide_to_tray();
        break;
    case HIT_EXIT:
        exit_application();
        break;
    default:
        break;
    }
}

static void cycle_focus(int dir)
{
    static const sd_hit_t order[] = {
        HIT_PROFILE_DEFAULT, HIT_PROFILE_AGGRESSIVE, HIT_TOGGLE, HIT_HIDE, HIT_EXIT
    };
    int n = (int)(sizeof(order) / sizeof(order[0]));
    int i, cur = -1;

    for (i = 0; i < n; i++) {
        if (order[i] == g_focus_id) {
            cur = i;
            break;
        }
    }
    if (cur < 0)
        cur = dir > 0 ? 0 : n - 1;
    else
        cur = (cur + dir + n) % n;
    g_focus_id = order[cur];
    g_show_focus = 1;
    InvalidateRect(g_hwnd, NULL, FALSE);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (g_taskbar_created_msg && msg == g_taskbar_created_msg) {
        /* Explorer yeniden basladiysa tepsi simgesini tekrar ekle */
        Shell_NotifyIconW(NIM_ADD, &g_nid);
        update_ui();
        return 0;
    }

    switch (msg) {
    case WM_CREATE:
        g_dpi = query_window_dpi(hwnd);
        g_dark_mode = is_system_dark_theme();
        apply_window_theme(hwnd, g_dark_mode);
        create_ui_fonts();
        return 0;

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT:
        paint_window(hwnd);
        return 0;

    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            SetCursor(LoadCursorW(NULL, g_hover_id != HIT_NONE ? IDC_HAND : IDC_ARROW));
            return TRUE;
        }
        break;

    case WM_MOUSEMOVE: {
        POINT pt;
        sd_layout_t l;
        sd_hit_t hit;

        pt.x = (int)(short)LOWORD(lp);
        pt.y = (int)(short)HIWORD(lp);
        compute_layout(hwnd, &l);
        hit = hit_test(&l, pt);

        if (!g_tracking_mouse) {
            TRACKMOUSEEVENT tme;
            ZeroMemory(&tme, sizeof(tme));
            tme.cbSize = sizeof(tme);
            tme.dwFlags = TME_LEAVE;
            tme.hwndTrack = hwnd;
            TrackMouseEvent(&tme);
            g_tracking_mouse = 1;
        }
        if (hit != g_hover_id) {
            g_hover_id = hit;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    }

    case WM_MOUSELEAVE:
        g_tracking_mouse = 0;
        if (g_hover_id != HIT_NONE || g_press_id != HIT_NONE) {
            g_hover_id = HIT_NONE;
            g_press_id = HIT_NONE;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;

    case WM_LBUTTONDOWN: {
        POINT pt;
        sd_layout_t l;
        sd_hit_t hit;

        pt.x = (int)(short)LOWORD(lp);
        pt.y = (int)(short)HIWORD(lp);
        compute_layout(hwnd, &l);
        hit = hit_test(&l, pt);
        g_show_focus = 0;
        if (hit != HIT_NONE) {
            g_press_id = hit;
            SetCapture(hwnd);
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    }

    case WM_LBUTTONUP: {
        POINT pt;
        sd_layout_t l;
        sd_hit_t hit, pressed;

        pt.x = (int)(short)LOWORD(lp);
        pt.y = (int)(short)HIWORD(lp);
        compute_layout(hwnd, &l);
        hit = hit_test(&l, pt);
        pressed = g_press_id;
        g_press_id = HIT_NONE;
        if (GetCapture() == hwnd)
            ReleaseCapture();
        InvalidateRect(hwnd, NULL, FALSE);
        if (pressed != HIT_NONE && hit == pressed)
            activate_hit(pressed);
        return 0;
    }

    case WM_KEYDOWN:
        if (wp == VK_TAB) {
            cycle_focus((GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1);
            return 0;
        }
        if (wp == VK_LEFT || wp == VK_RIGHT) {
            if (g_focus_id == HIT_PROFILE_DEFAULT || g_focus_id == HIT_PROFILE_AGGRESSIVE) {
                sd_hit_t next = (wp == VK_LEFT) ? HIT_PROFILE_DEFAULT : HIT_PROFILE_AGGRESSIVE;
                g_focus_id = next;
                g_show_focus = 1;
                activate_hit(next);
                return 0;
            }
        }
        if (wp == VK_RETURN || wp == VK_SPACE) {
            if (g_focus_id != HIT_NONE)
                activate_hit(g_focus_id);
            else if (wp == VK_RETURN)
                toggle_active();
            return 0;
        }
        if (wp == VK_ESCAPE) {
            hide_to_tray();
            return 0;
        }
        break;

    case WM_SETTINGCHANGE:
        if (!lp || wcscmp((const wchar_t *)lp, L"ImmersiveColorSet") == 0) {
            int dark = is_system_dark_theme();
            if (dark != g_dark_mode) {
                g_dark_mode = dark;
                apply_window_theme(hwnd, g_dark_mode);
                InvalidateRect(hwnd, NULL, FALSE);
            }
        }
        return 0;

    case WM_THEMECHANGED: {
        int dark = is_system_dark_theme();
        if (dark != g_dark_mode) {
            g_dark_mode = dark;
            apply_window_theme(hwnd, g_dark_mode);
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    }

    case WM_DPICHANGED: {
        RECT *suggested = (RECT *)lp;
        g_dpi = HIWORD(wp);
        if (g_dpi < 96)
            g_dpi = 96;
        create_ui_fonts();
        if (suggested) {
            SetWindowPos(hwnd, NULL,
                         suggested->left, suggested->top,
                         suggested->right - suggested->left,
                         suggested->bottom - suggested->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
        }
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    }

    case SD_WM_SHOW_WINDOW:
        show_window();
        return 0;

    case SD_WM_TRAYICON:
        if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
            show_menu();
            return 0;
        }
        if (lp == WM_LBUTTONDBLCLK) {
            show_window();
            return 0;
        }
        if (lp == WM_LBUTTONUP) {
            toggle_active();
            return 0;
        }
        return 0;

    case SD_ENGINE_EVENT_FAILED:
        if (g_active) {
            g_active = 0;
            engine_stop();
            update_ui();
            balloon(L"SadeceDiscord",
                    engine_last_error()[0] ? engine_last_error() : L"Filtre beklenmedik şekilde durdu.",
                    NIIF_ERROR);
        }
        return 0;

    case WM_CLOSE:
        hide_to_tray();
        return 0;

    case WM_DESTROY:
        destroy_ui_fonts();
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR lpCmdLine, int nShow)
{
    HANDLE mutex;
    WNDCLASSEXW wc;
    MSG msg;
    int exit_code;
    DWORD style;

    (void)hPrev;
    (void)lpCmdLine;
    (void)nShow;
    g_hinst = hInst;

    /* Tek örnek kilidi (oturum bazli). Ikinci kopya calisiyorsa mevcut pencereyi one getirir. */
    mutex = CreateMutexW(NULL, TRUE, L"Local\\SadeceDiscord_SingleInstance");
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(SD_CLASS_NAME, NULL);
        if (existing)
            PostMessageW(existing, SD_WM_SHOW_WINDOW, 0, 0);
        else
            MessageBoxW(NULL,
                        L"SadeceDiscord zaten çalışıyor. Sistem tepsisindeki simgesini kullanın.",
                        SD_APP_NAME, MB_OK | MB_ICONINFORMATION);
        CloseHandle(mutex);
        return 0;
    }

    g_icon_off = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_OFF));
    g_icon_on = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ON));
    if (!g_icon_off)
        g_icon_off = LoadIconW(NULL, IDI_APPLICATION);
    if (!g_icon_on)
        g_icon_on = g_icon_off;

    g_dark_mode = is_system_dark_theme();
    apply_app_menu_theme(g_dark_mode);

    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hIcon = g_icon_off;
    wc.hIconSm = g_icon_off;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = NULL;
    wc.lpszClassName = SD_CLASS_NAME;
    if (!RegisterClassExW(&wc)) {
        MessageBoxW(NULL, L"Pencere sınıfı kaydedilemedi.", SD_APP_NAME, MB_OK | MB_ICONERROR);
        return 1;
    }

    {
        RECT rc;
        int w, h, sx, sy;

        g_dpi = query_window_dpi(NULL);
        style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        rc.left = 0; rc.top = 0;
        rc.right = scale_px(SD_BASE_W);
        rc.bottom = scale_px(SD_BASE_H);
        AdjustWindowRectEx(&rc, style, FALSE, 0);
        w = rc.right - rc.left;
        h = rc.bottom - rc.top;
        sx = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
        sy = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;
        if (sx < 0) sx = 0;
        if (sy < 0) sy = 0;

        g_hwnd = CreateWindowExW(0, SD_CLASS_NAME, SD_APP_NAME, style,
                                 sx, sy, w, h, NULL, NULL, hInst, NULL);
    }
    if (!g_hwnd) {
        MessageBoxW(NULL, L"Kontrol penceresi oluşturulamadı.", SD_APP_NAME, MB_OK | MB_ICONERROR);
        return 1;
    }

    engine_set_notify(g_hwnd, SD_ENGINE_EVENT_FAILED);
    g_taskbar_created_msg = RegisterWindowMessageW(L"TaskbarCreated");

    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hwnd;
    g_nid.uID = SD_TRAY_UID;
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    g_nid.uCallbackMessage = SD_WM_TRAYICON;
    g_nid.hIcon = g_icon_off;
    wcsncpy(g_nid.szTip, L"SadeceDiscord — Kapalı", 127);
    g_nid.szTip[127] = 0;

    if (!Shell_NotifyIconW(NIM_ADD, &g_nid)) {
        MessageBoxW(g_hwnd, L"Tepsi simgesi eklenemedi.", SD_APP_NAME, MB_OK | MB_ICONERROR);
        DestroyWindow(g_hwnd);
        return 1;
    }
    update_ui();
    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);

    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    exit_code = (int)msg.wParam;

    if (g_active) {
        engine_stop();
        g_active = 0;
    }
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    if (mutex)
        CloseHandle(mutex);
    return exit_code;
}
