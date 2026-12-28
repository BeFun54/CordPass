# NOTICE — Üçüncü taraf bileşenleri ve atıflar

SadeceDiscord, Discord ile resmî bağlantısı olmayan bağımsız bir araçtır.
Aşağıdaki projelerin sahipleri SadeceDiscord'u desteklemez veya onaylamaz.

## SadeceDiscord

- Telif: SadeceDiscord katkıcıları, 2026
- Lisans: MIT (`LICENSE`)

## WinDivert 2.2.2

- Proje: WinDivert — Windows Packet Divert, basil00 / Reqrypt
- Kaynak: https://github.com/basil00/WinDivert / https://reqrypt.org/windivert.html
- Lisans: LGPLv3 veya GPLv2 (ikili seçim); tam metin `third_party/windivert/LICENSE`
- Dağıtılan dosyalar: `WinDivert.dll`, `WinDivert64.sys` (resmî 2.2.2 x64 sürümünden değiştirilmeden alınmıştır), `include/windivert.h`
- Not: WinDivert kütüphanesi sürücüyü ilk kullanımda talep üzerine kurar/yükler (WinDivert'in standart davranışı); SadeceDiscord kalıcı bir hizmet veya başlangıç ayarı yazmaz. Sürücünün kaldırılması için `README.md` içindeki "Kaldırma" bölümüne bakın.

## GoodbyeDPI

- Proje: GoodbyeDPI, ValdikSS ve katkıcıları
- Kaynak: https://github.com/ValdikSS/GoodbyeDPI
- Lisans: Apache License 2.0; tam metin `third_party/goodbyedpi/LICENSE`
- Kullanım: `src/bypass.c` içindeki reverse-frag / wrong-seq / wrong-chksum algoritmaları GoodbyeDPI'nin ilgili davranışından esinlenerek bağımsız olarak yazılmıştır. `src/fake_payloads.c` içindeki 517 baytlık sahte TLS ClientHello (`g_fake_tls_ch`), GoodbyeDPI'nin `src/fakepackets.c` dosyasındaki `fake_https_request` baytlarından alınmıştır. `src/dns.c` ve `src/engine.c` içindeki geçici Discord DNS yönlendirmesi, GoodbyeDPI'nin `-r` DNS yönlendirme yaklaşımından esinlenilmiş özgün bir uygulamadır; GoodbyeDPI kaynak kodu kopyalanmamıştır.

## Zapret / zapret-discord-youtube / discord-bypass-turkey

- Projeler:
  - bol-van / zapret — https://github.com/bol-van/zapret
  - Flowseal / zapret-discord-youtube — https://github.com/Flowseal/zapret-discord-youtube
  - 4anti / discord-bypass-turkey — https://github.com/4anti/discord-bypass-turkey (Apache License 2.0; metin `third_party/discord-bypass-turkey/LICENSE`)
- Kullanım: `src/fake_payloads.c` içindeki 1200 baytlık sahte UDP yükü (`g_fake_udp_payload`), 4anti/discord-bypass-turkey deposundaki `engines/zapret/bin/ACTIVE_DISCORD_UDP.bin` dosyasından alınmıştır. Bu dosya zapret / zapret-discord-youtube topluluğunun Discord ses (RTC) için kullandığı sahte yüklerden biridir. İlgili upstream projelerin kendi lisans koşulları geçerlidir.
- GoodbyeDPI-Turkey (cagritaskn) ve 4anti/discord-bypass-turkey projelerinin Discord alan adı listeleri ve Türkiye'ye özel profil yaklaşımı, `src/tls.c` içindeki alan adı eşleştirmesi ve profil seçimleri için yol gösterici olmuştur; bu projelerin kodu kopyalanmamıştır.

## WinDivert dışındaki bileşenler

SadeceDiscord'un kendi kaynak kodu dışında çalışma zamanında kullanılan başka bir üçüncü taraf kütüphanesi yoktur. Windows sistem kütüphaneleri (`user32`, `shell32`, `kernel32`, `iphlpapi`, `dnsapi` vb.) işletim sistemiyle birlikte gelir; `dnsapi.dll` yalnızca DNS çözümleyici önbelleğini temizlemek için isteğe bağlı olarak çağrılır.

## Ticari markalar

Discord, Discord Inc.'in ticari markasıdır. Bu proje Discord Inc. ile ilişkili değildir ve onun tarafından onaylanmamıştır.
