# SadeceDiscord — Tasarım Dokümanı

Tarih: 2026-12-24
Durum: Onaylandı (kullanıcı: "tamam başla")

## 1. Amaç

Windows 10/11 x64 üzerinde, **yalnızca Discord trafiğine** DPI atlatma uygulayan,
sistem ayarlarını (DNS, hosts, proxy, güvenlik duvarı, hizmet, başlangıç kaydı)
**değiştirmeyen**, sistem tepsisi uygulaması.

GoodbyeDPI'ın WinDivert tabanlı paket müdahalesi yaklaşımını Discord'a özel
daraltılmış bir kapsamla, tek tıkla kullanılan bir tepsi uygulaması olarak sunar.

## 2. Kapsam

### Kapsam içi (v1)

- Masaüstü Discord uygulamasının açılması, giriş, yazılı sohbet.
- Sesli/görüntülü görüşme (Discord RTC UDP) için sahte paket tekniği.
- Sistem tepsisi: Aç (filtre + Discord'u başlat) / Kapat, profil seçimi, Çıkış.
- Tek `.exe` + WinDivert `WinDivert.dll` / `WinDivert64.sys`.
- Yönetici izni (UAC manifest: `requireAdministrator`).

### Kapsam dışı

- DNS değiştirme (sistem ayarı) yok. (Revizyon 2: sistem ayarı değiştirmeden, yalnızca uygulama açıkken Discord alan adı sorguları için geçici WinDivert DNS yönlendirmesi eklendi — bkz. Bölüm 12.)
- VPN / tünel / sunucu bağımlılığı (yok).
- Windows servisi olarak kurulum, Windows açılışında otomatik başlatma (yok; kalıcı sistem ayarı istenmiyor).
- Diğer uygulamalar/siteler için genel DPI atlatma (yalnız Discord).
- QUIC (UDP 443) ayrıştırma/atlatma: Discord istemcisi HTTP için TCP kullanır;
  tarayıcıda QUIC engellenirse tarayıcı zaten TCP'ye düşer. v1'de UDP 443'e dokunulmaz.

## 3. Mimari

```
SadeceDiscord.exe (tek süreç, yönetici)
 ├─ Tray UI (main.c)            Win32 Shell_NotifyIcon, menü, balon, tek örnek kilidi
 ├─ Engine (engine.c)           WinDivert.dll'i LoadLibrary/GetProcAddress ile yükler
 │   ├─ TCP-out thread          outbound tcp (443,80,2053,2083,2087,2096,8443), payload>0
 │   ├─ UDP-out thread          outbound udp, ses portları (19294-19344, 50000-50100)
 │   └─ TTL-sniff thread        inbound SYN-ACK + ses UDP kopyası (FLAG_SNIFF, paket düşürmez)
 ├─ Bypass (bypass.c)           TCP reverse-frag + fake paket; UDP fake paket; checksum
 ├─ TTL izleyici (ttl.c)        bağlantı/akış başına uzak TTL kaydı + auto-TTL hesabı
 └─ Ayrıştırıcı (tls.c)         TLS ClientHello SNI, STUN tespiti, Discord alan adı eşleşmesi
```

Veri akışı:

1. Kullanıcı tepsi menüsünden "Aç" der.
2. Engine üç WinDivert handle'ı açar. Hata olursa Türkçe balon/mesaj gösterilir, durum kapalı kalır.
3. Discord, `explorer.exe` üzerinden **yönetici olmayan** yetkiyle başlatılır
   (`%LocalAppData%\Discord\Update.exe --processStart Discord.exe`); bulunamazsa
   yalnızca "Discord'u elle aç" balonu gösterilir, filtre yine çalışır.
4. Gelen her outbound paket ayrıştırılır. Discord'a ait değilse **olduğu gibi** geri
   enjekte edilir. Sahipsiz paket yoktur; ayrıştırma hatasında paket asla düşürülmez.
5. "Kapat" → `WinDivertShutdown` + `WinDivertClose`, thread'ler birleşir, süreç ayakta
   kalır (tekrar açılabilir). "Çıkış" → engine durur, tepsi simgesi kaldırılır, süreç biter.

## 4. Paket işleme kuralları

### 4.1 TCP (Discord HTTPS/WSS)

- Hedef portlardan biri ve payload > 0 ve payload ≤ 1600 bayt ise incele.
- Payload TLS ClientHello ise SNI çıkar. SNI, Discord alan adlarından biri veya alt alan adı
  değilse dokunma (olduğu gibi geri gönder).
- Eşleşirse profile göre:
  - **Fake paket** (opsiyonel, profile bağlı): gerçek paketin başlık kopyası + sabit
    sahte ClientHello gövdesi (`www.w3.org`, GoodbyeDPI'ın test edilmiş sahte CH'si).
    - `wrong_seq`: `Seq -= 10000`, `Ack -= 66000`.
    - `wrong_chksum`: TCP checksum'ı 1 azaltılır (geçerli checksum hesaplandıktan sonra).
  - **Native reverse-frag**: paketi `fragment_size = 2` (HTTPS) / `2` (HTTP) bayttan
    ikiye böl:
    - Önce **tail** (ilk 2 bayt çıkarılmış, `Seq += 2`),
    - Sonra **head** (yalnız ilk 2 bayt, orijinal `Seq`).
  - Orijinal paket gönderilmez.
- Profiller:
  - **Varsayılan (Önerilen)** = `wrong_seq + reverse_frag` (GoodbyeDPI `-6` eşdeğeri).
  - **Agresif** = `wrong_seq + wrong_chksum + reverse_frag` (GoodbyeDPI `-8` eşdeğeri).

### 4.2 UDP (Discord ses / RTC)

- Yalnız outbound UDP, kaynak veya hedef portu `19294–19344` ya da `50000–50100` olan paketler.
- Akış, ilk pakette STUN (magic cookie `0x2112A442`, ilk bayt `0x00/0x01`) ise ya da daha
  önce STUN görülmüş aynı 5'li için "Discord ses akışı" olarak işaretlenir; işaretli
  akışın tüm paketleri işlenir. STUN olmayan yeni akışlara dokunulmaz.
- İşlenen paket için: aynı başlıkla, gövdesi `ACTIVE_DISCORD_UDP.bin` (zapret topluluğunun
  Discord ses için kullandığı sahte yük) olan düşük TTL'li kopya `repeats` kez gönderilir,
  ardından orijinal paket geri enjekte edilir.
  - Sahte TTL: akışın uzak TTL'i izlendiysen auto-TTL formülüyle (GoodbyeDPI `1-4-10`),
    yoksa sabit `5`. IPv4 TTL / IPv6 HopLimit.
  - `repeats`: Varsayılan profil `4`, Agresif profil `8`.

### 4.3 Auto-TTL

- TTL-sniff thread'i inbound SYN-ACK ve ses portu UDP paketlerinin TTL'ini 5'li anahtarıyla
  kaydeder (zaman damgalı, sınırlı tablo; 60 sn'den eski kayıtlar temizlenir).
- Outbound pakette ters 5'li aranır; bulunursa GoodbyeDPI formülüyle (128/64 başlangıç TTL)
  sahte paket TTL'i hesaplanır.

## 5. Değiştirilen / değiştirilmeyen sistem durumu

- Değiştirilen: hiçbir kalıcı ayar yok. Yalnızca uygulama açıkken WinDivert çekirdek
  sürücüsü yüklenir ve paket filtreleri aktif olur.
- Değiştirilmeyen: DNS, hosts, proxy, güvenlik duvarı, servisler, başlangıç öğeleri,
  kayıt defteri ayarları. Uygulama çıkışında filtre/sürücü kalkar.

## 6. Arayüz

- Tepsi simgesi (sağ tık menüsü):
  - `Aç — Discord'u Başlat` / `Kapat` (duruma göre)
  - `Profil` → `Varsayılan (Önerilen)` / `Agresif`
  - `Durum: ...` (pasif satır)
  - `Çıkış`
- Sol tık: aç/kapat. Tooltip: `SadeceDiscord — Açık (Profil: ...)` / `Kapalı`.
- Balon bildirimleri: açıldı/kapandı, Discord başlatıldı/başlatılamadı, hata.
- Tek örnek kilidi: ikinci kopya çalışmaz, bilgi mesajı gösterir.

## 7. Hata yönetimi

| Durum | Davranış |
|---|---|
| WinDivert.dll bulunamadı | Türkçe mesaj; uygulama açık kalır, engine kapalı |
| WinDivertOpen/sürücü hatası (antivirüs, izin) | Türkçe balon + hata kodu; engine kapalı |
| Paket ayrıştırma hatası | Paket olduğu gibi geri enjekte edilir |
| Payload > 1600 bayt | İncelenmez, olduğu gibi geri enjekte edilir |
| Recv hatası / thread çıkışı | Engine kapanır, tepsi "Kapalı" durumuna döner, balonla bildirilir |
| Discord bulunamadı | Filtre çalışmaya devam eder; balonla elle açması söylenir |

## 8. Test ve doğrulama

- **Birim testleri** (`tests/test_main.c`, `gcc` ile derlenir, `build\tests.exe`):
  - TLS ClientHello SNI çıkarma: gerçek Discord ClientHello örneği, SNI'sız/bozuk veri,
    kısa/kesik paket, SNI'sı parça dışında kalan veri.
  - Alan adı eşleşmesi: `discord.com` ✓, `gateway.discord.gg` ✓, `notdiscord.com` ✗,
    `discord.com.evil.net` ✗, büyük/küçük harf.
  - STUN tespiti: STUN binding ✓, rastgele/RTP ✗.
  - Checksum: IPv4/TCP/UDP checksum hesaplama doğruluğu (bilinen vektör).
  - Fake paket ve reverse-frag üretimi: üretilen paketlerin seq/len/checksum alanları
    ve sırası; orijinal paketin gönderilmediği.
  - Auto-TTL formülü: GoodbyeDPI formülüyle örnek değerler.
- **Entegrasyon (yönetici, manuel):**
  - `ipconfig /all` DNS çıktısı uygulama öncesi/sonrası/kapanış sonrası aynı.
  - Uygulama açıkken `curl https://example.com` normal; `curl https://discord.com` çalışır.
  - Kapanışta WinDivert filtresi kalmaz (`sc query WinDivert` veya WinDivertTool ile).
  - Yalnızca Discord ClientHello'nun bölündüğü paket iziyle doğrulanır.
- **Gerçek engel testi:** Türkiye'deki ISS'de kullanıcı tarafından manuel denenir;
  gerekirse Agresif profil seçilir.

## 9. Riskler ve sınırlar

- WinDivert imzalı çekirdek sürücüsü bazı antivirüslerde (özellikle Kaspersky) yanlış
  pozitif verebilir; imzasız exe için SmartScreen uyarısı çıkabilir.
- DPI davranışı ISS'ye göre değişir; tek profil her yerde çalışmayabilir.
- Ses UDP sahte paket yöntemi bazı ISS'lerde yine de takılabilir.
- Yönetici izni zorunludur.
- Discord ile resmî bağlantı yoktur; kullanım sorumluluğu kullanıcıya aittir.

## 10. Kaynak ağacı

```
docs/specs/2026-12-24-sadece-discord-design.md
src/main.c  engine.c/.h  bypass.c/.h  dns.c/.h  tls.c/.h  ttl.c/.h  config.h
src/resource.rc  app.manifest  icon.ico
src/fake_payloads.h  (GoodbyeDPI sahte CH + ACTIVE_DISCORD_UDP.bin)
third_party/windivert/  (WinDivert 2.2.2 dll, sys, include, LICENSE)
tests/test_main.c
tools/build.ps1
README.md
NOTICE.md
```

## 11. Lisans ve atıflar

- WinDivert 2.2.2 — basil00, LGPLv3/GPLv2 (LICENSE dosyası dağıtıma eklenir).
- GoodbyeDPI — ValdikSS, Apache-2.0 (reverse-frag / wrong-seq tekniği ve sahte ClientHello
  baytlarından esinlenildi/alıntılandı; NOTICE.md'de belirtilir).
- zapret / zapret-discord-youtube — bol-van, Flowseal (ACTIVE_DISCORD_UDP.bin sahte yükü;
  NOTICE.md'de belirtilir).
- Uygulama kodu: MIT.

## 12. Revizyon 2 (2026-12-25) — DNS yönlendirme

**Neden:** Gerçek ISS ağında `updates.discord.com` ve `discord.com` adları `195.175.254.2` (ISS engel sunucusu) olarak çözümlendi; genel DNS (`1.1.1.1`) ise gerçek Cloudflare adreslerini (`162.159.x.x`) döndürdü. Discord güncelleyicisi `updates.discord.com` adresine bağlanırken `SEC_E_UNTRUSTED_ROOT` / zaman aşımı hatası verdi ve "Checking for updates" ekranında kaldı. Yalnızca TLS/SNI atlatması, bağlantı yanlış IP'ye gittiği için yeterli olmadı.

**Karar:** Sistem DNS ayarları (DNS sunucuları, hosts, proxy, güvenlik duvarı, hizmet, başlangıç) yine değiştirilmez. Bunun yerine, uygulama açıkken WinDivert üzerinden geçici DNS yönlendirme katmanı eklenir:

- Yalnızca giden UDP/53 sorguları yakalanır. Soru adı `host_is_discord()` listesindeki alan adlarından biri/alt alanı ise (QR=0, QDCOUNT≥1, geçerli soru adı) hedef `1.1.1.1:53` yapılır; IPv4 başlık ve UDP checksum yeniden hesaplanır.
- Akış kaydı: istemci IPv4 kaynağı, kaynak port, DNS transaction ID ve soru özeti (ad + QTYPE + QCLASS); 10 sn ömür, 64 kayıt. A/AAAA ayrımı korunur.
- `1.1.1.1:53`'ten gelen yanıt eşleşirse kaynak adres özgün DNS sunucusu olarak geri yazılır; IPv4 ise yerinde, IPv6 ise yeni IPv6 UDP paketi üretilerek istemciye verilir.
- IPv6 DNS sorguları (`fe80::1` gibi) için yerel IPv4 adresi `GetIpAddrTable` ile bulunur; sorgu IPv4 UDP paketi olarak `1.1.1.1`'e gönderilir, yanıt IPv6'ya çevrilir.
- Kapsam dışı: TCP/53, Discord dışı alan adları, DoH ile şifrelenmiş DNS.
- "Aç" işleminde `DnsFlushResolverCache()` ile Windows DNS çözümleyici önbelleği bir kez temizlenir (kalıcı ayar değişikliği değil).
- Yeni filtre: `FILTER_DNS`; yeni thread: `dns_thread`; yeni kaynak: `src/dns.c/.h`; `bypass.c`'ye IPv4/IPv6 UDP üretimi ve IPv4 UDP adres yeniden yazımı eklendi. Uygulama sürümü 1.1.0.

**Doğrulama:** Birim testleri DNS ad/özet ayrıştırma, akış önbelleği (A/AAAA ayrımı, 10 sn sınırı, 64 kayıt tahliyesi), IPv4/IPv6 UDP üretimi ve checksum'ları kapsar. `FILTER_DNS`, WinDivert 2.2.2 `WinDivertHelperCompileFilter`/`EvalFilter` ile örnek paketlerde doğrulanmıştır. Gerçek sürücü altında DNS yönlendirme ve Discord açılışı, yönetici yetkisi gerektirdiğinden kullanıcı tarafından manuel test edilmelidir.
