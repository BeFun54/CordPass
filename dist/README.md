# SadeceDiscord

Windows 10/11 x64 için, **yalnızca Discord trafiğine** DPI atlatma uygulayan sistem tepsisi uygulaması. GoodbyeDPI'nin WinDivert tabanlı paket müdahalesini Discord'a özel bir kapsamla, tek tıkla kullanılan bir arayüzle sunar.

- SadeceDiscord sistem DNS, hosts, proxy, güvenlik duvarı, hizmet veya başlangıç ayarı yazmaz/değiştirmez; kalıcı yapılandırma bırakmaz (WinDivert sürücüsünün talep üzerine yüklenmesiyle ilgili ayrıntılar aşağıdadır).
- **Sürüm 1.1.0'dan itibaren:** Uygulama açıkken, sistem DNS ayarına dokunmadan yalnızca **Discord alan adlarına ait DNS sorgularını** WinDivert ile geçici olarak 1.1.1.1'e yönlendirir. Ayrıntı için [DNS yönlendirme](#dns-yönlendirme-neden-gerekli).
- Yalnızca uygulama açıkken WinDivert filtresi çalışır; "Kapat" veya "Çıkış" ile filtre kalkar.
- Yönetici izni ister (UAC `requireAdministrator`). Discord'u normal kullanıcı yetkisiyle başlatmaya çalışır.
- Windows açılışında **otomatik başlamaz**; Discord'un açıldığını algılayıp kendiliğinden devreye girmez. Önce siz çalıştırırsınız.

## Kısa cevap: uygulama ne zaman açık olur?

- **Siz çalıştırana kadar kapalıdır.** Kurulum/otomatik başlangıç yoktur; `SadeceDiscord.exe` dosyasını kendiniz açarsınız.
- EXE'yi açınca bir **kontrol penceresi** gelir. Bu pencere açılırken filtre henüz çalışmaz; durum "Kapalı" görünür.
- **Aç — Discord'u Başlat**'a bastığınızda filtre çalışmaya başlar ve Discord `explorer.exe` üzerinden normal yetkiyle başlatılır. Filtre siz "Kapat" demeden veya uygulamayı "Çıkış" ile kapatmadan çalışmaya devam eder.
- Pencereyi X ile kapatsanız ya da "Tepsiye Gizle"ye basarsanız uygulama kapanmaz; sistem tepsisinde çalışmaya devam eder. Tamamen kapatmak için **Çıkış**'ı kullanın.
- Discord'u kendiniz açsanız bile filtre, siz uygulamada "Aç" demedikçe çalışmaz.

## Kullanım

1. Discord'un resmî masaüstü uygulaması kurulu olmalıdır (varsayılan `%LocalAppData%\Discord` konumu).
2. `C:\Users\Furkan\Desktop\AI\GoodbyeDPI alternatif\dist\SadeceDiscord.exe` dosyasını çalıştırın ve UAC istemini onaylayın. (Başlat menüsünde kısayolu yoktur; uygulama taşınabilir EXE olarak `dist` klasöründedir.)
3. Açılan kontrol penceresinde **Aç — Discord'u Başlat**'a tıklayın.
   - Filtre başlar ve Discord `explorer.exe` üzerinden normal yetkiyle başlatılır.
   - Discord otomatik bulunamazsa filtre yine çalışır; Discord'u elle açabilirsiniz.
4. Filtreyi durdurmak için penceredeki **Kapat — Filtreyi Durdur**'a basın (veya tepsi simgesine sol tıklayın).
5. Pencereyi kapatmak için **X**'i veya **Tepsiye Gizle**'yi kullanın; uygulama tepside çalışmaya devam eder. Tepsi simgesine **sol tık** filtreyi açar/kapatır, **çift tık** pencereyi geri getirir; sağ tık menüsünde **Pencereyi Göster**, profiller ve **Çıkış** bulunur.
6. Tamamen çıkmak için penceredeki **Çıkış**'ı veya tepsi menüsündeki **Çıkış**'ı seçin.

Sağ tık menüsündeki veya kontrol penceresindeki **Profil** seçicisinden iki profilden biri seçilebilir:

| Profil | Yöntem | Ne zaman? |
|---|---|---|
| **Varsayılan (Önerilen)** | Yanlış sıra numaralı sahte TLS ClientHello + reverse-frag; ses için 4 sahte UDP kopyası | İlk deneme. GoodbyeDPI `-6` eşdeğeri. |
| **Agresif** | Varsayılan + sahte pakette bozuk TCP checksum; ses için 8 sahte UDP kopyası | Varsayılan profil bazı ISS'lerde yetmezse. GoodbyeDPI `-8` eşdeğeri. |

Profil değiştirmek için önce "Kapat" demeniz gerekmez; filtre açıkken seçerseniz motor otomatik yeniden başlar.

## DNS yönlendirme (neden gerekli?)

Türkiye'deki bazı ISS'ler Discord alan adlarını DNS seviyesinde zehirliyor: `discord.com` ve `updates.discord.com` gibi adlar gerçek Cloudflare adresleri (`162.159.x.x`) yerine ISS'nin engel sunucusuna (ör. `195.175.254.2`) çözümleniyor. Bu durumda Discord'un güncelleyicisi `updates.discord.com` adresine ulaşamıyor; uygulama **"Checking for updates"** ekranında takılıyor veya "Starting" aşamasına geçemiyor. Yalnızca TLS/SNI atlatması bunu çözmez, çünkü bağlantı yanlış IP adresine gidiyor.

Sürüm 1.1.0 bu sorunu **sistem DNS ayarlarını değiştirmeden** çözer:

- Filtre açıkken yalnızca **giden UDP/53** DNS sorguları WinDivert ile yakalanır. Soru adı Discord alan adlarından biri veya alt alanıysa (ör. `updates.discord.com`, `gateway.discord.gg`, `cdn.discordapp.com`) sorgu `1.1.1.1:53`'e yönlendirilir.
- `1.1.1.1`'den gelen yanıt, istemciye **sorguladığı DNS sunucusundan (ör. `192.168.1.1`) gelmiş gibi** geri verilir. Windows ve Discord tarafında hiçbir yapılandırma değişikliği gerekmez.
- IPv6 DNS sorguları da (ör. `fe80::1`) geçici olarak IPv4 sorgusuna çevrilip aynı yolla yanıtlanır.
- Discord dışındaki alan adlarının DNS sorgularına dokunulmaz. DNS, hosts dosyası, proxy, güvenlik duvarı veya başka bir sistem ayarı değiştirilmez.
- "Kapat" veya "Çıkış" yapınca yönlendirme biter; sorgular yine sisteminizin DNS sunucusuna gider.
- "Aç" işleminde, daha önce önbelleğe alınmış zehirli Discord yanıtları kullanılmasın diye Windows DNS çözümleyici önbelleği bir kez temizlenir (`DnsFlushResolverCache`). Bu da kalıcı bir ayar değişikliği değildir.

**Nasıl doğrulanır?** Filtre açıkken yeni bir PowerShell penceresinde:

```powershell
Resolve-DnsName updates.discord.com -Type A -DnsOnly | Select-Object Name,IPAddress
```

Sonuç `162.159.x.x` (Cloudflare) olmalıdır. Hâlâ `195.175.254.2` görünüyorsa `ipconfig /flushdns` çalıştırıp tekrar deneyin; yine olmuyorsa DNS yönlendirme çalışmıyor demektir (ağ `1.1.1.1:53`'e izin vermiyor olabilir).

## Neler etkilenir, neler etkilenmez?

**Etkilenen trafik (yalnızca giden):**

- TCP 443, 80, 2053, 2083, 2087, 2096, 8443 portlarına giden, veri taşıyan ve yükü 1600 baytı aşmayan paketler. Yalnızca TLS ClientHello içindeki SNI, Discord alan adlarından biri veya alt alan adıysa (ör. `discord.com`, `gateway.discord.gg`, `cdn.discordapp.com`) müdahale edilir. Diğer tüm paketler olduğu gibi geri gönderilir.
- Discord ses/RTC portlarındaki (UDP 19294–19344 ve 50000–50100) giden paketler. Yalnızca akışın ilk paketi STUN ise veya aynı 5'li daha önce STUN olarak görüldüyse sahte UDP kopyaları eklenir; orijinal paket her zaman korunur.
- Yalnızca Discord alan adlarına ait giden UDP/53 DNS sorguları ve bunların `1.1.1.1`'den dönen yanıtları: sorgu `1.1.1.1`'e yönlendirilir, yanıt özgün DNS sunucusundan gelmiş gibi geri yazılır (bkz. yukarıdaki bölüm).

**Müdahale edilmeyenler:**

- Diğer uygulamaların ve sitelerin trafiği (tarayıcılar dahil); Discord dışı alan adlarının DNS sorguları.
- TCP/53 DNS trafiği, ICMP, QUIC/HTTP3 (UDP 443), diğer UDP portları.
- Gelen (inbound) TCP/UDP ses paketlerinin kendisi: TTL öğrenmek için yalnızca kopyaları izlenir (WinDivert SNIFF modu). Tek istisna, `1.1.1.1`'den gelen DNS yanıtlarının kaynak adresinin özgün DNS sunucusu olarak geri yazılmasıdır.

**Sınırlar:**

- v1'de QUIC (UDP 443) için ayrı bir işlem yoktur. Discord masaüstü uygulaması HTTP için TCP kullanır; tarayıcıda QUIC engellenirse tarayıcı zaten TCP'ye düşer.
- DNS yönlendirme yalnızca UDP/53'ü kapsar; TCP/53 (nadir, büyük yanıtlar) yönlendirilmez. Sistemde DNS-over-HTTPS (DoH) zorunlu kılınmışsa düz DNS trafiği hiç oluşmayacağı için bu katman devreye girmez. `1.1.1.1:53`'e UDP erişimi engelli bir ağda da DNS yönlendirme çalışmaz.
- IPv6 uzantı başlıkları ayrıştırılmaz (temel IPv6 başlığı desteklenir); bu tür paketler olduğu gibi geri gönderilir.
- DPI davranışı ISS'ye göre değişir. Bu araç her ISS'de çalışacağını garanti etmez; gerçek engel testi Türkiye'deki bir bağlantıda manuel yapılmalıdır.
- WinDivert imzalı çekirdek sürücüsü bazı antivirüslerde (özellikle Kaspersky) yanlış pozitif uyarısı üretebilir. EXE imzasız olduğu için SmartScreen uyarısı çıkabilir.
- Yönetici izni zorunludur. Uygulama, sistem ayarlarını kalıcı olarak değiştirmediği için Windows açılışında otomatik başlamaz.

## Derleme

Gereksinimler: MinGW-w64 (gcc + windres, x86_64), PowerShell 5+. Depo içinde WinDivert 2.2.2 ikilileri hazır bulunur.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\build.ps1
```

Çıktılar:

- `dist\SadeceDiscord.exe` — uygulama (ikon, sürüm bilgisi ve UAC manifesti gömülü)
- `dist\WinDivert.dll`, `dist\WinDivert64.sys` — çalışma zamanı için EXE ile aynı klasörde olmalı
- `dist\licenses\` — üçüncü taraf lisans metinleri
- `dist\NOTICE.md`, `dist\LICENSE`

`tools\build.ps1 -NoTests` testleri atlayarak yalnızca uygulamayı derler. Uygulamayı taşırken `dist` klasörünün tamamını birlikte taşıyın.

### Birim testleri

```powershell
.\build\tests.exe
```

Testler Windows API'si gerektirmez; TLS SNI ayrıştırma, Discord alan adı eşleştirme, STUN tespiti, IPv4/IPv6 ve TCP/UDP checksum, sahte paket + reverse-frag üretimi, UDP sahte yükü ve akış önbelleği, DNS soru adı/özeti ayrıştırma ve akış önbelleği, IPv4/IPv6 UDP paket üretimi/adres yeniden yazımı ile auto-TTL formülünü kapsar.

## Nasıl çalışır?

```
SadeceDiscord.exe (tek süreç, yönetici)
├─ Kontrol penceresi + tepsi (src/main.c)  Win32 pencere, Shell_NotifyIcon, menü, balonlar, tek örnek kilidi
├─ Motor (src/engine.c)           WinDivert.dll'i çalışma anında yükler (LoadLibrary/GetProcAddress)
│  ├─ TCP-out thread              filtre: outbound tcp, ilgili portlar, 0 < payload ≤ 1600
│  ├─ UDP-out thread              filtre: outbound udp, ses portları
│  ├─ TTL-sniff thread            filtre: inbound SYN-ACK + ses UDP (WINDIVERT_FLAG_SNIFF)
│  └─ DNS-yönlendirme thread      filtre: outbound udp/53 + 1.1.1.1:53 yanıtları (Discord alan adları)
├─ Bypass (src/bypass.c)          sahte paket, reverse-frag, checksum, UDP kopyaları, IPv4/IPv6 UDP üretimi
├─ DNS (src/dns.c)                soru adı/özeti ayrıştırma, sorgu-yanıt eşleştirme (10 sn)
├─ TTL izleyici (src/ttl.c)       5'li başına uzak TTL kaydı + auto-TTL (1-4-10)
└─ Ayrıştırıcı (src/tls.c)        TLS ClientHello SNI, STUN, Discord alan adı eşleştirmesi
```

TCP için: Discord SNI'i görülen ClientHello'ya, gerçek başlıkları taşıyan sahte bir ClientHello (`www.w3.org`, GoodbyeDPI'nin test edilmiş yükü) eklenir; sahte pakette `Seq -= 10000`, `Ack -= 66000` (Agresif'te ayrıca checksum 1 azaltılır). Ardından gerçek yük iki parçaya ayrılıp **önce kuyruk** (ilk 2 bayt çıkarılmış, `Seq += 2`), **sonra baş** (ilk 2 bayt, orijinal `Seq`) gönderilir; orijinal paket gönderilmez.

UDP ses için: STUN ile başlayan akışlarda, düşük TTL'li sahte yük (`ACTIVE_DISCORD_UDP.bin`, 1200 bayt) profildeki sayıda kopyalanır, en son orijinal paket gönderilir. Sahte TTL, gelen paketlerden öğrenilen uzak TTL'den GoodbyeDPI formülüyle hesaplanır; kayıt yoksa 5 kullanılır.

DNS için: Discord alan adı sorgusu `1.1.1.1:53`'e yönlendirilir; yanıtın kaynak adresi özgün DNS sunucusu olarak geri yazılır. IPv6 DNS sorgusu için geçici bir IPv4 sorgusu üretilir, yanıt IPv6 paketine çevrilir. Eşleştirme istemci adresi, kaynak port, transaction ID ve soru özetiyle yapılır; kayıtlar 10 saniye sonra düşer.

## Değiştirilen sistem durumu

- Uygulama kalıcı hiçbir ayar yazmaz: DNS, hosts, proxy, güvenlik duvarı kuralı, Windows hizmeti, zamanlanmış görev veya başlangıç kaydı oluşturmaz/değiştirmez.
- Uygulama çalışırken WinDivert çekirdek sürücüsü yüklenir ve dört paket filtresi etkin olur (TCP, UDP ses, TTL izleme, DNS yönlendirme). "Kapat" filtreleri ve sürücü tutamacını kaldırır; "Çıkış" uygulamayı sonlandırır.
- DNS ayarları çalışma sırasında da değiştirilmez; yalnızca yukarıda anlatılan DNS yönlendirme filtresi geçici olarak etkin olur. "Aç" işleminde Windows DNS çözümleyici önbelleği bir kez temizlenir. Uygulama kapanınca DNS trafiği normal akışına döner.
- WinDivert kütüphanesi ilk "Aç" işleminde kendi sürücüsünü talep üzerine kurar/yükler. Bu, WinDivert'in standart davranışıdır; sürücü kaydı uygulama kapandıktan sonra Windows yeniden başlatılana kadar sistemde kalabilir. WinDivert'e ait bu kaydı hemen kaldırmak isterseniz yönetici komut isteminde `sc stop WinDivert` ve ardından `sc delete WinDivert` komutlarını çalıştırabilirsiniz (uygulama bunu otomatik yapmaz).

## Kaldırma

1. Uygulamayı menüden **Çıkış** ile kapatın.
2. `dist` klasörünü silin. Uygulamanın kayıt defterinde, DNS'te veya başka bir sistem konumunda temizlenecek kendi kalıcı ayarı yoktur.
3. İsteğe bağlı olarak WinDivert sürücü kaydını hemen kaldırmak için yönetici komut isteminde `sc stop WinDivert` ve `sc delete WinDivert` komutlarını çalıştırın (aksi halde WinDivert kaydı yeniden başlatmada temizlenir).

## Sorun giderme

- **"WinDivert.dll yüklenemedi"**: EXE ile `WinDivert.dll` aynı klasörde olmalıdır; `dist` klasörünü bütün olarak kopyalayın.
- **"WinDivert açılamadı ..."**: UAC istemini onayladığınızdan emin olun. Antivirüs WinDivert sürücüsünü engelliyorsa istisna tanımlamanız gerekebilir.
- **Discord açılmıyor**: Discord'u elle başlatın; filtre yine de çalışır. Kurulum varsayılan dışı bir konumdaysa otomatik başlatma bulamaz.
- **Discord "Checking for updates" veya "Starting" ekranında kalıyor**: Sürüm 1.1.0'da olduğunuzdan emin olun (EXE Özellikler → Ayrıntılar → Ürün sürümü `1.1.0.0`). Bu sürüm, `updates.discord.com` için zehirli DNS yanıtlarını geçici olarak `1.1.1.1` üzerinden düzeltir. Filtre açıkken `Resolve-DnsName updates.discord.com -Type A -DnsOnly` sonucunun `162.159.x.x` olduğunu kontrol edin; değilse `ipconfig /flushdns` çalıştırıp tekrar deneyin. Hâlâ olmuyorsa Agresif profili deneyin ve Discord'u tamamen kapatıp yeniden açın.
- **Ses bağlanmıyor**: Agresif profili deneyin. Bazı ağlarda ses için ek yönlendirici (TURN) engelleri ayrıca etkili olabilir.
- **Uygulamayı/penceresini bulamıyorum**: Başlat menüsünde kısayol yoktur; `dist\SadeceDiscord.exe` dosyasını açın. Pencereyi kapattıysanız tepsi simgesine çift tıklayın veya sağ tık → **Pencereyi Göster**'i seçin. Tepsi simgesi gizli simgeler (`^`) altında olabilir.
- **Uygulama Discord açılınca kendiliğinden başlamıyor**: Bu tasarım gereğidir; önce `SadeceDiscord.exe` çalıştırılıp "Aç" denmelidir. Windows açılışında otomatik başlatma yoktur.
- **UAC penceresi gelmiyor / hiçbir şey olmuyor**: EXE'yi `dist` klasörünün içinden çalıştırdığınızdan emin olun; `WinDivert.dll` ve `WinDivert64.sys` aynı klasörde olmalıdır. SmartScreen "Daha fazla bilgi → Yine de çalıştır" isteyebilir.
- **İkinci kez çalıştırınca yeni pencere açılmıyor**: Bu normaldir; mevcut pencere öne getirilir (tek örnek kilidi).

## Lisans ve atıflar

SadeceDiscord kodu MIT lisanslıdır (`LICENSE`). WinDivert (LGPLv3/GPLv2), GoodbyeDPI (Apache-2.0) ve zapret / zapret-discord-youtube topluluğunun sahte UDP yüküne ilişkin atıflar ile üçüncü taraf lisans metinleri `NOTICE.md`, `third_party/` ve `dist/licenses/` altındadır.
