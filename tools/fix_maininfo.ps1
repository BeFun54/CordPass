$root = 'C:\Users\Furkan\Desktop\AI\GoodbyeDPI alternatif'
$f = Join-Path $root 'src\main.c'
$c = Get-Content -Encoding utf8 $f
$line = $c[356]
if ($line -notmatch 'DNS, hosts') { Write-Host 'satir bulunamadi'; exit 1 }
$new = "                 L`"DNS, hosts, proxy ve di${char}er sistem ayarlar${char}${char}z de${char}i${char}mez; yaln${char}zca uygulama a${char}${char}ken Discord alan adlar${char}na ait UDP/53 DNS sorgular${char} ge${char}ici olarak 1.1.1.1'e y${char}nlendirilir. A${char} i${char}lemi Discord'u da ba${char}lat${char}r.`","
