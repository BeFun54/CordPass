param(
    [switch]$NoTests
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'src'
$build = Join-Path $root 'build'
$dist = Join-Path $root 'dist'
$wd = Join-Path $root 'third_party\windivert'
$wdInc = Join-Path $wd 'include'

New-Item -ItemType Directory -Force -Path $build, $dist | Out-Null

$gccCmd = Get-Command gcc -ErrorAction SilentlyContinue
$windresCmd = Get-Command windres -ErrorAction SilentlyContinue
if (-not $gccCmd -or -not $windresCmd) {
    throw 'gcc ve windres (MinGW-w64) PATH icinde bulunamadi.'
}
$gcc = $gccCmd.Source
$windres = $windresCmd.Source

$sources = @(
    'main.c', 'engine.c', 'bypass.c', 'dns.c', 'tls.c', 'ttl.c', 'fake_payloads.c'
) | ForEach-Object { Join-Path $src $_ }

# 1) Kaynaklar (ikon + manifest + surum bilgisi)
$resObj = Join-Path $build 'resource.o'
Push-Location $src
try {
    & $windres resource.rc -O coff -o $resObj
    if ($LASTEXITCODE -ne 0) { throw 'windres basarisiz oldu.' }
} finally {
    Pop-Location
}

# 2) Uygulama (Windows alt sistemi, Unicode giris noktasi)
$exe = Join-Path $dist 'SadeceDiscord.exe'
& $gcc -std=gnu11 -O2 -Wall -Wextra -municode -mwindows -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 `
    -I $src -I $wdInc @sources $resObj -o $exe `
    -luser32 -lshell32 -lgdi32 -ladvapi32 -liphlpapi
if ($LASTEXITCODE -ne 0) { throw 'gcc basarisiz oldu.' }

# 3) WinDivert dosyalari (resmi 2.2.2 surumu) ve lisans/atıf dosyaları
foreach ($f in 'WinDivert.dll', 'WinDivert64.sys') {
    $srcFile = Join-Path $wd $f
    $dstFile = Join-Path $dist $f
    try {
        Copy-Item $srcFile $dstFile -Force -ErrorAction Stop
    } catch {
        # Surucu su anda yuklu ise WinDivert64.sys kilitli olabilir; mevcut kopya ayniysa devam et.
        if ((Test-Path $dstFile) -and
            ((Get-FileHash $srcFile -Algorithm SHA256).Hash -eq (Get-FileHash $dstFile -Algorithm SHA256).Hash)) {
            Write-Host "$f zaten ayni (kullanimda oldugu icin kopyalama atlandi)."
        } else {
            throw
        }
    }
}
Copy-Item (Join-Path $root 'NOTICE.md') (Join-Path $dist 'NOTICE.md') -Force
Copy-Item (Join-Path $root 'README.md') (Join-Path $dist 'README.md') -Force
Copy-Item (Join-Path $root 'LICENSE') (Join-Path $dist 'LICENSE') -Force
$licDir = Join-Path $dist 'licenses'
New-Item -ItemType Directory -Force -Path $licDir | Out-Null
Copy-Item (Join-Path $wd 'LICENSE') (Join-Path $licDir 'WinDivert-LICENSE.txt') -Force
Copy-Item (Join-Path $root 'third_party\goodbyedpi\LICENSE') (Join-Path $licDir 'GoodbyeDPI-LICENSE.txt') -Force
Copy-Item (Join-Path $root 'third_party\discord-bypass-turkey\LICENSE') (Join-Path $licDir 'discord-bypass-turkey-LICENSE.txt') -Force

Write-Host "Uygulama derlendi: $exe"

# 4) Birim testleri (Windows API'sine ihtiyac yok)
if (-not $NoTests) {
    $testsExe = Join-Path $build 'tests.exe'
    & $gcc -std=gnu11 -O2 -Wall -Wextra -I $src `
        (Join-Path $root 'tests\test_main.c') `
        (Join-Path $src 'tls.c') (Join-Path $src 'ttl.c') `
        (Join-Path $src 'bypass.c') (Join-Path $src 'dns.c') (Join-Path $src 'fake_payloads.c') `
        -o $testsExe
    if ($LASTEXITCODE -ne 0) { throw 'Testler derlenemedi.' }
    & $testsExe
    if ($LASTEXITCODE -ne 0) { throw 'Birim testleri basarisiz oldu.' }
}

Write-Host "Tamam. Cikti klasoru: $dist"
