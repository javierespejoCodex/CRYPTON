<#
.SYNOPSIS
  Arma y firma un medio CRYPTON Portable para Windows x86-64 (etapa 2, ADR-0014).

.DESCRIPTION
  1. Lee la clave pública de la clave de publicación.
  2. Compila crypton y crypton-desktop en modo release con esa clave
     incluida (CRYPTON_RELEASE_PUBKEY): los binarios solo aceptarán software
     firmado por ella.
  3. Arma el medio (bin/windows-x86_64/, docs/) y firma su manifiesto.

  Para un medio con varias plataformas, compila en cada una y pasa los
  binarios a `crypton-release package --bin <plataforma>=<ruta>`.

.EXAMPLE
  ./scripts/package-portable.ps1 -Key D:\offline\release.key -Out dist\CRYPTON
#>
param(
    [Parameter(Mandatory = $true)][string]$Key,
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$MinVersion
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)

$pub = (cargo run -q --release -p crypton-release -- pubkey $Key | Select-Object -First 1).Trim()
if ($pub -notmatch '^[0-9a-f]{64}$') { throw "clave pública no válida: $pub" }
$bin = Join-Path ([System.IO.Path]::GetTempPath()) "crypton-$([guid]::NewGuid().ToString('N'))"
& "$PSScriptRoot/compilar-windows.ps1" -PublicKey $pub -Out $bin
$pkgArgs = @(
    'run', '-q', '--release', '-p', 'crypton-release', '--', 'package',
    '--out', $Out, '--key', $Key,
    '--bin', "windows-x86_64=$bin\crypton.exe",
    '--bin', "windows-x86_64=$bin\crypton-desktop.exe",
    '--doc', 'docs/user-guide',
    '--doc', 'LICENSE',
    '--doc', 'AVISOS-DE-TERCEROS.txt'
)
if ($MinVersion) { $pkgArgs += @('--min-version', $MinVersion) }
try {
    cargo @pkgArgs
    if ($LASTEXITCODE -ne 0) { throw 'el empaquetado falló' }
} finally {
    Remove-Item $bin -Recurse -Force
}

& (Join-Path $Out 'bin/windows-x86_64/crypton.exe') medium verify
if ($LASTEXITCODE -ne 0) { throw 'el medio armado no supera su propia verificación' }
