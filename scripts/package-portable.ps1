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
$env:CRYPTON_RELEASE_PUBKEY = $pub
# Que las rutas de este equipo (con el nombre de usuario) no queden en los programas.
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
$target = (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).target_directory
# Además: Control Flow Guard y la biblioteca de C dentro (sin VCRUNTIME140.dll).
$env:CARGO_ENCODED_RUSTFLAGS = @(
    '-Ccontrol-flow-guard',
    '-Ctarget-feature=+crt-static',
    "--remap-path-prefix=$cargoHome=/cargo",
    "--remap-path-prefix=$target=/target",
    "--remap-path-prefix=$($target.Replace('\', '/'))=/target",
    "--remap-path-prefix=$PWD=/crypton"
) -join [char]0x1f
try {
    cargo build --release --locked -p crypton-cli -p crypton-desktop
    if ($LASTEXITCODE -ne 0) { throw 'la compilación falló' }
} finally {
    Remove-Item Env:CRYPTON_RELEASE_PUBKEY, Env:CARGO_ENCODED_RUSTFLAGS
}

# La carpeta de compilación puede no ser `target/` (target-dir de Cargo).
$bin = Join-Path (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).target_directory 'release'
python scripts/comprobar-binarios.py "$bin\crypton.exe" "$bin\crypton-desktop.exe"
if ($LASTEXITCODE -ne 0) { throw 'los programas no superan la revisión: no se empaquetan' }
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
cargo @pkgArgs
if ($LASTEXITCODE -ne 0) { throw 'el empaquetado falló' }

& (Join-Path $Out 'bin/windows-x86_64/crypton.exe') medium verify
if ($LASTEXITCODE -ne 0) { throw 'el medio armado no supera su propia verificación' }
