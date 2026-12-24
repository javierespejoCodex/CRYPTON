<#
.SYNOPSIS
  Compila los programas de Windows para publicarlos, sin la clave privada.

.DESCRIPTION
  Deja en -Out los dos programas y la herramienta de firma (crypton-release.exe),
  y sus huellas. Las rutas de este equipo, que incluyen el nombre de usuario, no
  quedan dentro. Si los programas no superan scripts/comprobar-binarios.py, no
  los entrega.

.EXAMPLE
  ./scripts/compilar-windows.ps1 -PublicKey <64 cifras hexadecimales> -Out ..\windows
#>
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-f]{64}$')][string]$PublicKey,
    [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    $env:CRYPTON_RELEASE_PUBKEY = $PublicKey
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
    # La carpeta de compilación puede no ser `target/` (target-dir de Cargo).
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
    cargo build --release --locked -p crypton-cli -p crypton-desktop -p crypton-release
    if ($LASTEXITCODE -ne 0) { throw 'la compilación falló' }
    $programs = 'crypton.exe', 'crypton-desktop.exe' | ForEach-Object { Join-Path $target "release\$_" }
    python scripts/comprobar-binarios.py @programs
    if ($LASTEXITCODE -ne 0) { throw 'los programas no superan la revisión: no se entregan' }
    $null = New-Item -ItemType Directory -Force $Out
    Copy-Item ($programs + (Join-Path $target 'release\crypton-release.exe')) $Out -Force
    Get-ChildItem $Out -Filter *.exe | ForEach-Object {
        "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)"
    } | Tee-Object (Join-Path $Out 'SHA256SUMS.txt')
} finally {
    Remove-Item Env:CRYPTON_RELEASE_PUBKEY, Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
    Pop-Location
}
