<#
.SYNOPSIS
  Firma ejecutables de Windows con Authenticode (signtool) y sello de tiempo.

.DESCRIPTION
  El certificado no está en el repositorio. Se toma de variables de entorno:
    SIGN_PFX       certificado .pfx en Base64
    SIGN_PASSWORD  contraseña del .pfx
  En el CI vienen de los secretos CRYPTON_SIGN_PFX y CRYPTON_SIGN_PASSWORD; sin
  ellos, el CI no firma (ver docs/revision/firma-de-codigo.md).

.EXAMPLE
  ./scripts/sign-windows.ps1 target/release/crypton.exe, target/release/crypton-desktop.exe
#>
param(
    [Parameter(Mandatory)] [string[]] $Files,
    [string] $TimestampUrl = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'

if (-not $env:SIGN_PFX) { throw 'falta SIGN_PFX (certificado en Base64)' }

$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { throw 'no se encuentra signtool.exe (Windows SDK)' }

$pfx = Join-Path ([System.IO.Path]::GetTempPath()) ("firma-" + [guid]::NewGuid().ToString('N') + '.pfx')
try {
    [System.IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:SIGN_PFX))
    foreach ($f in $Files) {
        & $signtool.FullName sign /fd SHA256 /td SHA256 /tr $TimestampUrl /f $pfx /p $env:SIGN_PASSWORD $f
        if ($LASTEXITCODE -ne 0) { throw "no se pudo firmar $f" }
        & $signtool.FullName verify /pa $f
        if ($LASTEXITCODE -ne 0) { throw "la firma de $f no se verifica" }
    }
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $pfx
}
