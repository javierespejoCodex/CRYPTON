<#
.SYNOPSIS
  Medición forense de rastros en el anfitrión Windows (R13, ADR-0014).

.DESCRIPTION
  Ejecuta una sesión completa de CRYPTON desde un medio portable ya armado y
  busca después, fuera del medio, todo lo que haya podido dejar en el equipo:

  1. Archivos creados o modificados durante la sesión en el perfil del
     usuario (%APPDATA%, %LOCALAPPDATA%, %TEMP%, %USERPROFILE%) y en
     %ProgramData%, cuya ruta mencione CRYPTON.
  2. Archivos de esas carpetas modificados durante la sesión que contengan
     el contenido en claro de prueba, su nombre, la credencial de prueba o la
     ruta del medio (por ejemplo, cachés de sombreadores de la GPU).
  3. Claves y valores del registro (HKCU) que mencionen CRYPTON, antes y después.
  4. Artefactos del sistema que delatan la ejecución de un programa
     (Prefetch, BAM, elementos recientes, Jump Lists, informes de errores).
     Prefetch y BAM solo se pueden leer como administrador: sin permisos,
     el informe lo dice en lugar de dar un cero.

  El resto de cambios del perfil durante la sesión (otros programas abiertos)
  solo se cuenta: no se listan, porque revelarían qué usa el equipo.

  El informe sustituye la ruta del perfil por %USERPROFILE%.

.EXAMPLE
  ./scripts/rastros-anfitrion.ps1 -Medium E:\CRYPTON -Report rastros.md
#>
param(
    [Parameter(Mandatory = $true)][string]$Medium,
    [Parameter(Mandatory = $true)][string]$Report,
    # Segundos que la aplicación de escritorio permanece abierta.
    [int]$DesktopSeconds = 8
)
$ErrorActionPreference = 'Stop'

$Medium = (Resolve-Path $Medium).Path.TrimEnd('\')
$cli = Join-Path $Medium 'bin\windows-x86_64\crypton.exe'
$gui = Join-Path $Medium 'bin\windows-x86_64\crypton-desktop.exe'
if (-not (Test-Path (Join-Path $Medium 'CRYPTON.portable'))) { throw "$Medium no es un medio CRYPTON" }
if (Test-Path (Join-Path $Medium 'keystore\keystore.json')) { throw 'el medio ya tiene almacén: usa uno recién armado' }

# Valores de prueba únicos: se buscan después fuera del medio.
$tag = [guid]::NewGuid().ToString('N').Substring(0, 12)
$marker = "MARCADOR-FORENSE-$tag"
$credential = "credencial-forense-$tag"
$fileName = "informe-forense-$tag.txt"
# Dentro de containers/ (carpeta de datos del medio): la verificación del medio no avisa.
$work = Join-Path $Medium "containers\trabajo-$tag"
New-Item -ItemType Directory -Force $work | Out-Null

$profileRoot = $env:USERPROFILE
$roots = @($env:APPDATA, $env:LOCALAPPDATA, $env:TEMP, $env:ProgramData) |
    Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique

function Get-RegistryHits {
    $out = & reg.exe query HKCU /s /f crypton 2>$null
    # Clave y valor: una clave que ya nombraba CRYPTON (p. ej. MuiCache) puede
    # recibir un valor nuevo, y comparar solo las claves daría un falso cero.
    $key = ''
    @(foreach ($line in $out) {
        if ($line -match '^HKEY_') { $key = $line.Trim(); $key }
        elseif ($line -match '^\s{4}(.+?)\s{4}REG_') { "$key » $($Matches[1])" }
    })
}

function Test-InsideMedium([string]$path) {
    $path.StartsWith($Medium, [StringComparison]::OrdinalIgnoreCase)
}

function Hide-Profile([string]$text) {
    $text.Replace($profileRoot, '%USERPROFILE%')
}

Write-Host 'Estado previo del registro…'
$regBefore = Get-RegistryHits
# Cada lectura devuelve los nombres encontrados o el motivo por el que no se pudo
# medir: una lista vacía es un cero medido, no una falta de permisos.
$needsAdmin = 'no medible: hace falta ejecutar como administrador'
function New-Reading($names, [string]$reason) {
    [pscustomobject]@{ Names = @($names | Where-Object { $_ }); Reason = $reason }
}
function Format-Reading($before, $after) {
    if ($after.Reason) { return $after.Reason }
    $prev = if ($before.Reason) { $before.Reason } else { $before.Names.Count }
    "$($after.Names.Count) (antes: $prev)"
}
function Get-Prefetch {
    $dir = 'C:\Windows\Prefetch'
    if (-not [IO.Directory]::Exists($dir)) { return New-Reading @() 'no medible: la carpeta no existe en este sistema' }
    # Get-ChildItem -Filter calla el acceso denegado y devuelve vacío; .NET no.
    try {
        New-Reading @([IO.Directory]::GetFiles($dir, 'CRYPTON*.pf') | ForEach-Object { [IO.Path]::GetFileName($_) }) ''
    } catch [UnauthorizedAccessException] {
        New-Reading @() $needsAdmin
    } catch {
        New-Reading @() "no medible: $($_.Exception.Message)"
    }
}
function Get-Bam {
    $sid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    try {
        $k = Get-Item "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\$sid" -ErrorAction Stop
        New-Reading @($k.Property | Where-Object { $_ -match '(?i)crypton' }) ''
    } catch [Security.SecurityException], [UnauthorizedAccessException] {
        New-Reading @() $needsAdmin
    } catch [Management.Automation.ItemNotFoundException] {
        New-Reading @() 'no medible: este sistema no tiene registro BAM para el usuario'
    } catch {
        New-Reading @() "no medible: $($_.Exception.Message)"
    }
}
$prefetchBefore = Get-Prefetch
$bamBefore = Get-Bam
$start = (Get-Date).ToUniversalTime().AddSeconds(-2)

# --- Sesión completa desde el medio -----------------------------------------
function Invoke-Crypton([string[]]$cmd) {
    $credential | & $cli @cmd 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "crypton $($cmd -join ' ') terminó con $LASTEXITCODE" }
}

Write-Host 'Sesión desde el medio…'
Set-Content -Path (Join-Path $work $fileName) -Value "$marker contenido confidencial de prueba" -Encoding utf8
Push-Location $work
try {
    Invoke-Crypton @('init', '--credential-stdin')
    Invoke-Crypton @('identity', 'create', '--name', 'Forense', '--credential-stdin')
    Invoke-Crypton @('encrypt', '--to', 'Forense', '--sign-as', 'Forense', '--credential-stdin', $fileName)
    Invoke-Crypton @('verify', '--credential-stdin', "$fileName.crp")
    Invoke-Crypton @('decrypt', '--credential-stdin', '-o', "descifrado-$fileName", "$fileName.crp")
    Invoke-Crypton @('backup', '--credential-stdin', '-o', "copia-$tag.json")
    Invoke-Crypton @('diagnose', '--credential-stdin')
    & $cli inspect "$fileName.crp" | Out-Null
    & $cli medium verify | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'el medio no supera su verificación' }
} finally {
    Pop-Location
}

Write-Host "Aplicación de escritorio ($DesktopSeconds s)…"
$p = Start-Process -FilePath $gui -PassThru
Start-Sleep -Seconds $DesktopSeconds
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
Start-Sleep -Seconds 2
$end = (Get-Date).ToUniversalTime()

# --- Búsqueda de rastros ------------------------------------------------------
Write-Host 'Buscando cambios en el perfil…'
$changed = foreach ($r in $roots) {
    Get-ChildItem -Path $r -Recurse -Force -File -ErrorAction SilentlyContinue |
        Where-Object {
            ($_.LastWriteTimeUtc -ge $start -or $_.CreationTimeUtc -ge $start) -and
            -not (Test-InsideMedium $_.FullName)
        }
}
# Carpetas sueltas del perfil (sin recorrer todo el perfil).
$changed += Get-ChildItem -Path $profileRoot -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTimeUtc -ge $start -or $_.CreationTimeUtc -ge $start }
$changed = @($changed | Sort-Object FullName -Unique)

$byName = @($changed | Where-Object { $_.FullName -match 'crypton' })

Write-Host "Buscando el contenido de prueba en $($changed.Count) archivos modificados…"
$needles = @($marker, $credential, $fileName, $tag, $Medium)
$byContent = @()
foreach ($f in $changed) {
    if ($f.Length -gt 50MB) { continue }
    try {
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
    } catch { continue }
    $texts = @([Text.Encoding]::UTF8.GetString($bytes), [Text.Encoding]::Unicode.GetString($bytes))
    foreach ($n in $needles) {
        if ($texts | Where-Object { $_.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) {
            $byContent += [pscustomobject]@{ Path = $f.FullName; Found = $n }
            break
        }
    }
}

$regAfter = Get-RegistryHits
$regNew = @($regAfter | Where-Object { $regBefore -notcontains $_ })
$prefetchAfter = Get-Prefetch
$bamAfter = Get-Bam
$recent = @(Get-ChildItem (Join-Path $env:APPDATA 'Microsoft\Windows\Recent') -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTimeUtc -ge $start })
$recentHits = @($recent | Where-Object { $_.Name -match ('crypton|forense|' + $tag) })
$wer = @(Get-ChildItem (Join-Path $env:LOCALAPPDATA 'CrashDumps'), (Join-Path $env:ProgramData 'Microsoft\Windows\WER') -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTimeUtc -ge $start -and $_.FullName -match 'crypton' })

# --- Informe ------------------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem
$version = (& $cli --version) -join ' '
$lines = @(
    "# Rastros en el anfitrión: Windows ($((Get-Date).ToString('yyyy-MM-dd')))",
    '',
    "Medición R13 (ADR-0014) con ``scripts/rastros-anfitrion.ps1``. $version desde un medio portable",
    "armado y firmado; sistema: $($os.Caption) $($os.Version).",
    '',
    'Sesión: crear almacén, crear identidad, cifrar y firmar, verificar, descifrar, copia de',
    "seguridad, diagnóstico, inspección, verificación del medio y $DesktopSeconds s de la aplicación de escritorio.",
    "Duración: $([int]($end - $start).TotalSeconds) s.",
    '',
    '| Comprobación | Resultado |',
    '|---|---|',
    "| Archivos con «crypton» en la ruta, fuera del medio | $($byName.Count) |",
    "| Archivos fuera del medio con el contenido en claro, su nombre, la credencial o la ruta del medio | $($byContent.Count) |",
    "| Claves o valores nuevos de HKCU que mencionan CRYPTON | $($regNew.Count) |",
    "| Prefetch (C:\Windows\Prefetch\CRYPTON*.pf) | $(Format-Reading $prefetchBefore $prefetchAfter) |",
    "| BAM (registro de programas ejecutados) que nombra CRYPTON | $(Format-Reading $bamBefore $bamAfter) |",
    "| Elementos recientes y Jump Lists que nombran CRYPTON o el archivo | $($recentHits.Count) |",
    "| Volcados o informes de error de CRYPTON | $($wer.Count) |",
    "| Otros archivos del perfil modificados durante la sesión (otros programas; no se listan) | $($changed.Count - $byName.Count) |",
    ''
)
if ($byName.Count) {
    $lines += '## Archivos con «crypton» en la ruta', ''
    $lines += $byName | ForEach-Object { "* ``$(Hide-Profile $_.FullName)`` ($($_.Length) bytes)" }
    $lines += ''
}
if ($byContent.Count) {
    $lines += '## Archivos con datos de la sesión', ''
    $lines += $byContent | ForEach-Object {
        $what = if ($_.Found -eq $credential) { 'la credencial' }
            elseif ($_.Found -eq $marker) { 'el contenido en claro' }
            elseif ($_.Found -eq $Medium) { 'la ruta del medio (delata que se ejecutó CRYPTON y desde dónde)' }
            else { 'el nombre del archivo' }
        "* ``$(Hide-Profile $_.Path)``: contiene $what"
    }
    $lines += ''
}
if ($regNew.Count) {
    $lines += '## Registro', ''
    $lines += $regNew | ForEach-Object { "* ``$(Hide-Profile $_)``" }
    $lines += ''
}
if ($prefetchAfter.Names.Count) {
    $lines += '## Prefetch', ''
    $lines += $prefetchAfter.Names | ForEach-Object { "* ``$_``" }
    $lines += ''
}
$lines | Set-Content -Path $Report -Encoding utf8
Write-Host "Informe: $Report"

# El directorio de trabajo vive en el medio: se borra con él.
