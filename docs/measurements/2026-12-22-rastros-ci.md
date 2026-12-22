# Rastros en el anfitrión: medición en el CI (2026-12-22)

Repetición de la medición R13 ([Windows, equipo real](2026-12-22-rastros-windows.md)) en los
ejecutores de GitHub, ejecución [50938023184](https://github.com/javierespejoCodex/crypton/actions/runs/50938023184): `scripts/rastros-anfitrion.sh` en Linux y
`scripts/rastros-anfitrion.ps1` en Windows **como administrador**. Misma sesión: crear almacén,
crear identidad, cifrar y firmar, verificar, descifrar, copia, diagnóstico, inspección y
verificación del medio, y 8 s de la aplicación de escritorio.

## Resultados

| Comprobación | Linux x86-64 (Ubuntu 26.04) | Linux ARM64 (Ubuntu 24.04) | Windows Server 2025 (admin) |
|---|---|---|---|
| Archivos con «crypton» en la ruta, fuera del medio | 0 | 0 | 0 |
| Contenido en claro, nombre de archivo o credencial fuera del medio | 0 | 0 | 0 |
| Ruta del medio fuera del medio | 0 | 0 | 1 (caché D3DSCache) |
| Historial del intérprete, recientes | 0 | 0 | 0 |
| Registro (HKCU) | — | — | **1**: MuiCache (ver abajo) |
| Diario del sistema / volcados | 0 / 0 | 0 / 0 | — / 0 |
| BAM (registro de programas ejecutados) | — | — | **1**: registra CRYPTON |
| Prefetch | — | — | 0 (ver abajo) |

## Conclusiones

* **En ninguna plataforma quedan datos de la sesión** (contenido, nombres de archivo,
  credencial) fuera del medio.
* **Windows confirma tres rastros del sistema:** la caché de sombreadores (D3DSCache), con la
  ruta del medio, al usar la aplicación de escritorio; y **BAM**, que registra la ruta del
  programa y la hora de la última ejecución. BAM se mide por fin como administrador y confirma
  lo que se suponía en la primera medición. El tercero es **MuiCache** (`HKCU\…\Shell\MuiCache`),
  donde Windows guarda la **ruta completa** de `crypton-desktop.exe` al abrir la aplicación de
  escritorio. Aparece en las ejecuciones de los commits `01ed3ba` y `3893f89`, y se comprobó
  leyendo el registro de un Windows 11 real. En ese equipo el script daba 0 porque solo comparaba
  claves, y la clave ya nombraba CRYPTON de antes; ya compara también los valores.
  `crypton host clean-traces` borra las entradas de D3DSCache y MuiCache; BAM no se puede borrar.
* **Prefetch: 0 entradas** en Windows Server 2025, medido como administrador en la ejecución
  [51073397254](https://github.com/javierespejoCodex/crypton/actions/runs/51073397254). El primer
  informe decía «hace falta administrador» por un error del script, ya corregido. No se ha
  comprobado por qué no hay entrada, y no es extrapolable a Windows 11 de escritorio, donde
  Prefetch está activo y sigue siendo previsible que se cree una.
* **Linux, CLI:** sin rastros.

## Limitación: aplicación de escritorio en Linux

En los dos ejecutores Linux la aplicación de escritorio **terminó al arrancar** (código 101, un
pánico de Rust) bajo `xvfb`, que no tiene GPU. Su rastro en Linux (caché de Mesa) **no queda
medido**. El cierre sin explicación ya está corregido (commit `cdd1ae0`): sin GPU, la aplicación
explica la causa y propone la CLI, y sale con código 3. Pendiente: medirla en un Linux con
escritorio real.
