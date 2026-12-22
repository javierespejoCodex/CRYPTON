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
| Registro (HKCU), historial del intérprete, recientes | 0 | 0 | 0 |
| Diario del sistema / volcados | 0 / 0 | 0 / 0 | — / 0 |
| BAM (registro de programas ejecutados) | — | — | **1**: registra CRYPTON |
| Prefetch | — | — | no medible (ver abajo) |

## Conclusiones

* **En ninguna plataforma quedan datos de la sesión** (contenido, nombres de archivo,
  credencial) fuera del medio.
* **Windows confirma dos rastros del sistema:** la caché de sombreadores (D3DSCache), con la
  ruta del medio, al usar la aplicación de escritorio; y **BAM**, que registra la ruta del
  programa y la hora de la última ejecución. BAM se mide por fin como administrador y confirma
  lo que se suponía en la primera medición.
* **Prefetch** no se pudo medir ni siquiera como administrador. El
  «hace falta administrador» de ese informe no es fiable: el script confundía «cero entradas» con
  «sin permiso». Ya está corregido y distingue sin permiso, carpeta inexistente y cero entradas;
  el dato de Windows Server queda pendiente de la siguiente ejecución del CI. En Windows 11 de
  escritorio sigue siendo previsible que se cree una entrada.
* **Linux, CLI:** sin rastros.

## Limitación: aplicación de escritorio en Linux

En los dos ejecutores Linux la aplicación de escritorio **terminó al arrancar** (código 101, un
pánico de Rust) bajo `xvfb`, que no tiene GPU. Su rastro en Linux (caché de Mesa) **no queda
medido**. El cierre sin explicación ya está corregido (commit `cdd1ae0`): sin GPU, la aplicación
explica la causa y propone la CLI, y sale con código 3. Pendiente: medirla en un Linux con
escritorio real.
