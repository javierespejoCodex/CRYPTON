# Rastros en el anfitrión: Windows (2026-12-22)

Medición forense del riesgo R13 (memoria técnica, cap. 11; ADR-0014). Herramienta:
`scripts/rastros-anfitrion.ps1`, ejecutada **sin permisos de administrador** en Windows 11 Pro
10.0.26200 con CRYPTON 1.0.0. El medio es una carpeta del disco interno armada y firmada con
`scripts/package-portable.ps1` (simula una memoria USB).

## Método

1. Se arma un medio nuevo y se anotan las claves del registro (HKCU) que mencionan CRYPTON.
2. Desde el medio se ejecuta una sesión completa con valores de prueba únicos (contenido con un
   marcador, nombre de archivo y credencial aleatorios).
3. Se buscan, fuera del medio, los archivos creados o modificados durante la sesión en
   `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%ProgramData%` y la raíz del perfil:
   * cuya ruta mencione CRYPTON;
   * que contengan el contenido en claro, su nombre, la credencial o la ruta del medio, en
     UTF-8 o UTF-16.
4. Se comparan el registro, los elementos recientes, las Jump Lists y los informes de error.

## Resultados

Sesión: crear almacén, crear identidad, cifrar y firmar, verificar, descifrar, copia de
seguridad, diagnóstico, inspección, verificación del medio y 8 s de la aplicación de escritorio.
Duración: 17 s.

| Comprobación | Resultado |
|---|---|
| Archivos con «crypton» en la ruta, fuera del medio | 0 |
| Archivos fuera del medio con el contenido en claro, su nombre, la credencial o la ruta del medio | 1 |
| Claves nuevas de HKCU que mencionan CRYPTON | 0 |
| Prefetch (C:\Windows\Prefetch\CRYPTON*.pf) | no medible: hace falta ejecutar como administrador |
| BAM (registro de programas ejecutados) que nombra CRYPTON | no medible: hace falta ejecutar como administrador |
| Elementos recientes y Jump Lists que nombran CRYPTON o el archivo | 0 |
| Volcados o informes de error de CRYPTON | 0 |
| Otros archivos del perfil modificados durante la sesión (otros programas; no se listan) | 201 |

## Archivos con datos de la sesión

* `%USERPROFILE%\AppData\Local\D3DSCache\b7ddefe88a45cae6\F4EB2D6C-ED2B-4BDD-AD9D-F913287E6768.dxcache-wal`: contiene la ruta del medio (delata que se ejecutó CRYPTON y desde dónde)

## Análisis

**CRYPTON no deja datos en el anfitrión.** Ni el contenido en claro, ni el nombre del archivo,
ni la credencial aparecen fuera del medio. No hay archivos de CRYPTON, claves de registro,
elementos recientes ni volcados.

**Windows sí registra que se ejecutó CRYPTON y desde dónde:**

| Rastro | Origen | Qué revela | Qué no revela |
|---|---|---|---|
| Caché de sombreadores de Direct3D (`%LOCALAPPDATA%\D3DSCache`) | Windows y el controlador de la GPU, al dibujar la **aplicación de escritorio** (la CLI no usa la GPU) | Que se ejecutó `crypton-desktop.exe` y la ruta del medio | Contenido, nombres de archivo, identidades, credencial |
| MuiCache (`HKCU\…\Shell\MuiCache`) | Windows, al abrir la **aplicación de escritorio** | Ruta completa de `crypton-desktop.exe`, y por tanto la del medio. Añadido después: el script no lo detectaba ([detalle](2026-12-22-rastros-ci.md)) | Contenido, nombres de archivo, identidades, credencial |
| Prefetch (`C:\Windows\Prefetch\CRYPTON*.pf`) | Windows, en cada ejecución de un programa | Previsiblemente: ejecución, número de veces, ruta del programa y de los archivos que abre al arrancar | Contenido y credencial |
| BAM, Amcache | Windows | Previsiblemente: ruta del programa y fecha de la última ejecución | Contenido y credencial |
| Registro de dispositivos USB | Windows, al conectar una memoria | Que se conectó un dispositivo concreto | Lo que contiene |

Prefetch, BAM y Amcache solo se pueden leer como administrador; el script lo indica en lugar de
dar un cero. Por su funcionamiento conocido, se dan por presentes hasta medirlos.

**Ruido.** Durante la sesión, otros programas modificaron 201 archivos del perfil. El script
solo los cuenta, no los lista, para no revelar qué se usa en el equipo; ninguno contenía datos
de la sesión.

## Recomendaciones

* En un equipo que no es de confianza, si importa no dejar constancia de **dónde** se usó
  CRYPTON, usar la **CLI**: no pasa por la GPU y no deja entrada en la caché de sombreadores.
* `crypton host clean-traces`, con la aplicación cerrada, borra las entradas de CRYPTON en D3DSCache y
  MuiCache. Borrar a mano `%LOCALAPPDATA%\D3DSCache` elimina esa entrada (Windows la regenera; solo afecta al
  rendimiento del primer arranque de otros programas). No borra Prefetch, BAM ni Amcache.
* Asumir siempre que el anfitrión registra la ejecución: CRYPTON protege los datos, no oculta
  su uso (memoria técnica, «Limitaciones del anfitrión»).

## Pendiente

* Repetir la medición **como administrador** para medir Prefetch, BAM y Amcache.
* Repetir en **Linux** (historial del intérprete de órdenes, `~/.cache`, cachés de Mesa y
  registros del sistema).
* Medir con una memoria USB real (registro de dispositivos).
