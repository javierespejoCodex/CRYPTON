# Calidad de las pruebas: cobertura, errores introducidos y fuzzing (2026-12-23)

Trabajo pendiente de [ADR-0010](../adr/0010-pruebas-y-fuzzing.md). Medido entre el 23 y el 24 de diciembre de 2026.

## Resultado

| | Antes | Después |
|---|---|---|
| Errores introducidos a propósito que detectan las pruebas | 1101 de 1394 (79 %) | **1378 de 1394 (98,9 %)** |
| Líneas ejecutadas por las pruebas, todo el proyecto | 84,2 % | **85,8 %** |
| Líneas ejecutadas, solo `crates/` | — | **95,6 %** |
| *Fuzzing* | 5 min por objetivo | **1 h por objetivo: 84,8 millones de ejecuciones, sin fallos de CRYPTON** |

Se ha encontrado y corregido **un fallo de CRYPTON** (abajo). Lo demás eran comprobaciones que faltaban en las pruebas.

## Fallo encontrado

En Windows, si una ventana de CRYPTON leía el almacén en el instante en que otra lo guardaba, el guardado podía fallar con «Acceso
denegado». No se perdía nada: quedaba la versión anterior y se mostraba el error. Apareció porque
`concurrent_writers_lose_nothing` falló una vez sin relación con el error que se estaba introduciendo.

Ahora se reintenta durante medio segundo, al guardar y al leer (`crypton-storage`). `saving_and_reading_at_once_never_fails` lo
reproduce: falla sin los reintentos y pasa con ellos.

## Errores introducidos a propósito

`cargo-mutants` cambia una operación del código, ejecuta las pruebas del módulo y anota si alguna falla. Si no falla ninguna, hay algo
que no se comprueba. Se ha aplicado a los módulos que manejan claves o leen datos ajenos.

| Módulo | Probados | Sin detectar antes | Sin detectar ahora |
|---|---|---|---|
| `crypton-crypto` | 87 | 39 | 0 |
| `crypton-identity` | 74 | 14 | 1 |
| `crypton-auth` | 44 | 9 | 1 |
| `crypton-format` | 260 | 37 | 2 |
| `crypton-update` | 138 | 21 | 3 |
| `crypton-keystore` | 278 | 66 | 2 |
| `crypton-protocol` | 433 | 76 | 2 |
| `crypton-storage` | 80 | 31 | 5 |
| **Total** | **1394** | **293** | **16** |

Otros 350 no compilan y no cuentan. Los que dejan el programa sin terminar cuentan como detectados.

Los 16 que quedan:

* **9 no cambian nada que se pueda observar**, por ejemplo un reintento más, o una comprobación que otra posterior repite.
* **2 quitan el borrado de un búfer al destruirlo** (`io.rs` de `crypton-format` y `BulkWriter`). Comprobarlo exige leer memoria ya
  liberada, y el código no admite `unsafe`.
* **3 afectan a sistemas de archivos sin bloqueos**, que las pruebas no tienen.
* **1 solo se nota en un ejecutable compilado con la clave de publicación.**
* **1 exige que un archivo cambie mientras se copia al medio.** La verificación final del medio lo detectaría.

## Cobertura

`cargo llvm-cov` sobre todo el *workspace*, sin contar las herramientas de prueba.

| Módulo | Líneas | | Módulo | Líneas |
|---|---|---|---|---|
| `crypton-auth` | 99,7 % | | `crypton-storage` | 95,5 % |
| `crypton-protocol` | 98,9 % | | `crypton-core` | 93,6 % |
| `crypton-identity` | 98,1 % | | `crypton-api` | 84,7 % |
| `crypton-crypto` | 97,5 % | | `crypton-platform` | 83,9 % |
| `crypton-format` | 97,4 % | | `crypton-cli` | 77,7 % |
| `crypton-keystore` | 96,5 % | | `crypton-desktop` | 76,0 % |
| `crypton-guardian` | 96,4 % | | `crypton-sandbox` | 74,7 % |
| `crypton-types` | 96,3 % | | `crypton-release` | 0 % |
| `crypton-update` | 95,8 % | | | |

`crypton-release`, la herramienta que firma las versiones, no tiene pruebas propias; las funciones de firma que usa están en
`crypton-update` y sí las tienen.

## *Fuzzing*

Una hora por objetivo, con AddressSanitizer.

| Objetivo | Ejecuciones |
|---|---|
| `crp_header` | 46 717 930 |
| `identity_document` | 10 556 581 |
| `revocation_record` | 9 030 896 |
| `revocation_list` | 6 656 116 |
| `crp_header` (primer intento, interrumpido) | 6 547 476 |
| `release_manifest` | 2 984 169 |
| `message` | 1 918 684 |
| `crp_decrypt` | 355 584 |
| **Total** | **84 767 436** |

El primer intento de `crp_header` se detuvo porque el equipo se quedó sin memoria. La entrada que procesaba, de 85 bytes, tarda 1 ms y no
falla en 200 000 repeticiones ni en 809 961 variaciones. Se repitió la hora completa sin incidencias.

## Cómo repetirlo

```powershell
cargo llvm-cov --workspace --locked --no-fail-fast
cargo mutants -p crypton-storage
cargo +nightly fuzz run crp_header -- -max_total_time=3600   # ver fuzz/README.md
```

Equipo: Core i5-4590 de 2014, 16 GB, Windows 11. `cargo-mutants` 27.1.0.

## Límites

* Una línea ejecutada no es una línea comprobada: por eso se midieron también los errores introducidos.
* La cobertura cuenta también las pruebas que están dentro de los propios módulos, lo que la sube un poco.
* No se han introducido errores en `crypton-core`, `crypton-guardian`, `crypton-platform`, `crypton-sandbox`, la línea de órdenes ni el escritorio.
* La cobertura se midió antes de añadir las seis últimas pruebas de `crypton-storage`.
* Con la cobertura activada falla `st36_the_environment_is_not_passed_on`: la herramienta añade una variable suya al programa aislado. Sin
  ella, pasa.
* Todo se ha medido en Windows. El código exclusivo de Linux, incluido su recinto, no entra en estas cifras.
* Una hora por objetivo es poco para una campaña profesional, que dura días.
