# ADR-0010: Estrategia de pruebas, fuzzing y mediciones
Estado: aceptada
Fecha: 2026-12-21
Aceptada por: Javier Espejo Sánchez, 2026-12-21

## Contexto
RNF-04 pide pruebas automatizadas, también negativas. El capítulo 15 exige pruebas de seguridad
(ST), resistencia a entradas malformadas y «métricas iniciales». El lector de contenedores y los
analizadores de documentos reciben datos no confiables: son la superficie de ataque principal
(riesgos R04 y R06). D-09 y D-10 deben cerrarse con mediciones.

## Alternativas consideradas
1. **Solo pruebas de ejemplo:** cubren los casos que se nos ocurren, no los demás.
2. **Pruebas de ejemplo + propiedades + fuzzing guiado por cobertura + mediciones
   reproducibles:** cada capa encuentra errores distintos. **Elegida.**

## Decisión
| Capa | Herramienta | Dónde | Cuándo |
|---|---|---|---|
| Unitarias y vectores oficiales (KAT) | `cargo test` | cada crate | siempre |
| Manipulación (ST-06 a ST-09) y firma | `cargo test` | `crypton-format/tests` | siempre |
| Interoperabilidad (RF-17) | vectores fijos 0.1, 0.2 y 1.0 | `crypton-format/tests/vectors` | siempre, en todas las plataformas |
| Propiedades (entradas generadas) | `proptest`, 256 casos por propiedad | `crypton-format/tests/properties.rs` | siempre |
| Extremo a extremo y caja negra | `cargo test` | `crypton-core`, `crypton-cli`, `crypton-desktop` | siempre |
| Arquitectura | `cargo metadata` | `crypton-testkit/tests/architecture.rs` | siempre |
| Fuzzing guiado por cobertura | `cargo-fuzz` (libFuzzer + ASan) | `fuzz/` (7 objetivos) | CI: 2 min por objetivo en cada cambio; manual: sesiones largas antes de cada versión |
| Errores introducidos a propósito | `cargo-mutants` | módulos que manejan claves o leen datos ajenos | manual: antes de cada versión |
| Cobertura | `cargo llvm-cov` | todo el *workspace* | manual: antes de cada versión |
| Mediciones | `crypton-bench` | `tools/crypton-bench` | CI (artefacto informativo); informe en `docs/measurements` por plataforma |

Propiedades que se comprueban:
* el lector nunca entra en pánico ante ninguna entrada;
* cualquier contenedor válido sobrevive a la ida y vuelta;
* cualquier cambio de un byte, corte o extensión se rechaza;
* sin la clave privada no se puede falsificar ni un contenedor, ni una firma, ni una revocación.

## Consecuencias
* **Positivas:** el analizador es el código más probado del sistema.
* **Positivas:** las mediciones encontraron un coste evitable, el resumen de firma calculado
  también en contenedores sin firma (ver el informe de mediciones).
* **Negativas:** el fuzzing necesita nightly y, en Windows, la DLL de AddressSanitizer de MSVC.
  Las sesiones en CI son cortas: hacen falta campañas largas periódicas.
* **Trabajo derivado:**
  * fuzzing del almacén y de las copias, que requiere parámetros de Argon2id reducidos solo
    para pruebas;
  * informes de medición en Linux y ARM64.

## Verificación
* Campaña inicial (Windows x86-64, 2026-12-21): 5 min por objetivo, **12,3 millones de
  ejecuciones** en total, sin fallos:

  | Objetivo | Ejecuciones |
  |---|---|
  | `crp_header` | 9,3 M |
  | `crp_decrypt` | 0,2 M |
  | `identity_document` | 1,4 M |
  | `revocation_record` | 1,4 M |

* Campaña larga (2026-12-23): 1 hora por cada uno de los 7 objetivos, **84,8 millones de ejecuciones**, sin fallos. Junto con la
  cobertura y los errores introducidos a propósito: `docs/measurements/2026-12-23-cobertura-y-fuzzing.md`.
* Informe de mediciones: `docs/measurements/2026-12-21-windows-x86_64.md`.
