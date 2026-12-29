# Inventario de bibliotecas criptográficas (D-01, ADR-0004)

Fecha: 2026-12-22. Versiones tomadas de `Cargo.lock`; avisos de seguridad comprobados con
`cargo deny check advisories` (base de datos RustSec): **ningún aviso abierto** afecta a lo que
se compila. Hay un aviso abierto de `curve25519-dalek` que no afecta y se ignora de forma
explícita en `deny.toml` (§ 3).

Este inventario es lo que ADR-0004 pedía para cerrar D-01 (decisión del autor del
2026-12-22: mantener RustCrypto y dalek, sujeto a este inventario). **El autor lo
validó el 2026-12-22 (§ 6): D-01 queda cerrada.**

## 1. Bibliotecas y versiones

| Biblioteca | Versión | Uso en CRYPTON | Proyecto |
|---|---|---|---|
| `chacha20poly1305` (con `chacha20` 0.9.1, `poly1305` 0.8.0, `aead` 0.5.2) | 0.10.1 | Cifrado autenticado de bloques y de la CEK | RustCrypto |
| `hkdf` | 0.12.4 | Derivación de claves | RustCrypto |
| `hmac` | 0.12.1 | Autenticación de la cabecera | RustCrypto |
| `sha2` | 0.10.9 | Huellas, HKDF, HMAC, resumen de firma | RustCrypto |
| `argon2` | 0.5.3 | Derivación desde la credencial | RustCrypto |
| `x25519-dalek` | 2.0.1 | Intercambio de claves (recepción) | dalek-cryptography |
| `ed25519-dalek` | 2.2.0 | Firmas | dalek-cryptography |
| `curve25519-dalek` | 4.1.3 | Base de las dos anteriores | dalek-cryptography |
| `x-wing` (con `ml-kem` 0.3.8, `x25519-dalek` 3.0.0, `sha3` 0.12.0) | 0.1.1 | Suite híbrida post-cuántica, **experimental** (§ 7) | RustCrypto |
| `rand_core` (`OsRng`) / `getrandom` | 0.6.4 / 0.2.17 | Aleatoriedad del sistema operativo | rust-random |
| `zeroize` | 1.9.2 | Borrado de secretos en memoria | RustCrypto |
| `subtle` | 2.6.1 | Comparaciones en tiempo constante | dalek-cryptography |

Todas están escritas en Rust puro. Licencias: MIT o Apache-2.0 (RustCrypto, rust-random) y
BSD-3-Clause (dalek y `subtle`), todas aceptadas por `deny.toml`. Todas declaran soporte
`no_std` (`getrandom` depende de la plataforma), lo que interesa para las etapas de hardware.

## 2. Auditorías publicadas

| Biblioteca | Auditoría | Resultado | Alcance |
|---|---|---|---|
| `chacha20poly1305` | [NCC Group, 2020](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/) (financiada por MobileCoin) | Ninguna vulnerabilidad; técnicas de tiempo constante correctas | Código de 2020 (versiones 0.x de entonces), 5 días-persona |
| `curve25519-dalek` | [Quarkslab, 2019](https://blog.quarkslab.com/security-audit-of-dalek-libraries.html) (encargada por Tari Labs) | Solo problemas menores y recomendaciones | Foco principal |
| `x25519-dalek`, `ed25519-dalek` | Misma auditoría de Quarkslab | — | Solo una revisión rápida |
| `x-wing`, `ml-kem` | **Ninguna:** su documentación avisa de que no se han auditado | — | — |
| `hkdf`, `hmac`, `sha2`, `argon2` | **No se ha encontrado ninguna auditoría independiente publicada** | — | — |

**Limitación:** las auditorías encontradas son antiguas (2019 y 2020) y cubren versiones
anteriores a las que usa CRYPTON.

## 3. Avisos de seguridad históricos relevantes

| Aviso | Biblioteca | Qué era | Estado en CRYPTON |
|---|---|---|---|
| [RUSTSEC-2022-0093](https://rustsec.org/advisories/RUSTSEC-2022-0093) | `ed25519-dalek` < 2.0 | Firmar con una clave pública arbitraria permitía extraer la clave privada | **No afecta:** se usa 2.2.0, y CRYPTON firma siempre con el par generado juntos |
| [RUSTSEC-2024-0344](https://rustsec.org/advisories/RUSTSEC-2024-0344) | `curve25519-dalek` < 4.1.3 | Variación de tiempo en la resta de escalares (el compilador rompía el tiempo constante) | **No afecta:** se usa 4.1.3, la versión corregida |
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) | `curve25519-dalek` 4, backend AVX-512 | Fallo del backend AVX-512, que solo se activa con el compilador *nightly* | **Abierto, no afecta:** las versiones publicadas se compilan con *stable*; el *fuzzing* (*nightly*) fija el backend serie. Ignorado con motivo en `deny.toml`; revisar cuando haya versión corregida |

## 4. Uso defensivo en CRYPTON

* **Ed25519:** se verifica con `verify_strict` (rechaza firmas y claves débiles o maleables).
* **X25519:** se rechaza un secreto compartido no contributivo (`was_contributory`), es decir,
  claves públicas de orden pequeño.
* **Aleatoriedad:** siempre `OsRng`, el generador seguro del sistema operativo.
* **Errores del AEAD:** opacos; no distinguen la causa del fallo de autenticación.
* **Aislamiento:** todas se usan solo desde `crates/crypton-crypto`. Sustituir una no afecta al
  resto.
* **Comprobación:** vectores de prueba oficiales por primitiva (`known_answers.rs`) y
  `cargo deny` en cada cambio y cada semana (`avisos.yml`).

## 5. Mantenimiento

RustCrypto y dalek-cryptography son organizaciones activas con publicaciones regulares. Ya
existen versiones nuevas de RustCrypto (p. ej. `chacha20poly1305` 0.11) con cambios de API. El
CI avisa de cualquier aviso de seguridad nuevo (`cargo deny`), pero subir de versión es una
decisión aparte que debe ir con sus pruebas.

## 6. Valoración para cerrar D-01

* **A favor de aceptar:** sin avisos abiertos que afecten a lo que se compila; las dos bibliotecas más críticas (AEAD y curva)
  tienen auditorías publicadas sin hallazgos graves; uso defensivo de las API; sustitución
  aislada en un solo módulo.
* **Riesgos que se aceptan:** auditorías antiguas; sin auditoría publicada de `argon2`, `hkdf`,
  `hmac` y `sha2`. Se comprueban con los vectores oficiales, que prueban que calculan bien, no
  que estén libres de otros fallos. La más relevante es `argon2`: su estándar no es sencillo y
  protege la credencial si alguien copia el almacén. Además, el aviso RUSTSEC-2026-0620 sigue
  abierto, aunque no afecta a lo que se compila (§ 3).
* **Propuesta:** aceptar ADR-0004 con estos riesgos declarados y revisar este inventario en cada
  subida de versión mayor de una biblioteca criptográfica o ante un aviso de seguridad nuevo.

| Fecha | Validado por | Decisión |
|---|---|---|
| 2026-12-22 | Autor del proyecto | **Aceptadas** con los riesgos declarados; cierra D-01. No equivale a una auditoría ni a una certificación |

## 7. Añadido posterior: X-Wing (D-02, ADR-0017)

Se añadió el 2026-12-22, **después** de la validación del § 6, que no lo cubre. El autor decidió
incorporar la suite sabiendo que es experimental.

* Solo se usa si se pide expresamente al cifrar, y al abrir un contenedor de la suite `0x0002`.
* Todas las identidades nuevas generan una clave X-Wing, aunque no se use.
* La versión está fijada (`=0.1.1`): sigue un borrador que aún puede cambiar.
* Comprobada con los tres vectores del borrador 11 y, desde fuera, con el ML-KEM de OpenSSL.
* Convive una segunda versión de `x25519-dalek` (3.0.0), que usa solo `x-wing`.
