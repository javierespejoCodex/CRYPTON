# ADR-0004: Selección de bibliotecas criptográficas
Estado: propuesta; D-01 cerrada parcialmente (se mantiene la elección; falta el inventario de auditorías)
Fecha: 2026-12-21

## Contexto
RNF-03: solo bibliotecas reconocidas, sin algoritmos propios.

## Decisión provisional
RustCrypto (`chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `argon2`) y dalek (`x25519-dalek`,
`ed25519-dalek`), Rust puro, multiplataforma (incluido ARM64 y, en el futuro, `no_std`).
Entropía: `OsRng` (CSPRNG del sistema operativo).

Todas se usan exclusivamente desde `crypton-crypto`, de modo que sustituirlas no afecta al resto.

## Pendiente para cerrar D-01
Revisar auditorías publicadas de cada crate y versión, política de mantenimiento, licencias
(`deny.toml`), comportamiento ante errores y soporte en MCU; comparar con `ring` y `libsodium`.

## Verificación
KAT por primitiva en `crates/crypton-crypto/tests/known_answers.rs`; `cargo deny check`.

## Decisión del autor (2026-12-22)
**Se mantienen RustCrypto y dalek**, sujeto a un **inventario de auditorías y versiones**. D-01
queda **cerrada parcialmente**: la elección se mantiene y no se buscan alternativas, pero el ADR
no pasa a «aceptada» hasta completar el inventario.

Para pasar a «aceptada»:
1. Tabla por crate: versión fijada en `Cargo.lock`, auditorías publicadas (quién, cuándo, qué
   versión), avisos de seguridad conocidos (RustSec) y estado de mantenimiento.
2. Revisión del comportamiento ante errores de cada primitiva usada.
3. Nota sobre soporte `no_std` para las etapas de hardware.

Inventario preparado el 2026-12-22: [docs/revision/inventario-bibliotecas.md](../revision/inventario-bibliotecas.md).
Propone aceptar con los riesgos declarados; falta la validación del autor.
