# ADR-0004: Selección de bibliotecas criptográficas
Estado: propuesta (D-01 abierta)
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
