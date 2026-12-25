# ADR-0001: Rust como lenguaje principal y estructura de workspace
Estado: aceptada
Fecha: 2026-12-21

## Contexto
RNF-02 y RNF-11 exigen módulos sustituibles con interfaces documentadas; RNF-08, seguridad de memoria.

## Alternativas consideradas
1. Rust, workspace de crates pequeños: seguridad de memoria, `forbid(unsafe_code)`, Cargo gestiona el grafo.
2. C/C++: control total, pero sin garantías de memoria y con más superficie de error.
3. Un único crate con módulos: más simple, pero sin fronteras de dependencia verificables.

## Decisión
Rust estable, workspace en `crates/` (bibliotecas) y `apps/` (interfaces). `unsafe_code = "forbid"`
en todo el workspace; si un adaptador de plataforma o FFI lo necesita, se aislará y revisará.
Los tests de integración viven junto a cada crate (`crates/*/tests`) en lugar de en un `tests/`
raíz: así cada prueba compila contra la API pública de su módulo.

## Consecuencias
Compilación más lenta al principio; dependencias de RustCrypto/dalek compiladas con `opt-level=3`
también en desarrollo para que Argon2id no ralentice las pruebas.

## Verificación
CI ejecuta `cargo fmt --check`, `cargo clippy -D warnings` y `cargo test` en cada cambio.

> **2026-12-25:** `unsafe` se permite solo en `crypton-hardening` ([ADR-0026](0026-modulo-con-unsafe-para-proteger-el-proceso.md)).
