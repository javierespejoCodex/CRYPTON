# ADR-0003: Suite AEAD por defecto, construcción por bloques y reglas de nonce
Estado: propuesta (provisional hasta revisión; D-01, D-10)
Fecha: 2026-12-21

## Contexto
RF-04 exige detectar cualquier alteración y no entregar contenido parcial; los archivos pueden
ser grandes (streaming). La suite debe funcionar sin aceleración AES (MCU en etapas 6-7).

## Alternativas consideradas
1. AES-256-GCM: muy rápido con AES-NI; lento y delicado (canales laterales) sin él.
2. ChaCha20-Poly1305: rápido en software en cualquier CPU, incluido MCU.
3. XChaCha20-Poly1305 con nonce aleatorio: no necesita contador, pero no es RFC.

## Decisión
Suite `0x0001`: X25519 + HKDF-SHA-256 + ChaCha20-Poly1305 (RFC 8439). Clave de bloques única por
contenedor (HKDF desde una CEK aleatoria y una sal); nonce = índice de bloque (u64) ‖ marca de
último bloque. Cabecera autenticada con HMAC-SHA-256 bajo una clave separada; el HMAC es el AAD
de cada bloque. Tamaño de bloque por perfil: 64 KiB escritorio/portable, 16 KiB minimal.

## Consecuencias
Nunca se repite un nonce con la misma clave. El truncado en un límite de bloque se detecta. La
construcción se inspira en STREAM/age pero su combinación concreta requiere revisión externa.

## Verificación
KAT RFC 8439; pruebas ST-06…ST-09 en `crates/crypton-format/tests/tamper.rs`.
