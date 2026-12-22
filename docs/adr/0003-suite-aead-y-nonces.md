# ADR-0003: Suite AEAD por defecto, construcción por bloques y reglas de nonce
Estado: propuesta (hasta la revisión externa); D-10 cerrada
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

## Decisión del autor sobre el tamaño de bloque (2026-12-22)
D-10 **no se cierra.** Se mantienen como provisionales **64 KiB** (desktop, portable) y
**16 KiB** (minimal).

Pendiente de aclarar: el **mínimo de 4 KiB**. Hoy el lector acepta bloques desde 1 KiB
(`MIN_BLOCK_SIZE`). El escritor usa 64 o 16 KiB según el perfil, salvo el perfil `embedded`
(previsto para el hardware de las etapas 6–7), que usa **4 KiB** por la memoria de un MCU. En
un PC, 4 KiB rinde claramente peor. Hay que decidir si 4 KiB pasa a ser el mínimo del
**formato** (un lector 1.0 rechazaría bloques menores) o solo una **recomendación** del
escritor, teniendo en cuenta el perfil `embedded`. También faltan las mediciones de Linux y
ARM64.

Propuesta (2026-12-22): mínimo de 4 KiB en CRP 1.0, manteniendo 1 KiB para leer 0.x ([propuesta-crp-1.0.md](../revision/propuesta-crp-1.0.md), § 4).

Decisión del autor (2026-12-22): **aceptado**. El mínimo del formato es 4 KiB en CRP 1.0 (ADR-0016).
D-10 sigue abierta solo por los valores de cada perfil, a la espera de medir en un equipo modesto
real.

Mediciones de Linux x86-64 y ARM64 (2026-12-22, [comparativa](../measurements/2026-12-22-comparativa.md)): 64 KiB y 16 KiB se confirman; 4 KiB solo penaliza en x86-64.

Medición con una memoria USB lenta (2026-12-22, [informe](../measurements/2026-12-22-usb.md)): lo que limita es
el tamaño de cada escritura, no el del bloque. Se separan: el bloque sigue en 64 / 16 KiB y la
escritura se agrupa en 4 MiB / 256 KiB. D-10 sigue abierta a falta de un equipo modesto.

Decisión del autor (2026-12-22): **se mantienen 64 KiB y 16 KiB**, con la escritura agrupada. D-10 queda
**cerrada** sin medir en un equipo modesto; si esa medición llega y los contradice, se reabre. El tamaño va en
cada contenedor, así que cambiarlo no afecta a los que ya existen.
