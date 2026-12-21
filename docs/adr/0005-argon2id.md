# ADR-0005: Derivación desde credencial (Argon2id) y parámetros
Estado: propuesta (D-09 abierta)
Fecha: 2026-12-21

## Decisión provisional
Argon2id (RFC 9106, v1.3), salida de 32 B, sal aleatoria de 16 B por almacén. Parámetros por
perfil, guardados en el almacén al crearlo:

| Perfil | Memoria | Iteraciones | Paralelismo |
|---|---|---|---|
| desktop, portable | 64 MiB | 3 | 1 |
| minimal | 19 MiB | 2 | 1 |

El lector rechaza parámetros fuera de [8 MiB, 4 GiB] × [1, 64] × [1, 16] para evitar que un
almacén manipulado provoque una denegación de servicio.

## Pendiente
Calibrar con mediciones reales en x86-64, ARM64 y MCU (objetivo de latencia aceptable para el
usuario); definir el procedimiento de cambio de parámetros y de credencial.
