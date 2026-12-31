# ADR-0005: Derivación desde credencial (Argon2id) y parámetros
Estado: propuesta (D-09 abierta: valores provisionales, faltan mediciones)
Fecha: 2026-12-21

## Decisión provisional
Argon2id (RFC 9106, v1.3), salida de 32 B, sal aleatoria de 16 B por almacén. Parámetros por
perfil, guardados en el almacén al crearlo:

| Perfil | Memoria | Iteraciones | Paralelismo |
|---|---|---|---|
| desktop, portable | 64 MiB | 3 | 1 |
| minimal | 19 MiB | 2 | 1 |

El lector rechaza parámetros fuera de [8 MiB, 256 MiB] × [1, 64] × [1, 16], con memoria × iteraciones de 1 GiB como mucho, para evitar que un
almacén manipulado provoque una denegación de servicio.

## Pendiente
Calibrar con mediciones reales en x86-64, ARM64 y MCU (objetivo de latencia aceptable para el
usuario); definir el procedimiento de cambio de parámetros y de credencial.

## Decisión del autor (2026-12-22)
D-09 **no se cierra: faltan mediciones.** Valores provisionales:

* **64 MiB / 3 iteraciones** (desktop, portable): candidato principal.
* **19 MiB / 2 iteraciones** (minimal): mínimo provisional.

Para cerrar D-09: mediciones en Linux x86-64 y ARM64 (el CI las publica en el resumen de cada
ejecución) y en un equipo modesto; criterio de latencia aceptable para el usuario.

Mediciones de Linux x86-64 y ARM64 (2026-12-22, [comparativa](../measurements/2026-12-22-comparativa.md)): 64 MiB / 3 tarda 113–153 ms en las tres plataformas. Falta un equipo modesto para cerrar D-09.

Más configuraciones medidas en el equipo de referencia (2026-12-22, [informe](../measurements/2026-12-22-usb.md)):
128 MiB / 3 con un hilo, 310 ms. No cambia la decisión: sigue faltando un equipo modesto.

Decisión del autor (2026-12-22): la medición en un equipo modesto se **aplaza**. Los valores provisionales siguen en uso.
