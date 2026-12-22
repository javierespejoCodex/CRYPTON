# Comparativa de plataformas (2026-12-22)

Resumen de [Windows x86-64](2026-12-21-windows-x86_64.md) (equipo real: Core i5-4590 de 2014),
[Linux x86-64](2026-12-22-linux-x86_64.md) y [Linux ARM64](2026-12-22-linux-aarch64.md)
(ejecutores de GitHub, ejecución [50938023184](https://github.com/javierespejoCodex/crypton/actions/runs/50938023184)).

## Argon2id (D-09)

| Perfil | Windows x86-64 | Linux x86-64 | Linux ARM64 |
|---|---|---|---|
| 64 MiB / 3 (desktop, portable) | 153 ms | 127 ms | 113 ms |
| 19 MiB / 2 (minimal) | 30 ms | 25 ms | 22 ms |

**Lectura.** En las tres plataformas, 64 MiB / 3 está muy por debajo de un segundo y el proceso
no pasa de 69 MiB. Apoya mantenerlo como valor principal. Falta un equipo modesto de verdad
(portátil antiguo o placa ARM pequeña) para fijar el mínimo: los ejecutores de GitHub no lo son.

## Tamaño de bloque (D-10), archivo de 16 MiB en disco, sin firma (MiB/s cifrar / descifrar)

| Bloque | Windows x86-64 | Linux x86-64 | Linux ARM64 |
|---|---|---|---|
| 4 KiB | 85 / 300 | 295 / 524 | 167 / 301 |
| 16 KiB | 117 / 324 | 361 / 654 | 169 / 306 |
| 64 KiB | 121 / 330 | 424 / 704 | 175 / 312 |
| 256 KiB | 136 / 340 | 465 / 708 | 178 / 312 |

**Lectura.**
* En x86-64, 4 KiB rinde claramente peor (un 25–30 % menos al cifrar que 64 KiB). En ARM64 la
  diferencia casi desaparece: allí manda el coste de ChaCha20 y no el de cada bloque.
* Por encima de 64 KiB la mejora es pequeña y aumenta la memoria por bloque. **64 KiB** para
  escritorio y **16 KiB** para minimal siguen siendo razonables; el mínimo de 4 KiB del formato
  (propuesta de CRP 1.0) no perjudica a ninguna plataforma medida.

## Firma del remitente (64 KiB, 16 MiB)

| | Windows x86-64 | Linux x86-64 | Linux ARM64 |
|---|---|---|---|
| Cifrar sin / con firma (MiB/s) | 121 / 76 | 424 / 338 | 175 / 122 |

Firmar cuesta un 20–37 % según la plataforma: el resumen SHA-256 de todo el contenedor. Es
aceptable porque la firma es opcional.

## Flujo completo, 16 MiB (autenticación + operación)

| Perfil | Windows x86-64 | Linux x86-64 | Linux ARM64 |
|---|---|---|---|
| desktop: cifrar | 330 – 2670 ms | 168 ms | 260 ms |
| minimal: cifrar | 240 – 1480 ms | 67 ms | 159 ms |

En Windows el intervalo es amplio por la escritura con `fsync` en el disco del equipo (ver su
informe); en los ejecutores de GitHub el disco es más rápido.
