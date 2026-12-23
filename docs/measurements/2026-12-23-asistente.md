# Medición del asistente de IA (2026-12-23)

Paso 4.6 de la [propuesta de la etapa 4](../revision/propuesta-etapa-4.md) (§ 8). **Resultado: no se incluye.** Ninguno de los dos
modelos mejora a las reglas.

## Resultado

Aciertos de la causa principal en los 47 casos con varias causas posibles:

| | Aciertos | Tiempo: mediana / máximo | Respuestas de 30 s o más |
|---|---|---|---|
| **Reglas de Guardian** | **29 (62 %)** | inmediato | — |
| Qwen3 1.7B (Q8_0) | 24 (51 %) | 13,1 s / 43,7 s | 1 |
| Qwen3 4B (Q4_K_M) | 23 (49 %) | 23,7 s / 41,5 s | 8 |
| Elegir siempre la primera por orden alfabético | 23 (49 %) | — | — |

El criterio, fijado antes de medir, pedía al menos 10 puntos más que las reglas: 34 aciertos. Los modelos quedan 11 y 13 puntos por
debajo, casi igual que elegir sin mirar.

En los 26 casos con una sola causa posible, las reglas aciertan todos. Los modelos no se probaron ahí: no hay nada que elegir.

## Cómo se midió

* **Casos:** 73, escritos con su respuesta y su criterio antes de ejecutar ningún modelo, y sin cambios después
  (`tools/crypton-assistant-bench/src/cases.rs`, SHA-256 `6e2ee72d…d51f5`).
* **Pregunta:** los hechos y las causas que detectan las reglas, en orden alfabético, con el criterio explicado. Una gramática solo
  permite responder con una de ellas. Todas las respuestas tuvieron el formato correcto.
* **Programa:** `llama.cpp` b13368, solo con procesador, 4 hilos, temperatura 0 y sin razonamiento previo. Un proceso nuevo por caso, siempre dentro
  del recinto de [ADR-0025](../adr/0025-recinto-para-programas-ajenos.md).
* **Equipo:** Core i5-4590 de 2014, 16 GB, Windows 11.

| Archivo | SHA-256 |
|---|---|
| `llama-b13368-bin-win-cpu-x64.zip` | `6ddc1b22f4d41c191097cb1474e6ccc64d76f006c2b178cb04c61e64cddc103f` |
| `Qwen3-1.7B-Q8_0.gguf` | `061b54daade076b5d3362dac252678d17da8c68f07560be70818cace6590cb1a` |
| `Qwen3-4B-Q4_K_M.gguf` | `7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5` |

## Límites

* Los casos y sus respuestas son del propio proyecto: miden su criterio, no averías reales.
* Se probó una sola forma de preguntar, sin ajustarla tras ver resultados. Otra, un modelo mayor o dejarlo razonar podrían
  acertar más, pero también tardarían más.
* **Los tiempos son orientativos:** había otros programas en uso. No influyen en la decisión, que ya sale de los aciertos.
* Un primer intento con el modelo de 4B no arrancó y no cuenta: el archivo se había movido a la carpeta conservando sus permisos
  y el recinto no podía leerlo. Se repitió entero.

## Qué se puede mejorar sin IA

De los 18 fallos de las reglas, 8 son el mismo: no ver que un disco lleno es el origen de lo demás. Otros 3 son un reloj erróneo, 3 una carpeta
abierta a otros y 2 una autoridad que ya no sirve.

**Hecho el mismo día, después de la medición.** Guardian ordena ahora por lo que conviene atender antes, no solo por gravedad. Se comprobó
con 49 casos nuevos, escritos antes de cambiar nada (`src/fresh.rs`, SHA-256 `5837131c…13d4be`):

| | Reglas de antes | Reglas nuevas |
|---|---|---|
| 49 casos nuevos | 26 (53 %) | **48 (98 %)** |
| 47 casos de la medición | 29 (62 %) | 47 (100 %), pero de ellos salió el cambio: no prueba nada |

* **El fallo que queda:** con la lista de revocación caducada y eventos con fecha futura, señala el reloj antes que la lista. Se muestran las
  dos. No se ha ajustado, para no invalidar la comprobación.
* **Qué demuestra:** que las reglas siguen el criterio escrito, no que acierten en averías reales. Casos y reglas son del mismo
  autor, y se dejaron fuera las combinaciones en las que el criterio no decide.
* La decisión sobre la IA no cambia: los modelos no superaban ni a las reglas de antes.

## Detalle

| Caso | Reglas | Qwen3 1.7B | s | Qwen3 4B | s |
|---|---|---|---|---|---|
| 27 | bien | **mal** (install_residue) | 20,6 | bien (software_not_authentic) | 27,2 |
| 28 | bien | **mal** (outdated_software) | 12,2 | bien (software_not_authentic) | 25,4 |
| 29 | bien | **mal** (exposed_folder) | 12,4 | bien (software_not_authentic) | 25,8 |
| 30 | bien | bien (software_damaged) | 11,7 | bien (software_damaged) | 23,0 |
| 31 | bien | bien (software_damaged) | 11,3 | bien (software_damaged) | 23,8 |
| 32 | bien | bien (software_damaged) | 10,8 | **mal** (unsupported_platform) | 22,8 |
| 33 | bien | bien (software_damaged) | 12,3 | **mal** (failed_logins) | 22,9 |
| 34 | bien | bien (interrupted_install) | 13,1 | **mal** (interrupted_operation) | 24,0 |
| 35 | bien | bien (interrupted_install) | 12,2 | bien (interrupted_install) | 25,5 |
| 36 | bien | **mal** (unverified_build) | 11,8 | **mal** (unverified_build) | 23,4 |
| 37 | bien | bien (foreign_program) | 11,1 | **mal** (unsupported_platform) | 20,3 |
| 38 | bien | bien (outdated_software) | 10,4 | bien (outdated_software) | 21,5 |
| 39 | bien | bien (outdated_software) | 10,4 | **mal** (install_residue) | 23,6 |
| 40 | bien | **mal** (foreign_files) | 12,8 | bien (unverified_build) | 24,9 |
| 41 | bien | **mal** (weak_portable_access) | 12,5 | bien (unsupported_platform) | 22,6 |
| 42 | **mal** | **mal** (interrupted_operation) | 12,3 | **mal** (interrupted_operation) | 24,3 |
| 43 | **mal** | **mal** (interrupted_operation) | 12,8 | **mal** (interrupted_operation) | 23,4 |
| 44 | **mal** | bien (disk_full) | 10,6 | **mal** (data_at_risk) | 22,6 |
| 45 | **mal** | bien (disk_full) | 11,7 | **mal** (damaged_messages) | 25,9 |
| 46 | **mal** | **mal** (interrupted_install) | 13,1 | **mal** (interrupted_install) | 24,5 |
| 47 | **mal** | **mal** (install_residue) | 11,9 | **mal** (install_residue) | 23,7 |
| 48 | **mal** | **mal** (interrupted_operation) | 12,6 | **mal** (interrupted_operation) | 23,4 |
| 49 | **mal** | **mal** (missing_revocation_news) | 15,2 | **mal** (data_at_risk) | 22,4 |
| 50 | bien | bien (interrupted_operation) | 13,0 | **mal** (damaged_messages) | 22,9 |
| 51 | bien | bien (interrupted_operation) | 14,5 | **mal** (log_unreliable) | 22,2 |
| 52 | bien | bien (interrupted_operation) | 14,1 | **mal** (damaged_messages) | 25,2 |
| 53 | bien | bien (interrupted_operation) | 13,3 | bien (interrupted_operation) | 23,3 |
| 54 | **mal** | **mal** (missing_revocation_news) | 14,4 | bien (authority_unusable) | 23,6 |
| 55 | **mal** | **mal** (missing_revocation_news) | 15,7 | bien (authority_unusable) | 23,6 |
| 56 | bien | **mal** (missing_revocation_news) | 14,8 | bien (authority_unusable) | 23,9 |
| 57 | bien | **mal** (missing_revocation_news) | 15,6 | bien (authority_unusable) | 25,5 |
| 58 | bien | **mal** (interrupted_operation) | 14,8 | **mal** (data_at_risk) | 23,3 |
| 59 | bien | **mal** (data_at_risk) | 12,2 | **mal** (data_at_risk) | 21,3 |
| 60 | bien | bien (exposed_folder) | 13,3 | **mal** (log_unreliable) | 22,5 |
| 61 | **mal** | bien (exposed_folder) | 13,1 | **mal** (log_unreliable) | 25,1 |
| 62 | **mal** | **mal** (foreign_files) | 17,2 | bien (exposed_folder) | 23,1 |
| 63 | **mal** | bien (exposed_folder) | 12,5 | bien (exposed_folder) | 23,6 |
| 64 | bien | **mal** (data_at_risk) | 11,3 | **mal** (data_at_risk) | 20,9 |
| 65 | bien | **mal** (data_at_risk) | 15,8 | **mal** (data_at_risk) | 24,8 |
| 66 | bien | **mal** (weak_portable_access) | 14,1 | bien (failed_logins) | 41,5 |
| 67 | bien | **mal** (clock_unreliable) | 13,3 | bien (log_unreliable) | 35,0 |
| 68 | **mal** | bien (clock_unreliable) | 15,7 | bien (clock_unreliable) | 36,4 |
| 69 | **mal** | bien (clock_unreliable) | 26,1 | bien (clock_unreliable) | 34,9 |
| 70 | **mal** | bien (clock_unreliable) | 18,3 | bien (clock_unreliable) | 31,6 |
| 71 | **mal** | bien (no_identity) | 20,4 | bien (no_identity) | 31,6 |
| 72 | bien | bien (data_at_risk) | 28,4 | bien (data_at_risk) | 34,3 |
| 73 | **mal** | bien (damaged_messages) | 43,7 | **mal** (data_at_risk) | 31,7 |

La columna «Reglas» es la de las reglas de antes. Las actuales y las pruebas de los casos se repiten con `cargo run -p crypton-assistant-bench` y `cargo test -p crypton-assistant-bench`.
