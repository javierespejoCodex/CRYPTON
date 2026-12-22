# ADR-0016: Formato CRP 1.0
Estado: aceptada como **candidata**; estable cuando la revise otra persona
Fecha: 2026-12-22
Aceptada por: Javier Espejo Sánchez, 2026-12-22 (las cuatro recomendaciones de la
[propuesta](../revision/propuesta-crp-1.0.md))
Sustituye a: ADR-0006

## Contexto
CRP 0.2 quedó como experimental hasta resolver la extensibilidad, la privacidad de los
destinatarios y la revisión de la firma (D-04), además del tamaño mínimo de bloque (D-10).

## Alternativas
Las opciones de cada cuestión, con ventajas e inconvenientes, están en la
[propuesta](../revision/propuesta-crp-1.0.md).

## Decisión
Se adopta [`crp-v1.0.md`](../specs/crp-v1.0.md):

1. **Extensibilidad:** entradas de destinatario con tipo y longitud, y área de extensiones
   autenticada con un bit «crítica».
2. **Privacidad:** entradas anónimas y barajadas; relleno opcional del número de destinatarios,
   desactivado por defecto.
3. **Firma:** mismo diseño criptográfico que ADR-0012. Pasa a ser la extensión crítica `0x8001`,
   con etiquetas de dominio por suite.
4. **Bloque mínimo:** 4 KiB. Para leer 0.x se mantiene 1 KiB.

CRYPTON escribe siempre 1.0 y sigue leyendo 0.1 y 0.2. El núcleo no ofrece la forma de escribir
0.x; el módulo de formato la conserva solo para sus pruebas.

**Nombre de versión.** Si la revisión externa obliga a un cambio incompatible, el formato nuevo
será 2.0. Así no habrá dos formatos distintos llamados 1.0.

## Consecuencias
* **Positivas:** un observador ya no puede relacionar contenedores ni reconocer a un destinatario;
  ML-KEM y otras novedades caben sin rehacer el formato.
* **Negativas:**
  * Una instalación anterior no abre los contenedores nuevos: hay que actualizarla.
  * La aplicación ya no puede decir para quién es un contenedor sin intentar abrirlo.
  * Más código de lectura (entradas y extensiones de longitud variable). Se limita en número y
    tamaño, y se prueba con *fuzzing*.
  * Una entrada dañada se ve como «no destinatario».

## Verificación
* `crates/crypton-format/tests/tamper.rs`, `signature.rs` y `properties.rs`: las mismas pruebas de
  manipulación sobre 1.0 y 0.x.
* `tests/privacy.rs`: nada identifica al destinatario, relleno y barajado.
* `src/header.rs` y `src/stream.rs`: límites, orden y extensiones conocidas y desconocidas.
* `tests/interop.rs`: vectores fijos 0.1, 0.2 y 1.0.
* *Fuzzing*: `crp_header` y `crp_decrypt`.

## Pendiente
* ~~Suite híbrida `0x0002` antes de congelar el formato~~ **Hecha**, experimental ([ADR-0017](0017-suite-hibrida-post-cuantica.md)); falta su revisión.
* Revisión del formato por otra persona. Hasta entonces D-04 no se cierra del todo.
