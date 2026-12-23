# ADR-0020: Mensajes con claves de recepción de un solo uso (D-05)
Estado: aceptada por el autor; pendiente de la revisión externa
Fecha: 2026-12-22

## Contexto
La etapa 3 pide mensajes entre instalaciones sin servidor obligatorio (RF-02, RF-08, RF-13, RF-18, RNF-01). Objetivo
expreso del autor: **quien infecte el equipo no debe poder leer los mensajes ya enviados** y, si se puede, tampoco los que se
envían. CRP cifra siempre para la misma clave de identidad: robarla abre todo lo anterior.

## Alternativas consideradas
1. CRP tal cual, o HPKE: simple, sin secreto adelantado.
2. **CRP con claves de recepción de un solo uso.**
3. Double Ratchet: `libsignal` es AGPL y no admite uso externo; en `vodozemac` no consta protección post-cuántica.
4. MLS (`openmls`): necesita un orden común de los cambios, difícil sin servidor.

Comparación completa y fuentes: [propuesta-etapa-3.md](../revision/propuesta-etapa-3.md).

## Decisión
La alternativa 2, según la [especificación](../specs/mensajes-v0.1.md). Además:

* **No se conserva nada por defecto:** ni el texto enviado ni el leído y cerrado. Conservar es un acto expreso.
* **Sin clave de un solo uso no se envía.** No existe un modo con menos protección.
* **Las tarjetas son para un contacto concreto.** Un desconocido no puede escribir: sobra el buzón de solicitudes que
  incluía la propuesta.
* **Modo de dos equipos** para lo delicado: se escribe y se lee en un equipo limpio y sin red; el conectado solo lleva
  el contenedor cifrado. Es la única protección real frente a un equipo infectado mientras se escribe.
* **Grupos** con una copia para cada miembro, después de los mensajes entre dos ([ADR-0022](0022-grupos-sin-estado-comun.md)).
* **Envío directo** en un programa aparte y sin claves, con su propio diseño ([ADR-0023](0023-mensajero-aparte-y-aislado.md)). CRYPTON sigue sin abrir conexiones.

## Consecuencias
* Leer un mensaje exige robar dos claves, y una deja de existir al abrirlo.
* No hay criptografía ni contenedor nuevos, pero sí un protocolo propio. El modelo formal reduce ese riesgo; no
  sustituye a la revisión externa, prevista al final de la etapa 4.
* Se pueden enviar como mucho 8 mensajes seguidos sin respuesta. Después hace falta un acuse o una tarjeta.
* Un mensaje mide al menos unos 19 KiB. No se puede releer lo enviado.
* Al restaurar una copia de seguridad se pierden los mensajes en camino.

## Verificación
* **Diseño:** [modelo en ProVerif](../formal/README.md), con siete diseños rotos a propósito que tiene que detectar. D-05 pedía
  revisar los estándares y un análisis formal: hechos.
* **Código,** cuando exista: vectores fijos, *fuzzing* y las pruebas ST-17 a ST-23 de la propuesta.
