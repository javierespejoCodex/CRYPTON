# ADR-0024: Guardian propone, un motor determinista decide
Estado: aceptada por el autor
Fecha: 2026-12-23

## Contexto
La etapa 4 pide vigilar, diagnosticar y ayudar a recuperar CRYPTON sin acceso a secretos, con una IA que solo proponga (memoria,
cap. 10; SC-07; R11). Los avisos existentes eran frases con nombres de personas y cuentas.

## Alternativas consideradas
Sin IA, modelo dentro de CRYPTON, modelo local en un proceso aislado y servicio en la nube. Comparación, amenazas y fuentes:
[propuesta-etapa-4.md](../revision/propuesta-etapa-4.md).

## Decisión
1. **Primero lo determinista:** evidencias, monitor, motor de políticas e interfaz. La IA, al final.
2. **Las evidencias son códigos con números,** sin ningún campo de texto: no caben nombres, rutas ni huellas.
3. Si hay IA, será **local, opcional y apagada por defecto**, y solo responderá con códigos de una lista cerrada.
4. **Solo se incluye si mejora a las reglas** en la medición de la propuesta (§ 8). Medido el 2026-12-23: no las mejora, así que
   **no hay asistente** ([informe](../measurements/2026-12-23-asistente.md)).
5. **Aislamiento obligatorio,** con bibliotecas evaluadas. `unsafe` sigue prohibido en CRYPTON.
6. **Guardian nunca actúa sobre claves ni identidades:** solo abre la pantalla correspondiente.

## Consecuencias
* `crypton-guardian` no puede depender de `keystore`, `auth` ni `core`; lo comprueba la prueba de arquitectura. `crypton-api` lo une al
  núcleo.
* Las causas se ordenan por lo que conviene atender antes: fiarse del programa, posibles intrusos, lo que impide trabajar y, al final,
  el mantenimiento. Lo que explica otros fallos va delante. Con una firma no válida, nada la precede.
* No habrá chat ni explicaciones a medida. Los textos son nuestros, revisados y traducidos.
* Si en Windows no hay una biblioteca de aislamiento aceptable, allí no habrá asistente.

## Validación
ST-34 en `crates/crypton-api/tests/guardian.rs` y en las reglas de `crypton-guardian`. ST-15 y ST-35 en
`crates/crypton-guardian/src/policy/tests.rs`, con medios firmados reales. ST-36 y ST-37, en
[ADR-0025](0025-recinto-para-programas-ajenos.md).

Reparar no exige sesión: con el programa alterado no se puede abrir ninguna, y reinstalar la misma versión firmada no da
acceso a nada. Con sesión abierta, un usuario normal no puede hacerlo. Actualizar a otra versión sigue siendo una orden que da
la persona con un paquete que elige ella (`medium install`); Guardian no puede proponer el paquete.
Para reparar, la persona puede indicar otro paquete si falla la copia del medio; el motor le exige la misma firma y versión.

Un plan no se guarda ni se pasa entre procesos: `crypton guardian apply` lo prepara de nuevo, lo enseña y pide confirmación.
