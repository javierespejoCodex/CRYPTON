# ADR-0021: Conversaciones guardadas junto al almacén de claves
Estado: aceptada por el autor; pendiente de la revisión externa
Fecha: 2026-12-22

## Contexto
Los mensajes de la etapa 3 ([ADR-0020](0020-mensajes-con-claves-de-un-solo-uso.md)) dependen de borrar a tiempo las claves
de un solo uso. Hay que guardarlas sin que un corte de luz deje algo a medias, sin que una copia las resucite y sin
revelar con quién se habla.

## Alternativas consideradas
1. **Dentro de `keystore.json`:** una sola escritura, pero las claves entrarían en las copias de seguridad y cada mensaje
   reescribiría las identidades.
2. **Un archivo por conversación con todo dentro:** sencillo, pero con adjuntos cada cambio reescribiría muchos MiB.
3. **Un estado por conversación y sus contenidos en piezas aparte.**
4. **Una base de datos (SQLite):** otra dependencia grande, y deja restos de lo borrado en su propio archivo.

## Decisión
La alternativa 3, en la carpeta `mensajes/`:

* `<nombre>.conv` es el **estado**: contadores, claves de un solo uso y lista de mensajes. `<nombre>-<id>.pieza` es un mensaje
  sin cerrar o un envío sin acuse (este, ya cifrado para el destinatario).
* **Manda el estado.** Se escriben las piezas nuevas, después el estado de una vez, y al final se borran las piezas que
  ya no nombra. Un corte deja el estado anterior o el nuevo; lo sobrante se borra en el cambio siguiente.
* Todo va sellado con ChaCha20-Poly1305 (nonce de 96 bits al azar) y el nombre del archivo autenticado. El estado, con una clave derivada (HKDF) de la
  clave del almacén; **cada pieza, con su propia clave al azar, que solo está en el estado**. Al cerrar un mensaje
  desaparece su clave: aunque Windows no deje borrar el archivo (por ejemplo, porque lo tiene abierto el antivirus),
  ya no se puede abrir. El nombre es un HMAC de las dos huellas: no dice quiénes son.
* Se usa el turno exclusivo del almacén y se comprueba que el estado no ha cambiado desde que se leyó.
* **No entra en las copias de seguridad.** Tras restaurar hace falta una tarjeta nueva.
* El archivo para el otro se escribe entero, se guarda el estado y solo entonces se publica con su nombre. Si falla ese
  último paso, el mensaje consta como pendiente y se puede volver a crear idéntico.
* Al iniciar sesión, y en cada uso, se borran las claves caducadas y las de identidades revocadas o eliminadas.
* El registro de eventos anota la operación y su resultado, sin huellas ni contenido.
* La cuenta de operador no puede usar los mensajes: no tiene la clave del almacén.

## Consecuencias
* Las cuentas de usuario y de administrador de una misma carpeta comparten las conversaciones, igual que las identidades.
* Quien vea la carpeta sabe cuántas conversaciones hay, cuántos mensajes tienen sin cerrar o sin acuse, y sus tamaños
  aproximados.
* Quien copie la carpeta entera y la restaure recupera claves ya gastadas. No se puede detectar sin un contador fuera del
  equipo (un token o un TPM).
* Lo borrado puede seguir físicamente en un SSD o en un USB. Para leer un mensaje cerrado harían falta los restos de su pieza,
  los de un estado antiguo **y** la credencial. Cifrar el disco completo reduce ese riesgo.

## Validación
Pruebas ST-17 a ST-23 en `crates/crypton-core/tests/messages.rs` y las del almacén en `crates/crypton-keystore/src/messages.rs`.
