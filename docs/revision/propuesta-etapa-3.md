# Propuesta de diseño: etapa 3, comunicaciones (D-05)

Fecha: 2026-12-22. Estado: **aceptada por el autor el 2026-12-22** en su segunda versión
([ADR-0020](../adr/0020-mensajes-con-claves-de-un-solo-uso.md)). Manda la
[especificación](../specs/mensajes-v0.1.md); este documento queda como justificación. Diferencia: las tarjetas son para un
contacto concreto, así que no hay solicitudes de remitentes desconocidos (§ 5).

## 1. Qué hay que conseguir

La memoria técnica (cap. 12) pide mensajes entre dos instalaciones, **sin servidor obligatorio** y
transportables por cualquier medio, también en un USB:

| Función | Requisito |
|---|---|
| Identificar al destinatario por una huella comprobada | RF-02 |
| Autenticación mutua, sesiones y secreto adelantado «cuando el canal lo permita» | RF-13, RF-18 |
| Mensajes cifrados, autenticados y protegidos contra repetición | RF-13 |
| Acuse de recibo autenticado y vinculado al mensaje | RF-18 |
| Llevar revocaciones de una instalación a otra | RF-08 |
| Funcionar sin conexión | RNF-01 |

Para cerrar D-05 pide revisar los estándares y un **análisis formal**. El diseño propio debe limitarse al
empaquetado y a las políticas.

**Dos palabras que importan:**
* **Secreto adelantado:** quien robe hoy tus claves no puede leer los mensajes que ya abriste.
* **Recuperación tras un robo de claves:** quien las copió una vez deja de poder leer los mensajes
  posteriores al siguiente intercambio, si ya no tiene acceso.

Los contenedores CRP no dan ninguna de las dos respecto al destinatario: se cifran siempre para la misma clave.

## 2. Alternativas

Datos comprobados el 2026-12-22 en los registros y repositorios oficiales.

| | A. CRP tal cual (tipo HPKE) | B. CRP con claves de un solo uso | C. Double Ratchet (`vodozemac`) | D. MLS (`openmls`) |
|---|---|---|---|---|
| Secreto adelantado | No (tampoco HPKE: RFC 9180 § 9.7.4) | Sí | Sí | Sí |
| Recuperación tras robo | No | Sí, con cada ida y vuelta | Sí, con cada ida y vuelta | Sí, con cada cambio del grupo |
| Mensajes perdidos o desordenados | Sin problema | Sin problema | Los tolera, con límites | Los cambios de grupo necesitan un orden común (RFC 9750 § 5.2) |
| Post-cuántico | Sí (X-Wing, ya integrado) | Sí (el mismo) | No consta en su documentación | En borrador (`draft-ietf-mls-pq-ciphersuites-08`) |
| Clave de identidad en un token | Sí | Sí | Solo si su biblioteca lo permite | Solo la de firma |
| Auditoría de la biblioteca | — | — (usa lo que ya hay) | Una, de 2022 | Una; un fallo grave de autenticación corregido en 2026 (0.7.2) |
| Licencia | — | — | Apache-2.0 | MIT |
| Código nuevo sensible | Muy poco | Gestión de claves de un solo uso | Integración y vínculo con las identidades | Integración, estado de grupo y conflictos |

**Descartadas de entrada:**
* **`libsignal`** (PQXDH y el trinquete post-cuántico SPQR): es lo más avanzado, pero tiene licencia AGPL-3.0 y sus
  autores dicen que el uso fuera de Signal no está soportado. Además, PQXDH cuenta con un servidor que reparte
  las claves de un solo uso.
* **MLS sin servidor:** los dos borradores que lo intentan (`draft-kohbrok-mls-dmls` y
  `draft-xue-distributed-mls`) están caducados.

## 3. Recomendación: B

Cada mensaje va dentro de **dos contenedores CRP 1.0, uno dentro de otro**:

```
contenedor exterior   para la clave de identidad del destinatario; sin firma
└─ contenedor interior   para una clave de recepción de un solo uso; firmado por el remitente
   └─ mensaje
```

* **La clave de recepción** es un par X-Wing que crea el destinatario y entrega antes al remitente. Su parte privada
  se borra al abrir el mensaje: ahí está el secreto adelantado.
* **Hacen falta las dos claves.** Robar la de identidad no basta, porque falta la de un solo uso. Copiar el almacén
  tampoco si la identidad está en un token (ADR-0019).
* **No hay criptografía nueva:** se usa CRP dos veces. Un tipo de entrada que combinara las dos claves ahorraría
  espacio, pero sería una construcción propia que analizar.
* **Desde fuera solo se ve un contenedor CRP sin firma:** ni remitente, ni destinatario, ni que es un
  mensaje (aunque el tamaño puede dar pistas).
* **Siempre con la suite híbrida.** No se negocia, así que no se puede forzar una más débil. Quien tenga una
  identidad v0 tendrá que renovarla para usar mensajes.

**Lo que se paga:** unos 4 KiB más por mensaje y ser un protocolo propio, aunque hecho con piezas conocidas. Por eso
el análisis formal (§ 10) va **antes** de guardar mensajes reales.

## 4. Claves de recepción

* **De un solo uso.** Cada mensaje y cada acuse llevan claves nuevas para el otro, hasta tener 8 disponibles. Se dan
  a un contacto concreto y se borran al usarlas o a los 90 días. Las que viajan en un mensaje sin acuse no
  se cuentan como entregadas, para que una pérdida no deje sin claves al otro.
* **También en el primer mensaje.** Para empezar se exporta una *tarjeta personal* para un contacto concreto: el documento
  de identidad más 8 claves de un solo uso, todo firmado. No hay claves reutilizables, así que el secreto adelantado
  existe desde el primer mensaje. Si la misma tarjeta se da a dos personas, el segundo mensaje con la misma clave
  no se podrá abrir y se avisará de por qué.
* **Si no queda ninguna válida,** no se envía (decisión 2).
* **Nunca entran en la copia de seguridad:** si estuvieran, no serían de un solo uso. Al restaurar una copia, los
  mensajes en camino no se podrán abrir y el otro tendrá que reenviarlos.

## 5. Contenido y reglas

El mensaje firmado contiene: versión, tipo, conversación (16 bytes al azar), identificador, contador, huellas del
**remitente y del destinatario**, clave de recepción usada, fecha, caducidad, acuses, claves nuevas y contenido.

| Tipo | Contenido |
|---|---|
| Texto | Texto y, si se quiere, archivos adjuntos |
| Acuse | SHA-256 de los contenedores interiores recibidos; uno puede cubrir varios. No genera otro acuse |
| Aviso | Registro o lista de revocación, o cambio de identidad; se comprueba igual que si llegara en un archivo |

**Al recibir** se comprueba, en este orden y sin mostrar nada antes: los dos contenedores y la firma; que el firmante es
el remitente declarado, conocido y no revocado; que el destinatario declarado es quien lo abre; caducidad, y
que no sea repetido.

* **Orden:** se aceptan mensajes desordenados. Si falta uno, se avisa («falta el mensaje 4»).
* **Rechazo:** se descarta sin responder al remitente y queda en el registro de eventos, sin contenido.
* **Remitente desconocido:** queda como solicitud, con su huella, hasta que lo aceptes.
* **Acuse** significa «llegó y se verificó», no «se ha leído».
* **Todo o nada:** sellar el mensaje, anotar que se recibió y borrar su clave es una sola escritura. Si se corta la luz,
  o está todo hecho o se puede repetir.
* **Tamaño:** el contenido se rellena para que el tamaño diga poco de él.
* **No se conserva nada por defecto.** El remitente no guarda el texto enviado y no puede volver a abrirlo; solo queda
  el contenedor cifrado hasta el acuse, por si hay que reenviarlo. El destinatario ve el mensaje al abrirlo; hasta
  que lo cierra queda sellado en su almacén, por si se corta la luz, y al cerrarlo se borra. Conservar uno es un acto expreso, mensaje a mensaje, y se avisa de lo que supone.

**Sesión** (RF-18): es el estado de la conversación. *Iniciada* (enviado el primer mensaje) → *establecida* (hay acuse:
los dos han demostrado tener sus claves) → *cerrada* (a mano o por revocación).

## 6. Dónde va cada cosa

* `crypton-protocol` (nuevo; ya previsto en la prueba de arquitectura): formato del mensaje, reglas y máquina de
  estados. Sin disco y sin claves de identidad.
* `crypton-core`: une el protocolo con CRP, el almacén y el disco.
* Datos: una carpeta `mensajes/` con el estado de cada conversación (contadores, claves de recepción, envíos sin acuse y lo
  que se haya decidido conservar), sellado con la clave del almacén.
* **CRYPTON no abre conexiones de red.** Lee y escribe archivos que se llevan en un USB, por correo o en una carpeta
  compartida.
* La cuenta de operador no podrá leer ni enviar mensajes.

## 7. Amenazas y límites

| Amenaza | Respuesta |
|---|---|
| Copiar o reenviar un mensaje antiguo | Clave ya borrada, identificador y contador |
| Presentar a otro un mensaje dirigido a ti | El destinatario va dentro de lo firmado |
| Falsificar un acuse | Va firmado y ligado al resumen del mensaje |
| Robo del almacén y de la credencial | Los mensajes borrados no se recuperan descifrando el tráfico guardado |
| Ordenador cuántico futuro | X-Wing en las dos capas; las firmas siguen siendo clásicas |
| Remitente revocado | Se rechaza cuando llega la revocación; antes, no se puede saber |

**Lo que no cubre:**
* **Equipo infectado:** ve lo que escribes o lees en él en ese momento, y puede enviar mensajes en tu nombre (§ 8).
* **Borrado físico:** en un USB o SSD, borrar un archivo no garantiza que desaparezca. Quien tenga una copia antigua del
  almacén **y** la credencial recupera las claves que hubiera en ese momento.
* **Mensajes que decidas conservar:** el secreto adelantado protege el tráfico, no lo que guardas.
* **Negar la autoría:** la firma permite al destinatario demostrar a otros que lo escribiste. Signal lo evita; aquí se
  prefiere una autenticación más simple de comprobar.
* **Una identidad en dos instalaciones a la vez:** cada una tendría claves distintas. Se detecta y se avisa; no se admite.
* **Quien vigile el transporte** sabe cuándo y por dónde pasa un contenedor.

## 8. Si el equipo está infectado

Objetivo del autor: que un atacante dentro del equipo **no lea los mensajes ya enviados** y, si se puede, tampoco los que
se están enviando. Hay que separar tres momentos.

| Momento | ¿Puede leerlo un programa malicioso? |
|---|---|
| **Ya enviado o ya leído y cerrado,** antes de la infección | **No:** no hay texto guardado y la clave está borrada. Queda el límite del borrado físico (§ 7) |
| **En camino** | **No** en el transporte. En el equipo del **destinatario** infectado, sí cuando se abra, o antes si roba el almacén y la credencial. Con la identidad en un token, solo mientras el token esté conectado y desbloqueado |
| **Mientras se escribe o se lee** en ese equipo | **Sí.** Ningún programa puede impedirlo: el atacante ve el teclado, la pantalla y la memoria igual que CRYPTON |

Al limpiar el equipo, cambiar la credencial y renovar la identidad, el atacante pierde el acceso a lo que venga después.

**La única protección real para el tercer caso es no escribir en ese equipo.** Se propone el *modo de dos equipos*:

```
equipo limpio, sin red          equipo con internet (quizá infectado)
escribe, cifra, abre y lee  ──▶  solo lleva el archivo .crp ya cifrado
```

* No exige nada nuevo al protocolo: el equipo conectado no tiene claves ni CRYPTON.
* El equipo limpio puede ser un portátil sin red o este mismo PC **arrancado desde un USB con un Linux limpio**, que no carga
  el sistema infectado. No protege si lo alterado es el firmware o el hardware.
* El USB que va de uno a otro es una vía de contagio. CRYPTON solo abre los `.crp` y no ejecuta nada de él. Para
  mensajes cortos se estudiará pasarlos con códigos QR, sin enchufar nada.
* Para que un mensaje esté protegido de punta a punta, **los dos** extremos tienen que hacerlo.
* Es la función que tendrá el CRYPTON Terminal (etapa 7).

**Medidas que ayudan, pero no lo impiden,** y así se dirá en la aplicación:
* Pedir a Windows que excluya la ventana de las capturas de pantalla. La interfaz ya lo permite; en Linux, no.
* Texto del mensaje oculto hasta pedirlo, sin autoguardado, sin borradores en disco y sin botón de copiar.
* Borrar el texto de la memoria al enviar o cerrar, hasta donde la interfaz lo permite.
* Sin vista previa de adjuntos: se guardan donde se indique y se avisa de que ahí quedan sin cifrar.

## 9. Grupos y envío directo

**Grupos: sí, con una copia para cada persona.** Un mensaje al grupo son tantos mensajes individuales como
miembros, cada uno con sus claves de un solo uso. La protección es la misma que entre dos personas y sacar a alguien es dejar de
enviarle. La lista de miembros va firmada en cada mensaje, para que todos vean quién lo recibe.
* Máximo propuesto: 16 personas. El coste crece con cada una.
* El remitente podría mandar textos distintos a cada miembro: cada mensaje lleva el resumen del texto común, y dos miembros
  que lo comparen lo descubrirían, pero no es automático.

**Envío directo: sí, pero fuera de CRYPTON.** Un programa aparte, `crypton-mensajero`, mueve archivos `.crp` ya cifrados
entre equipos.
* Diseño: [propuesta del mensajero](propuesta-mensajero.md). Corrige el punto siguiente: ser otro programa no basta si corre con el
  mismo usuario; además hay que aislarlo.
* No tiene claves ni credencial y la prueba de arquitectura le impide usar el núcleo y el almacén. Si lo atacan
  desde la red, solo consiguen archivos cifrados. **La aplicación con las claves sigue sin conectarse a nada.**
* Límite: quien vigile la red sabe qué equipos hablan y cuándo.
* Queda para un diseño propio (cómo se encuentran los equipos y si hace falta un intermediario), después de que
  funcionen los mensajes por archivo. Mientras tanto sirve una carpeta compartida.

## 10. Análisis formal y orden de trabajo

Un modelo en **ProVerif o Tamarin** del envío, el primer contacto y el acuse, con un atacante que controla el
transporte y puede robar claves. Debe demostrar: secreto, autenticación mutua, secreto adelantado, que un mensaje no se
acepta dos veces y que un acuse solo existe si el mensaje se recibió. Se guarda en el repositorio.

Un modelo comprueba el diseño, no el código: no sustituye a la revisión externa, que se hará al final de la etapa 4.

| Paso | Resultado | Se da por bueno cuando |
|---|---|---|
| 3.1 | Especificación y modelo formal | El modelo demuestra esas propiedades |
| 3.2 | `crypton-protocol` con vectores fijos | Pruebas de propiedades y *fuzzing*; mismos vectores en Windows, Linux y ARM |
| 3.3 | Almacén de mensajes y núcleo | Cortes a mitad, repetición, desorden, copia restaurada y token simulado |
| 3.4 | Órdenes de la CLI | Dos instalaciones conversan solo con archivos |
| 3.5 | Pantalla de mensajes en el escritorio y guía del modo de dos equipos | Capturas en español e inglés, claro y oscuro |
| 3.6 | Grupos | Altas, bajas y mensajes perdidos con tres instalaciones |
| 3.7 | Diseño del mensajero | Documento con amenazas propias, antes de programarlo |

Pruebas de seguridad nuevas: ST-17 repetición, ST-18 destinatario cambiado, ST-19 acuse falso, ST-20 clave de un solo
uso irrecuperable tras abrir, ST-21 almacén devuelto a un estado anterior, ST-22 remitente revocado, ST-23 ningún texto
enviado, ni leído y cerrado, aparece en disco o se puede abrir con el almacén desbloqueado.

**Prueba de salida** (memoria, cap. 14): especificación del protocolo y prototipo interoperable.

## 11. Decisiones del autor

| Nº | Decisión | Recomendación |
|---|---|---|
| 1 | Protocolo (D-05) | **B:** CRP con claves de un solo uso |
| 2 | Si no queda clave de recepción válida | **No enviar** y pedir una tarjeta nueva. La alternativa es enviar con un aviso, sin secreto adelantado |
| 3 | Historial | **No conservar nada** salvo lo que se marque expresamente. Es lo que pide el objetivo del autor (§ 8) |
| 4 | Equipo infectado | **Modo de dos equipos** para lo delicado, y las medidas de ayuda en el resto |
| 5 | Grupos | **Una copia para cada miembro,** después de los mensajes entre dos |
| 6 | Envío directo | **En un programa aparte sin claves,** con su propio diseño |

Plazos y cantidades (8 claves, 90 días, 16 personas) son provisionales y se revisarán con el uso.

## Fuentes

* [RFC 9180, HPKE](https://www.rfc-editor.org/rfc/rfc9180.html), § 9.7.
* [RFC 9420, MLS](https://www.rfc-editor.org/rfc/rfc9420.html) y [RFC 9750, arquitectura de MLS](https://www.rfc-editor.org/rfc/rfc9750.html), § 5.2.
* [draft-ietf-mls-pq-ciphersuites](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/),
  [draft-kohbrok-mls-dmls](https://datatracker.ietf.org/doc/draft-kohbrok-mls-dmls/) y
  [draft-xue-distributed-mls](https://datatracker.ietf.org/doc/draft-xue-distributed-mls/).
* [X-Wing, borrador 11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/).
* [PQXDH](https://signal.org/docs/specifications/pqxdh/), [SPQR](https://signal.org/blog/spqr/) y
  [análisis formal de PQXDH](https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan).
* [`libsignal`](https://github.com/signalapp/libsignal), [`vodozemac`](https://github.com/matrix-org/vodozemac) y
  [`openmls`](https://github.com/openmls/openmls);
  [fallo de OpenMLS corregido en 0.7.2](https://github.com/openmls/openmls/security/advisories/GHSA-8x3w-qj7j-gqhf).
