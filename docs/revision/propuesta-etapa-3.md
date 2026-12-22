# Propuesta de diseño: etapa 3, comunicaciones (D-05)

Fecha: 2026-12-22. Estado: **propuesta, pendiente de las decisiones del autor (§ 10).** No hay nada
programado. Al aceptarla se convertirá en un ADR y en una especificación con vectores fijos.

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
el análisis formal (§ 8) va **antes** de guardar mensajes reales.

## 4. Claves de recepción

* **De un solo uso.** Cada mensaje y cada acuse llevan claves nuevas para el otro, hasta tener 8 disponibles. Se dan
  a un contacto concreto y se borran al usarlas o a los 90 días. Las que viajan en un mensaje sin acuse no
  se cuentan como entregadas, para que una pérdida no deje sin claves al otro.
* **De tarjeta.** Para el primer mensaje se exporta una *tarjeta de contacto*: el documento de identidad más una clave
  de recepción reutilizable, firmada y con caducidad de 30 días. Hasta que caduca y se borra, los mensajes
  cifrados para ella no tienen secreto adelantado.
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
* **Todo o nada:** guardar el mensaje, anotar que se recibió y borrar su clave es una sola escritura. Si se corta la luz,
  o está todo hecho o se puede repetir.
* **Tamaño:** el contenido se rellena para que el tamaño diga poco de él.

**Sesión** (RF-18): es el estado de la conversación. *Iniciada* (enviado el primer mensaje) → *establecida* (hay acuse:
los dos han demostrado tener sus claves) → *cerrada* (a mano o por revocación).

## 6. Dónde va cada cosa

* `crypton-protocol` (nuevo; ya previsto en la prueba de arquitectura): formato del mensaje, reglas y máquina de
  estados. Sin disco y sin claves de identidad.
* `crypton-core`: une el protocolo con CRP, el almacén y el disco.
* Datos: una carpeta `mensajes/` con cada conversación sellada con la clave del almacén, también con quién se habla.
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
* **Equipo infectado:** ve los mensajes mientras los lees.
* **Borrado físico:** en un USB o SSD, borrar un archivo no garantiza que desaparezca. Quien tenga una copia antigua del
  almacén **y** la credencial recupera las claves que hubiera en ese momento.
* **Mensajes que decidas conservar:** el secreto adelantado protege el tráfico, no tu historial.
* **Negar la autoría:** la firma permite al destinatario demostrar a otros que lo escribiste. Signal lo evita; aquí se
  prefiere una autenticación más simple de comprobar.
* **Una identidad en dos instalaciones a la vez:** cada una tendría claves distintas. Se detecta y se avisa; no se admite.
* **Quien vigile el transporte** sabe cuándo y por dónde pasa un contenedor.

## 8. Análisis formal

Un modelo en **ProVerif o Tamarin** del envío, el primer contacto y el acuse, con un atacante que controla el
transporte y puede robar claves. Debe demostrar: secreto, autenticación mutua, secreto adelantado, que un mensaje no se
acepta dos veces y que un acuse solo existe si el mensaje se recibió. Se guarda en el repositorio.

Un modelo comprueba el diseño, no el código: no sustituye a la revisión externa, que se hará al final de la etapa 4.

## 9. Orden de trabajo

| Paso | Resultado | Se da por bueno cuando |
|---|---|---|
| 3.1 | Especificación y modelo formal | El modelo demuestra las propiedades de § 8 |
| 3.2 | `crypton-protocol` con vectores fijos | Pruebas de propiedades y *fuzzing*; mismos vectores en Windows, Linux y ARM |
| 3.3 | Almacén de mensajes y núcleo | Cortes a mitad, repetición, desorden, copia restaurada y token simulado |
| 3.4 | Órdenes de la CLI | Dos instalaciones conversan solo con archivos |
| 3.5 | Pantalla de mensajes en el escritorio | Capturas en español e inglés, claro y oscuro |

Pruebas de seguridad nuevas: ST-17 repetición, ST-18 destinatario cambiado, ST-19 acuse falso, ST-20 clave de un solo
uso irrecuperable tras abrir, ST-21 almacén devuelto a un estado anterior, ST-22 remitente revocado.

**Prueba de salida** (memoria, cap. 14): especificación del protocolo y prototipo interoperable.

## 10. Decisiones del autor

| Nº | Decisión | Recomendación |
|---|---|---|
| 1 | Protocolo (D-05) | **B:** CRP con claves de un solo uso |
| 2 | Si no queda clave de recepción válida | **No enviar** y pedir una tarjeta nueva. La alternativa es enviar con un aviso, sin secreto adelantado |
| 3 | Historial | **Conservarlo sellado** hasta que lo borres, con caducidad opcional por conversación. La alternativa más estricta es borrar cada mensaje al cerrarlo |
| 4 | Grupos y conexión en directo | **Fuera de la primera versión.** Para varias personas se enviaría una copia a cada una; MLS se reconsiderará si algún día hay un servidor |

Plazos y cantidades (8 claves, 30 y 90 días) son provisionales y se revisarán con el uso.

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
