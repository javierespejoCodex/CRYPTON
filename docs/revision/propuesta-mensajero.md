# Propuesta de diseño: el mensajero (paso 3.7)

Fecha: 2026-12-23. Estado: **aceptada por el autor el 2026-12-23**, con las cinco recomendaciones del § 10
([ADR-0023](../adr/0023-mensajero-aparte-y-aislado.md)). No hay nada programado.

El mensajero es un programa opcional, separado de CRYPTON, que lleva archivos `.crp` ya cifrados de un equipo a otro por
internet. Hoy eso se hace a mano, por correo, con un USB o en una carpeta compartida.

## 1. Qué tiene que cumplir

| Requisito | Origen |
|---|---|
| Sin servidor central obligatorio | RNF-01 |
| La aplicación con las claves no se conecta a nada | ADR-0020 |
| No sabe abrir los mensajes ni quién es quién en CRYPTON | ADR-0020 |
| No enseña a terceros quién habla con quién, hasta donde se pueda | Límite reconocido en la propuesta de la etapa 3 |
| Sin gastos | Criterio del autor |
| Si falla o falta, todo sigue funcionando con archivos | RNF-01 |

El contenido **no** depende del mensajero: ya va cifrado y firmado, con claves de un solo uso
([especificación](../specs/mensajes-v0.1.md)). Lo que se juega aquí son los metadatos (quién, cuándo y cuánto), la
disponibilidad y no abrir una puerta de entrada al equipo.

## 2. Alternativas

Datos consultados el 2026-12-23 en las páginas oficiales de cada proyecto (ver *Fuentes*).

| | A. Carpeta compartida | B. Red local | C. Servicios *onion* de Tor | D. `iroh` (QUIC directo) | E. Servidor propio |
|---|---|---|---|---|---|
| Quién ve que os escribís | El proveedor de la carpeta | Quien esté en la red | Nadie ve las dos puntas a la vez; el operador de red ve que usas Tor | Los repetidores ven las direcciones IP y qué parejas se conectan | El servidor |
| El otro ve tu dirección IP | No | Sí | No | Sí, si la conexión es directa | No |
| Necesita terceros | Sí | No | La red Tor, pública y gratuita | Repetidores y búsqueda de direcciones | Alguien que lo pague y lo cuide |
| Los dos encendidos a la vez | No | Sí | Sí | Sí | No |
| Atraviesa *routers* domésticos | Sí | No aplica | Sí | Casi siempre | Sí |
| Código nuevo | Ninguno | Poco | Poco: Tor va aparte | Bastante, dentro del programa | Mucho |

**Descartadas:**
* **D:** cómoda y rápida, pero revela lo que se quiere ocultar. Además, sus repetidores públicos y gratuitos no ofrecen garantías y se
  describen como adecuados para desarrollo.
* **E:** cuesta dinero, hay que mantenerlo y concentra en un punto quién habla con quién.
* **B:** se podría añadir más tarde; no resuelve el caso normal, que es a distancia.
* **Usar SimpleX:** oculta bien los metadatos, pero su biblioteca es AGPL-3.0 y es un sistema de mensajería completo, no un
  transporte de archivos.

## 3. Recomendación: C, y A cuando no coincidáis

Cada mensajero publica una dirección *onion* y entrega directamente en la del otro. Es el mismo enfoque que usa Briar por
internet.

* **Nadie en medio** guarda los mensajes ni conoce las dos puntas. No hay que abrir puertos en el *router*.
* **Los dos equipos tienen que estar encendidos a la vez.** Si no, el archivo espera en el equipo de quien envía. Para no depender de ello:
  * seguir usando la carpeta compartida, o
  * poner el mensajero en un equipo propio siempre encendido, como una Raspberry Pi. No hace falta otro programa: como no
    tiene claves, ese equipo hace de buzón y solo guarda archivos cifrados.

**Se usa el programa `tor` oficial, en un proceso aparte.** Arti, la versión en Rust, sería más cómoda de integrar, pero su
documentación avisa de que no se debe esperar privacidad al *alojar* servicios *onion* con ella. Se revisará más adelante.

**CRYPTON no distribuye `tor`.** Solo la rama 0.4.9 ha publicado 13 versiones entre febrero y noviembre de 2026, varias de
seguridad: una copia metida en nuestros paquetes se quedaría anticuada. El usuario lo instala desde el Proyecto Tor, que lo publica firmado para
Windows y Linux. El mensajero muestra la versión y no arranca con una anterior a la mínima.

## 4. Separarlo de verdad

La propuesta de la etapa 3 decía que atacar el mensajero desde la red «solo consigue archivos cifrados». **Eso no se cumple
solo por ser otro programa.** Si corre con el mismo usuario que CRYPTON, quien lo controle puede copiar el almacén, leer el teclado o
cambiar programas. Hay tres niveles:

| Nivel | Cómo | Qué consigue quien controle el mensajero |
|---|---|---|
| 1. Otro equipo | [Modo de dos equipos](../user-guide/dos-equipos.md): el mensajero va en el conectado | Archivos cifrados y con quién hablas |
| 2. Mismo equipo, encerrado | Contenedor de aplicación de Windows (AppContainer), o usuario propio con aislamiento de `systemd` en Linux; también `tor` | Lo mismo, salvo que rompa además el aislamiento del sistema |
| 3. Mismo equipo y mismo usuario | Sin más medidas | **Todo lo que pueda tu usuario** |

**Se propone admitir solo los niveles 1 y 2.** Si no puede encerrarse, el mensajero no arranca, salvo que el usuario declare que en ese
equipo no hay claves de CRYPTON.

En el código: `crypton-mensajero` será un ejecutable propio que **no podrá depender de ningún módulo con claves** (`core`,
`keystore`, `auth`, `identity`, `protocol`). Lo impedirá la prueba de arquitectura. La regla contraria también: ni la CLI ni el escritorio
podrán depender de él ni de bibliotecas de red.

## 5. Cómo funciona

```
CRYPTON  ──▶  salida/<alias>/*.crp  ──▶  mensajero ─ tor ═══ red Tor ═══ tor ─ mensajero  ──▶  entrada/<alias>/*.crp  ──▶  CRYPTON
(claves, sin red)                        (red, sin claves)                                                       (a mano)
```

CRYPTON y el mensajero **solo comparten dos carpetas**. No se hablan entre sí.

### Emparejar

1. Tu mensajero crea, **para cada contacto, una dirección *onion* distinta** y una *invitación*: dirección, clave de acceso
   de Tor (X25519) y un *pase* de 32 bytes al azar.
2. La invitación se manda como adjunto **dentro de un mensaje de CRYPTON**, llevado como hasta ahora. Así llega cifrada y firmada.
3. El otro la importa en su mensajero con un alias y hace lo mismo hacia ti.

* Una dirección por contacto permite cortar con uno sin afectar a los demás, y evita que dos contactos descubran, comparando
  direcciones, que hablan con la misma persona.
* La invitación solo permite **dejar** archivos. No da acceso a lo recibido ni sirve para hacerse pasar por nadie: quién escribe
  lo decide la firma que comprueba CRYPTON.

### Entregar

Una conexión por archivo; después se cierra. Enteros en *big-endian*:

```
petición  = "CRMT" ‖ 00 01 ‖ pase (32) ‖ tamaño (8) ‖ SHA-256 (32)
respuesta = 1 byte: 0 envía · 1 ya lo tengo · 2 lleno, más tarde · 3 rechazado
archivo   = los bytes anunciados, solo si la respuesta fue 0
final     = 1 byte: 0 guardado en disco · 3 rechazado
```

* **El pase se comprueba antes que nada**, en tiempo constante. Sin pase válido se cierra sin responder.
* **De la red no se acepta ningún nombre:** el archivo recibido se llama `<fecha>-<8 hex al azar>.crp`.
* Solo se mira que empiece como un contenedor CRP y que el resumen coincida. **No se interpreta nada más.**
* Se escribe en un temporal y se publica entero, como hace CRYPTON.
* **Límites por contacto,** provisionales: el tamaño máximo de un mensaje de CRYPTON, 64 archivos y 256 MiB en espera, una conexión a la
  vez y plazos cortos.
* Al recibir «guardado» o «ya lo tengo», se borra de `salida/`. **No es un acuse:** solo vale el de CRYPTON, que va
  firmado. Si el otro miente o pierde el archivo, el mensaje sigue «sin confirmar» y se vuelve a guardar desde CRYPTON.
* Los reintentos se espacian, con esperas al azar de entre 1 y 30 minutos.

### Abrir

**CRYPTON no abre solo lo que llega.** El usuario pulsa *Abrir archivo recibido…*, como ahora. Si fuera automático, cualquier contacto
podría hacer trabajar al programa con claves cuando quisiera.

### Cambios necesarios en CRYPTON

Uno, sin red: poder asignar a cada contacto una **carpeta de salida**, guardada sellada en su conversación. Sin eso, los archivos de un
grupo, que tienen nombres neutros, habría que repartirlos a mano.

## 6. Configurar Tor sin dejar la puerta abierta

* **La autorización de clientes de Tor falla hacia abierto.** Solo se activa si carga al menos un archivo de clave válido, y los mal
  escritos se ignoran. Un error dejaría la dirección accesible a cualquiera que la conociese. Por eso:
  1. el mensajero escribe y vuelve a leer cada archivo antes de arrancar `tor`;
  2. al arrancar, **intenta conectarse a sí mismo sin la clave, y si lo consigue se detiene**;
  3. el pase (§ 5) protege aunque lo anterior falle.
* **Quitar a un contacto** borra su dirección y reinicia `tor`: quitar solo su clave no tiene efecto hasta ese reinicio.
* `tor` no abre el puerto de control. Donde se puede (Linux), sus puertos locales son *sockets* de archivo con permisos. En Windows son puertos de
  `127.0.0.1`, a los que llega cualquier programa del equipo: el pase evita que dejen archivos.
* El mensajero solo sabe conectarse a direcciones `.onion` de su lista. No hay forma de pedirle otra cosa.
* Se activan los límites de Tor contra avalanchas de conexiones.

## 7. Amenazas

| Amenaza | Respuesta | Lo que queda |
|---|---|---|
| Leer los mensajes en tránsito | Van cifrados por CRYPTON; Tor añade otra capa | — |
| Saber con quién hablas, vigilando tu conexión | Solo se ve que usas Tor, cuándo y cuánto | Quien vigile **las dos** puntas puede relacionarlas por el momento y el tamaño |
| Tomar el control del mensajero o de `tor` desde la red | Sin claves, encerrado (§ 4), formato mínimo y *fuzzing* | Ve la lista de contactos y puede borrar o retener archivos |
| Llegar a CRYPTON con un `.crp` malicioso | Ya es el caso de hoy: el lector de CRP y de mensajes tiene *fuzzing*, y no se abre solo | Un fallo desconocido en ese lector |
| Un desconocido encuentra la dirección | Clave de acceso de Tor y pase | — |
| Un contacto llena el disco o repite archivos | Límites por contacto; los repetidos se reconocen por su resumen | Puede agotar su propio cupo |
| Borrar, retener o repetir archivos | Acuse firmado, contador y claves de un solo uso de CRYPTON | No se puede impedir la pérdida, solo notarla |
| Robo de una invitación | Solo permite dejar archivos, que CRYPTON rechazará | Hay que rehacerla, y mientras tanto puede gastar el cupo de ese contacto |
| Robo del equipo con el mensajero | No hay claves de CRYPTON ni mensajes legibles | **La lista de direcciones y alias está sin cifrar:** conviene cifrar el disco y usar alias neutros |
| `tor` falsificado o antiguo | Se descarga firmado; versión mínima | La firma la tiene que comprobar el usuario |
| Ordenador cuántico futuro | El contenido usa X-Wing | No consta que toda la conexión *onion* sea post-cuántica: los metadatos grabados hoy podrían revelarse |

**Límites que hay que decir en la aplicación:**
* **Tus contactos saben cuándo estás conectado:** pueden probar tu dirección.
* **Usar Tor se nota** y en algunas redes está bloqueado o llama la atención. Donde sea un riesgo, usa archivos.
* Los tamaños van redondeados, no ocultos. Un mensaje a un grupo se ve como varios envíos seguidos.
* No protege de un equipo infectado mientras escribes o lees.

## 8. Pruebas

| Prueba | Comprueba |
|---|---|
| ST-28 | Sin pase, o con uno falso, no se responde ni se escribe nada |
| ST-29 | Un archivo de autorización dañado impide arrancar; una dirección abierta detiene el programa |
| ST-30 | Nombres, tamaños y cortes maliciosos: nada fuera de `entrada/<alias>/`, ni archivos a medias |
| ST-31 | Los límites por contacto se respetan y no afectan a los demás |
| ST-32 | Encerrado, no puede leer el almacén de CRYPTON ni escribir fuera de sus carpetas |
| ST-33 | Un corte en cualquier momento no pierde ni duplica archivos |
| Arquitectura | El mensajero no depende de módulos con claves; CRYPTON no depende de la red |

El formato de entrega tendrá *fuzzing*. En el CI se prueba sin internet, con una conexión simulada. La prueba con la red Tor real
se hace a mano, con dos equipos.

## 9. Orden de trabajo, si se aprueba

| Paso | Resultado | Se da por bueno cuando |
|---|---|---|
| M1 | Carpeta de salida por contacto en CRYPTON | Un mensaje a un grupo queda repartido sin intervención |
| M2 | Formato de entrega y colas, con conexión simulada | ST-28, 30, 31 y 33, y *fuzzing* |
| M3 | Aislamiento en Windows y Linux | ST-32 en los dos sistemas |
| M4 | Unión con `tor` y emparejamiento | ST-29, y dos equipos reales conversan |
| M5 | Guía y avisos | Los límites del § 7 figuran en la guía y en el programa |

**M3 va antes de conectar nada a la red.** Si el aislamiento no resultara viable en Windows, allí solo se admitiría en un
equipo sin claves.

## 10. Decisiones del autor

| Nº | Decisión | Recomendación |
|---|---|---|
| 1 | Transporte | **Tor,** y carpeta compartida cuando no coincidáis |
| 2 | Aislamiento | **Obligatorio.** Sin él, solo en un equipo sin claves |
| 3 | Quién aporta `tor` | **El usuario, desde el Proyecto Tor.** Incluirlo sería más cómodo, pero obligaría a publicar una versión de CRYPTON con cada fallo de Tor |
| 4 | Abrir lo recibido | **Siempre a mano** |
| 5 | Cuándo programarlo | **Después de la etapa 4 y de la revisión externa.** La prueba de salida de la etapa 3 (especificación y prototipo interoperable) no lo necesita, y es lo primero que expondría el proyecto a internet. M1 no usa red y se puede adelantar |

Las cantidades (64 archivos, 256 MiB, 1–30 minutos) son provisionales.

## Fuentes

* Tor: [autorización de clientes](https://community.torproject.org/onion-services/advanced/client-auth/),
  [manual](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/doc/man/tor.1.txt) (`HiddenServiceDir`, `HiddenServicePort`),
  [notas de versión](https://gitlab.torproject.org/tpo/core/tor/-/blob/main/ReleaseNotes) y [descargas](https://www.torproject.org/download/tor/).
* Arti: [servicios *onion*, limitaciones](https://gitlab.torproject.org/tpo/core/arti/-/blob/main/doc/OnionService.md).
* `iroh`: [repetidores](https://docs.iroh.computer/concepts/relays). Lo que ven los repetidores procede de un
  [comentario de sus autores](https://news.ycombinator.com/item?id=48542480), no de su documentación.
* [Briar: cómo funciona](https://briarproject.org/how-it-works/).
* SimpleX: [revisión de Trail of Bits](https://trailofbits.com/library/simplex-chat/) y
  [licencia](https://en.wikipedia.org/wiki/SimpleX_Chat).
