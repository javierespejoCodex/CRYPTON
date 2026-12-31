# Especificación de los mensajes de CRYPTON 0.1

Estado: **borrador** ([ADR-0020](../adr/0020-mensajes-con-claves-de-un-solo-uso.md)). Implementación de
referencia: `crates/crypton-protocol` y, para los archivos y el almacén, `crates/crypton-core/src/messages.rs`; la usan la CLI (`crypton message`) y la aplicación (sección *Mensajes*). Cubre conversaciones entre dos identidades y, sobre ellas, grupos (§ 8, [ADR-0022](../adr/0022-grupos-sin-estado-comun.md)).

Enteros en *big-endian*. `‖` es concatenación. `H` es SHA-256. Fechas en segundos Unix (u64). «Contenedor» es un
[CRP 1.0](crp-v1.0.md) con la suite `0x0002` y **una sola** entrada de destinatario, sin relleno de entradas.

## 1. Requisitos previos

* Las dos identidades son **v1** (con clave X-Wing). No hay versión clásica ni negociación.
* Cada parte ha importado el documento de identidad de la otra. Se recomienda haber comprobado la huella; si no, la
  aplicación avisa.

## 2. Claves de recepción

Un par X-Wing que el destinatario crea para **un contacto y un solo mensaje**. Su identificador es `H(clave pública)`.

| Límite | Valor |
|---|---|
| Claves disponibles que se procura que tenga el otro | 8. Si ya hay 8 ofrecidas sin confirmar, cada mensaje añade 2 como mucho |
| Privadas vivas por contacto, como máximo | 64. Al llegar no se ofrecen más; solo una tarjeta nueva retira las más antiguas que no conste que llegaran |
| Validez | 90 días desde que se crean |

* La privada se guarda sellada en el almacén con: contacto, fecha de creación y caducidad.
* Se borra al abrir su mensaje, al caducar, al revocar o cerrar la conversación, o al revocarse el contacto.
* **No entra en las copias de seguridad.**
* Para enviar se usa la que más tarde caduca, que es la que con más seguridad conserva el otro.
* Quien la usa para enviar la descarta **antes** de escribir el contenedor. Nunca cifra dos mensajes con la misma.
* Las claves del otro ya gastadas se recuerdan hasta 90 días después de que caduquen, por si se corrige el reloj, y no se
  vuelven a aceptar de una tarjeta. Al cerrar cuentan como gastadas todas las suyas. Al borrar una conversación se
  conservan sus identificadores (`H(clave)`), sellados y sin decir de quién eran, el mismo plazo: como
  mucho 181 días en total. Se consultan con cualquier tarjeta, aunque ya haya otra conversación empezada.
* No se usa ni se guarda una clave del otro que caduque a más de 91 días: la creó un reloj adelantado, y al corregirlo pudo
  borrarla. Si llega en un mensaje, el mensaje se lee y se avisa.

## 3. Tarjeta

Permite el primer mensaje, o seguir cuando no quedan claves. Va dirigida a **un contacto concreto**.

```
cuerpo  = "CRPC" ‖ 00 01 ‖ huella_de (32) ‖ huella_para (32) ‖ creada (8) ‖ caduca (8)
          ‖ n (1) ‖ n × clave pública X-Wing (1216)                                  (n de 1 a 8)
tarjeta = cuerpo ‖ Ed25519(sk_de, "CRYPTON/MSG/0.1/card" ‖ H(cuerpo))
```

Se acepta si la firma es de un contacto conocido y activo, `huella_para` es una identidad propia, no ha caducado y la
validez no pasa de 90 días, ni está fechada más de un día en el futuro. Las claves ya usadas se ignoran. La tarjeta no es secreta, pero revela quién se
comunica con quién: conviene enviarla cifrada.

## 4. Mensaje

```
exterior  = contenedor sin firma, para la clave X-Wing de identidad del destinatario, con:
              "CRPE" ‖ 00 01 ‖ H(clave de recepción usada) ‖ interior
interior  = contenedor firmado por el remitente, para la clave de recepción, con el cuerpo:
```

| Tamaño | Campo |
|---|---|
| 4 | `CRPM` |
| 2 | Versión: `00 01` |
| 1 | Tipo: 1 texto, 2 acuse, 3 aviso, 4 cierre, 5 texto a un grupo |
| 16 | Serie: aleatoria, la elige cada parte para los mensajes que envía |
| 8 | Contador: empieza en 1 y sube de uno en uno dentro de la serie |
| 32 + 32 | Huellas del remitente y del destinatario |
| 32 | `H(clave de recepción usada)`, igual que en el exterior |
| 8 + 8 | Creado y caduca (como mucho 90 días después) |
| 2 + 32·a | Acuses: `H(interior)` de cada mensaje recibido (0…256) |
| 1 + 1224·k | Claves de recepción nuevas: caducidad (8) ‖ clave pública (1216) (0…8) |
| 4 + t | Texto en UTF-8 (hasta 1 MiB) |
| 1 + … | Adjuntos (0…16): longitud del nombre (2) ‖ nombre ‖ tamaño (8) ‖ contenido |
| 34 + n + 32·m | Solo en el tipo 5: grupo (§ 8) |
| resto | Relleno de ceros |

* El relleno lleva el cuerpo al tamaño [Padmé](https://petsymposium.org/popets/2019/popets-2019-0056.php) siguiente,
  con un mínimo de 16 KiB: un acuse, un texto corto y uno con claves nuevas miden lo mismo.
* El cuerpo mide como mucho 32 MiB: se procesa entero en memoria.
* El nombre de un adjunto no puede llevar rutas, caracteres de control, marcas invisibles o de dirección, ni ser un
  nombre reservado de Windows. Si no cumple, se rechaza el mensaje.
* Solo hay una forma de escribir un contenido: cualquier otra se rechaza.
* El identificador de un mensaje es `H(interior)`; no hace falta otro.
* Un acuse no tiene texto ni adjuntos. Un cierre tampoco: borra las claves de los dos lados.
* Un aviso lleva como adjunto un registro o una lista de revocación, o un cambio de identidad. **No se le da más
  confianza por llegar en un mensaje:** se valida igual que un archivo.

## 5. Enviar

1. Exigir: contacto activo, conversación no cerrada y una clave de recepción no caducada. Si no queda, **no se envía**.
2. En una sola escritura del almacén: descartar la clave usada, subir el contador, guardar las privadas de las claves
   nuevas y guardar en «pendientes» el contenedor exterior ya cifrado. **El texto no se guarda.**
3. Escribir el archivo. Si falla, se puede volver a exportar desde «pendientes» el mismo contenedor.
4. Al llegar el acuse, borrarlo de «pendientes».

Por tanto se pueden enviar **8 mensajes seguidos** sin recibir nada del otro, y alguno más si había claves añadidas (§ 2).

## 6. Recibir

Cualquier fallo descarta el archivo, sin responder y sin mostrar el contenido. En este orden:

1. Abrir el exterior con la clave de identidad y buscar la clave de recepción. Si no está, distinguir en el aviso
   **local** «ya abierto» (se recuerda su identificador hasta que caduque) de «clave desconocida». Si es exactamente el
   mismo mensaje ya abierto, el otro no recibió el acuse: se deja preparado de nuevo. Si es otro mensaje para una clave
   ya usada, se dice que es distinto y que no se puede abrir: el otro repitió la clave (§ 9).
2. Abrir el interior y verificar su firma.
3. El firmante es el contacto para el que se creó esa clave, no está revocado y coincide con la huella del
   remitente. La huella del destinatario es la propia. La clave usada es la misma en las dos capas.
4. No ha caducado. No se rechaza por estar fechado en el futuro, porque un equipo sin red puede tener mal el reloj; se avisa.
5. El contador no se ha visto en esa serie. Se recuerdan las 4 últimas series. Se admiten huecos y desorden, y se avisa de los que falten, también al recibir un acuse o un cierre. Se guardan 64 huecos: a partir de ahí se dice «al menos».
6. El cuerpo ocupa exactamente lo declarado y el relleno son ceros. El contenido de un aviso es UTF-8.

Después, en **una sola escritura**: guardar el mensaje sellado como «sin cerrar», borrar la clave privada, anotar el
contador, añadir las claves nuevas y preparar el acuse. Solo entonces se muestra. Al cerrarlo se borra, salvo que
se haya marcado para conservarlo.

**Acuse.** Se acepta solo si `H(interior)` es de un mensaje pendiente **para ese contacto**; los demás se ignoran. Significa «recibido y
verificado», no «leído». No produce otro acuse.

## 7. Estado de la conversación

| Estado | Se llega cuando |
|---|---|
| Iniciada | Se envía o se recibe el primer mensaje |
| Establecida | Se recibe del otro un acuse, o un mensaje cifrado con una clave que se le envió en la conversación |
| Cerrada | Una de las partes la cierra, o se revoca una identidad. No se reabre: se empieza otra. Lo que siguiera en camino ya no se podrá abrir: se avisa a quien cierra de cuántos mensajes suyos no están confirmados, y al otro de cuántos le faltan |

Si el contacto **renueva** su identidad, los mensajes de la nueva se aceptan solo después de importar el cambio firmado
([ADR-0018](../adr/0018-huella-en-palabras-y-cambio-de-identidad.md)), y con una tarjeta nueva.

## 8. Grupos

Un mensaje a un grupo es **un mensaje independiente para cada miembro**, por su conversación entre dos y con todas las
reglas anteriores. No hay claves de grupo ni estado común. El cuerpo es el de un texto, con este bloque tras los adjuntos:

| Tamaño | Campo |
|---|---|
| 16 | Identificador del grupo, al azar al crearlo |
| 16 | Identificador del envío, al azar; igual en todas las copias |
| 1 + n | Nombre en UTF-8 (1…64 bytes), sin espacios en los extremos ni caracteres engañosos |
| 1 + 32·m | Huellas de **todos** los miembros, con quien escribe, en orden ascendente y sin repetir (2…16) |

* Remitente y destinatario tienen que figurar en la lista; si no, se rechaza el mensaje.
* **Enviar.** A todos o a nadie: antes de escribir ningún archivo se comprueba que se puede cifrar para cada miembro. Después cada
  copia es independiente: si falla la escritura de una, se indica cuál y se vuelve a exportar (§ 5).
* **Recibir.** La lista se compara con la que hay guardada (identificador, nombre, miembros y si quien escribe es uno de ellos)
  y las diferencias se muestran. **Nunca cambia la guardada sin que el usuario lo pida.** Las renovaciones de identidad ya
  importadas cuentan como la misma persona, pero se guarda la que eligió el usuario: si la nueva deja de ser de fiar, el grupo vuelve a
  la elegida y no se envía hasta corregirlo.
* **Código del mensaje** = `H("CRYPTON/MSG/0.1/group" ‖ bloque ‖ H(texto) ‖ a (1) ‖ a × (H(nombre) ‖ H(contenido)))`, con `a` adjuntos.
  Es igual en todas las copias. Si dos miembros comparan los suyos por otro medio y difieren, no recibieron lo mismo.
* Una copia perdida solo afecta a su destinatario: el aviso de huecos y el reenvío son los de su conversación.

## 9. Propiedades

De los mensajes entre dos, comprobadas en el [modelo formal](../formal/README.md):

* **Secreto.** Para leer un mensaje hay que robar la clave de identidad del destinatario **y además** la de un solo
  uso (o su clave de firma antes de enviarlo, para dar una tarjeta falsa).
* **Secreto adelantado.** Abierto un mensaje, robar después todas las claves de todos no permite leerlo.
* **Autenticación y no repetición.** Cada mensaje aceptado corresponde a un envío distinto de ese remitente a ese
  destinatario, salvo que se haya robado la clave de firma del remitente.
* **Acuse.** Si se acepta, el destinatario abrió ese mensaje, salvo robo de su clave de firma.

Límites:

* Quien controla el equipo mientras se escribe o se lee ve el texto. Ver el modo de dos equipos en
  [ADR-0020](../adr/0020-mensajes-con-claves-de-un-solo-uso.md).
* Quien robe el almacén abierto puede leer lo que siga llegando a las claves que hubiera en él, hasta que se gasten o caduquen.
* Un SSD o un USB puede conservar datos borrados, sellados con la clave del almacén.
* Si se restaura un almacén antiguo copiando la carpeta, reaparecen claves gastadas: un mensaje viejo se podría abrir otra
  vez. Además, ese equipo volvería a cifrar con claves que el otro ya borró: esos mensajes **se pierden**, y el otro solo
  ve que la clave ya se había usado. La restauración normal no las incluye. Tras copiar una carpeta a mano, borra las
  conversaciones y empieza con tarjetas nuevas.
* Una tarjeta emitida antes de cerrar o borrar la conversación, y que nunca se llegó a importar, no se reconoce como antigua: sus
  mensajes no se podrían abrir. Usa siempre la última.
* La firma permite al destinatario demostrar ante otros quién escribió el mensaje.
* En un grupo, el remitente puede mentir en la lista o enviar textos distintos: solo se descubre comparando el código.
  Los archivos creados a la vez y de tamaño parecido sugieren un grupo.
* Se ve que hay un contenedor CRP con un destinatario y su tamaño aproximado.

## 10. Vectores fijos

En `crates/crypton-protocol/tests/vectors`; las claves de prueba y el contenido esperado están en
`crates/crypton-protocol/tests/interop.rs`. No se regeneran.

| Archivo | Tamaño | SHA-256 |
|---|---|---|
| `tarjeta-v0.1.crpc` | 9 879 B | `8306d67d0e67ab10fda4491e2145459e8179ebaaec7992aa15f9eccd3cbb3063` |
| `mensaje-v0.1.body` (cuerpo sin cifrar) | 16 384 B | `e1f5a21ae9652514a59420ab2dfc83a1e14f172d414a2bec84cefdc9759d03d9` |
| `grupo-v0.1.body` (cuerpo de tipo 5, sin cifrar) | 16 384 B | `e19e0306f876754cfd8c58e4cdcdfb7906ad0db18e01f2f668d95bb44a3883be` |
| `mensaje-v0.1.crp` (las dos capas) | 19 134 B | `1981a2269cf0a9d4e2d5a3bdeb5db6e9b9cad3314815557e27d81a17551d7aa1` |
