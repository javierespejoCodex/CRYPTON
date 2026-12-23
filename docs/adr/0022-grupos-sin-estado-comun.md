# ADR-0022: Grupos con una copia por miembro y sin estado común
Estado: aceptada en lo general por el autor (propuesta de la etapa 3, decisión 5); pendiente de la revisión externa
Fecha: 2026-12-23

## Contexto
La [propuesta](../revision/propuesta-etapa-3.md) (§ 9) fija que un mensaje a un grupo son tantos mensajes individuales como
miembros, con la lista de miembros dentro de lo firmado y 16 personas como máximo. Faltaba decidir quién manda sobre esa
lista. Sin servidor, los archivos llegan desordenados o no llegan: no hay un orden común de los cambios.

## Alternativas consideradas
1. **Un administrador del grupo** firma cada cambio: si se pierde su archivo, los demás siguen con la lista antigua sin saberlo, y
   nadie puede cambiarla si él falta.
2. **Aplicar sola la última lista recibida:** cómodo, pero un miembro (o su equipo infectado) añadiría a quien quisiera a los
   envíos de todos los demás.
3. **Cada miembro tiene su propia lista,** y solo él la cambia.

## Decisión
La alternativa 3:

* Un mensaje dice a quién se envió. Si esa lista no coincide con la tuya, CRYPTON muestra quién sobra y quién falta, y **tú
  decides** si la adoptas. Nunca cambia sola.
* Sacar a alguien es dejar de enviarle. Hasta que los demás adopten el cambio, ellos le siguen enviando.
* Se envía a todos o a nadie: si a un miembro no se le puede cifrar (sin claves, revocado, desconocido), no sale nada y se
  dice quién es. Omitirlo en silencio haría falsa la lista firmada.
* No hay claves de grupo: cada copia usa las claves de un solo uso de su conversación entre dos, con las mismas garantías.
* Cada mensaje tiene un **código** que solo depende de lo común a todas las copias. Si dos miembros lo comparan y no
  coincide, el remitente les envió cosas distintas.
* Los grupos se guardan sellados junto a las conversaciones, con las mismas reglas: fuera de las copias de seguridad.
* Los archivos llevan un nombre neutro y numerado: el nombre del destinatario diría con quién se habla.

## Consecuencias
* Cada pareja de miembros necesita intercambiar tarjetas y tener al otro como contacto con la huella comprobada.
* Durante un cambio, unos miembros pueden escribir a una lista y otros a otra. Se ve en cada mensaje.
* Quien salió conserva lo que recibió, y puede seguir usando el identificador del grupo: su mensaje se marca como de alguien
  que no está en tu lista.
* El coste crece con cada miembro: tamaño × miembros.
* El modelo formal cubre los mensajes entre dos, que son los que se envían; no modela la lista ni el código.

## Validación
Pruebas ST-24 a ST-27 en `crates/crypton-core/tests/groups.rs`, con tres instalaciones, y un vector fijo en `crypton-protocol`.
