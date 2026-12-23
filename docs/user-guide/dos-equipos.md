# Mensajes con dos equipos

Para lo más delicado. Si un equipo está infectado, quien lo controle ve lo que escribes y lees en él, y ningún cifrado lo
evita. La solución es **no escribir ni leer en un equipo conectado**:

```
equipo aislado, sin red            equipo conectado
CRYPTON, tus claves,        USB    correo, mensajería, nube…
escribir y leer           ◀────▶   solo ve archivos .crp
```

El equipo conectado no necesita CRYPTON ni tiene ninguna clave. Los `.crp` que pasan por él están cifrados.

## Qué necesitas

* **Un equipo aislado**, de una de estas dos formas:
  * **Un portátil que nunca se conecta.** Es lo mejor. Reinstala el sistema, instala CRYPTON y desactiva la red wifi, el Bluetooth y el
    cable. No lo vuelvas a conectar.
  * **Tu mismo PC, arrancado desde un USB con un Linux limpio.** No carga el sistema del disco. Prepara ese USB en un equipo del
    que te fíes, comprueba la firma de la descarga y arranca sin red. No abras el disco interno desde él.
* **Un USB de traslado,** solo para los `.crp`. No lo uses para nada más.
* Con la segunda opción, **otro USB para CRYPTON y tu almacén** ([medio portable](README.md#11-crypton-portable-medio-usb)): un
  Linux arrancado desde USB suele olvidarlo todo al apagarse. **No lo enchufes nunca al equipo conectado.**

## Preparación, una sola vez

1. En el equipo aislado, crea una identidad **nueva**. No copies la que ya usabas en el conectado: puede que ya la hayan robado.
2. Exporta tu documento público (`.cid.json`) al USB de traslado y envíalo desde el equipo conectado.
3. Lleva al aislado el documento del otro e impórtalo.
4. **Comparad las huellas en persona o por teléfono** (*Identidades › Huella…*), leyéndolas en la pantalla del equipo aislado. Es
   lo único que impide que el equipo conectado cambie un documento por otro.
5. Cread cada uno una tarjeta para el otro (*Mensajes › Crear tarjeta…*) e intercambiadlas de la misma forma.

## Enviar

1. En el aislado: *Mensajes*, elige el contacto, escribe y pulsa *Cifrar y guardar archivo…* en el USB de traslado.
2. En el conectado: envía el `.crp` por donde quieras.

## Recibir

1. En el conectado: guarda el `.crp` en el USB de traslado, sin intentar abrirlo.
2. En el aislado: *Mensajes › Abrir archivo recibido…*. Léelo y pulsa *Cerrar y borrar*.

No guardes adjuntos ni textos sin cifrar en el USB de traslado, y no abras en el aislado los adjuntos que no esperes: un documento
puede llevar dentro un ataque.

## Qué no protege

* **Tienen que hacerlo los dos.** Si el otro lee en un equipo infectado, el mensaje se pierde ahí.
* **El USB de traslado puede contagiar** al equipo aislado. CRYPTON no ejecuta nada de él, pero el sistema lo lee al enchufarlo.
  Desactiva la reproducción automática y no abras ningún archivo que no sea el `.crp` que esperas.
* **Un firmware o un hardware alterados** funcionan por debajo del sistema: arrancar desde un USB no los evita.
* **Se ve que os escribís.** El equipo conectado y el servicio de correo saben con quién, cuándo y cuánto ocupa.
* Una cámara, alguien mirando o quien tenga el equipo aislado encendido y con la sesión abierta.
* CRYPTON no ha pasado todavía una revisión externa.
