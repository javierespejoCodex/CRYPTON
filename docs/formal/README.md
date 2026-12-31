# Modelo formal de los mensajes

Comprueba el diseño de la [especificación de mensajes](../specs/mensajes-v0.1.md) con
[ProVerif](https://proverif.inria.fr/) 2.05, para cualquier número de personas y de mensajes. El atacante controla el
transporte, participa con identidades propias y puede robar claves.

| Archivo | Contenido |
|---|---|
| `mensajes.pvl` | Criptografía, contenedores, envío, apertura y acuse |
| `robo.pv` | Qué claves hay que robar para romper el secreto, la autenticación y el acuse |
| `secreto-adelantado.pv` | Robo de todas las claves después de abrir los mensajes |
| `comprobar.py` | Ejecuta los dos y siete diseños rotos a propósito |

```
python docs/formal/comprobar.py RUTA/proverif
```

## Resultado (2026-12-22, menos de 5 segundos)

Todas las propiedades del § 9 de la especificación se demuestran. Los siete diseños rotos hacen perder la suya:

| Cambio | Se pierde |
|---|---|
| Al abrir vale la firma de cualquiera | Autenticación |
| Las tarjetas no van firmadas | Secreto |
| Se cifra solo para la clave de identidad | Secreto con una sola clave robada |
| Se cifra solo para la clave de un solo uso | Secreto con una sola clave robada |
| En el acuse vale la firma de cualquiera | Acuse (ProVerif deja de demostrarlo y da los pasos del ataque, pero no reconstruye la ejecución completa) |
| La clave de un solo uso sirve varias veces | No repetición |
| La clave usada no se borra | Secreto adelantado |

Quitar el resumen del acuse **no** produjo un ataque: cada acuse va cifrado para una clave propia de su mensaje. En el formato
real un acuse puede cubrir varios mensajes, así que el resumen sí hace falta.

## Qué no demuestra

* **La criptografía se supone perfecta.** No dice nada de X-Wing, Ed25519 o ChaCha20-Poly1305, ni de tamaños, tiempos o
  fechas.
* **Es una simplificación.** Cada contenedor es un cifrado para una clave más una firma. No incluye varias
  claves nuevas por mensaje, acuses de varios mensajes, contadores, caducidades, avisos ni cierres.
* **No cubre el robo de claves entregadas dentro de un mensaje.** Solo se roban las privadas de un solo uso de una tarjeta.
* **No cubre la vida del almacén:** borrar, cerrar y volver a empezar una conversación, o restaurar una carpeta antigua. Lo
  comprueban las pruebas (`revision_1_4_1.rs`).
* **No modela los grupos.** Cada copia es un mensaje entre dos, que sí está cubierto; la lista de miembros y el código común
  (§ 8 de la especificación) solo los comprueban las pruebas.
* **Supone comprobada la huella.** Se parte de que cada uno tiene la identidad correcta del otro.
* **No mira el código.** Que el programa haga lo que dice la especificación lo comprueban sus pruebas.

No está en el CI: ProVerif no forma parte de las herramientas del proyecto. Hay que repetirlo al cambiar la
especificación.
