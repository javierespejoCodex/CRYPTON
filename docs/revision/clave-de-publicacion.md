# Clave de publicación: custodia, pérdida y robo

Quien tenga la clave privada puede firmar programas que todos los medios CRYPTON aceptarán. Nadie puede recuperarla: ni GitHub ni CRYPTON.

## Custodia

* Fuera del repositorio, de la nube y del correo, y sin enviarla nunca. El disco que la guarda se conecta solo para firmar.
* **Dos copias** en soportes distintos y, si se puede, en lugares distintos. El archivo no está cifrado: guarda cada copia en un soporte
  cifrado (BitLocker To Go, LUKS o VeraCrypt) con una contraseña que no esté junto a él.
* Para comprobar una copia, su clave pública debe ser la del [README](../../README.md): `crypton-release pubkey <copia>`.
* Se firma en un equipo propio y al día. Para compilar basta la clave pública
  (`scripts/compilar-windows.ps1`, `scripts/compilar-linux.sh`): la privada solo hace falta para firmar.

## Si se pierde

No hay urgencia: nadie más la tiene. No se pueden publicar actualizaciones que los medios actuales acepten.

1. Crear otra clave y publicar una versión nueva con ella.
2. Explicar en el README y en la publicación que la clave cambia y por qué.
3. Cada persona instala esa versión **en una carpeta nueva** y pasa sus datos con una copia de seguridad: `medium install` rechaza la otra clave.

## Si se roba, o hay sospecha

1. Retirar las descargas de GitHub y avisar en el README: no aceptar nada firmado con la clave antigua a partir de esa fecha.
2. Cambiar la contraseña de GitHub, cerrar las demás sesiones y revisar los accesos.
3. Crear otra clave en un equipo limpio y seguir los pasos de «Si se pierde».

**Límite:** CRYPTON funciona sin conexión y no hay forma de anular una clave a distancia. Los medios que no se cambien seguirán aceptando la robada.
