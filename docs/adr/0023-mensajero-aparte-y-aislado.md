# ADR-0023: Mensajero aparte, aislado y sobre Tor
Estado: aceptada por el autor; sin programar
Fecha: 2026-12-23

## Contexto
[ADR-0020](0020-mensajes-con-claves-de-un-solo-uso.md) deja el envío directo a un programa sin claves, con su propio diseño. Había
que elegir cómo viajan los archivos sin servidor ni gastos, y cómo evitar que ese programa abra una entrada al equipo.

## Alternativas consideradas
Carpeta compartida, red local, servicios *onion* de Tor, `iroh` y servidor propio. Comparación, amenazas y fuentes:
[propuesta-mensajero.md](../revision/propuesta-mensajero.md).

## Decisión
1. **Transporte: Tor,** con una dirección distinta por contacto. Si no coincidís conectados, una carpeta compartida.
2. **Aislamiento obligatorio.** Ser otro programa no basta si corre con el mismo usuario. Sin aislamiento, solo en un equipo sin
   claves de CRYPTON.
3. **`tor` lo instala el usuario** desde el Proyecto Tor. CRYPTON no lo distribuye.
4. **Lo recibido se abre siempre a mano.**
5. **Se programa después de la etapa 4 y de la revisión externa.**

## Consecuencias
* Hasta entonces los mensajes se llevan en archivos. CRYPTON sigue sin abrir conexiones, y seguirá así después.
* Los dos equipos tienen que estar encendidos a la vez, o usar uno propio como buzón.
* Usar Tor se nota en la red, y los contactos pueden saber cuándo estás conectado.
* Antes de programarlo hay que volver a comprobar los datos sobre Tor y Arti: son de diciembre de 2026.

## Validación
Pruebas ST-28 a ST-33 de la propuesta, cuando exista. El aislamiento se prueba antes de conectar nada a la red;
parte del recinto de [ADR-0025](0025-recinto-para-programas-ajenos.md), que hoy no permite ninguna red.
