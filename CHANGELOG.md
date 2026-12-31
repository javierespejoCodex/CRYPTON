# Changelog

## [1.5.1] — 2026-12-31

Corrige los fallos encontrados en una segunda revisión hecha con una IA (no es una auditoría). Los contenedores, los mensajes y el almacén no
cambian de formato: se actualiza sin hacer nada.

- **Contactos:** un contacto podía enviar un cambio de identidad que nombraba como sucesora una identidad tuya, y dejaba el almacén sin poder
  usarse. Se rechaza, y un almacén que ya lo sufrió vuelve a servir.
- **Clave robada:** al dar de baja una identidad, también dejan de ser de fiar todas las que avaló, y se avisa de cada una, venga la revocación de un
  registro, de una lista o de un administrador. Se puede avisar a los contactos aunque el robo se descubra después de renovar (*Me robaron la clave…*).
- **Grupos:** si se editaba un grupo después de importar una identidad anunciada por un ladrón, se le seguía enviando tras la revocación.
- **Cambiar la credencial** y renovar la clave del almacén es ahora un solo guardado: un corte deja todo lo anterior o todo lo nuevo.
- **Relojes adelantados:** no se aceptan tarjetas con fecha futura ni se guardan claves que el otro pudo borrar al corregir su reloj. Un reloj que salta no
  olvida las claves gastadas ni bloquea la cuenta más de lo que toca.
- **Tarjetas antiguas:** se reconocen también si ya se había empezado otra conversación con esa persona.
- **Conversaciones dañadas:** se pueden borrar desde *Mensajes* o con `crypton message discard-damaged`. Antes impedían volver a hablar con ese contacto.
- **Mensajes que faltan:** a partir de 64 se dice «al menos», porque los más antiguos dejan de contarse.
- **Otro CRYPTON que retiene el almacén:** se avisa a los diez segundos en vez de esperar sin fin.
- **Huellas:** la de un contacto sin comprobar no se enseña hasta que se elige compararla de viva voz, y no se puede copiar: así no se compara consigo misma.
- **Primera pantalla:** avisa de que no se use con datos reales; el perfil de ejecución pasa a *Opciones avanzadas*.
- **Aclaración sobre la 1.5.0:** solo recuerda las revocaciones de desconocidos que llegan en una **lista**. Un registro suelto de alguien que no es
  contacto no se guarda, porque no se puede comprobar; ahora se dice.
- **No vuelvas a la 1.4.1** con el mismo almacén: además de lo ya dicho, si se había cortado una renovación, podría borrar lo creado entretanto.
- **Licencia:** se permite compilar, ejecutar y modificar el código en privado, solo para revisarlo. Copiar, publicar y reutilizar sigue sin
  permitirse.

## [1.5.0] — 2026-12-31

Corrige los fallos encontrados en una revisión hecha con una IA (no es una auditoría). Los contenedores y los mensajes no cambian de
formato y los almacenes anteriores se abren sin hacer nada. **Si cambiaste la credencial con una versión anterior, cámbiala otra vez.**

- **Cambiar la credencial renueva la clave del almacén.** Antes, quien tuviera la credencial antigua y una copia antigua del almacén podía
  abrir también lo creado después. Igual al poner o quitar el archivo de clave y al eliminar una cuenta. Con varias cuentas que
  comparten la clave no se puede: se avisa.
- **Clave robada tras sustituirla:** una identidad sustituida puede pasar a comprometida. Se retira la marca de comprobada a la sucesora que
  anunció y se avisa.
- **Revocaciones recordadas:** las de personas que aún no son contactos ya no se pierden, y eliminar un contacto revocado no lo rehabilita.
- **Intentos en paralelo:** varios programas a la vez podían probar credenciales sin que contaran todas.
- **Copias de seguridad preparadas:** una podía tener el equipo ocupado casi un minuto. Se limita el trabajo que puede pedir.
- **Tarjetas antiguas:** volver a abrir la tarjeta de una conversación borrada o cerrada hacía perder mensajes. Ahora no se reutiliza ninguna clave.
- **Mensajes que faltan:** se avisa también al recibir un acuse o un cierre, y al cerrar con mensajes sin confirmar. Un mensaje distinto cifrado
  con una clave repetida ya no se confunde con uno ya abierto.
- **Aviso ilegible:** se rechaza sin gastar la clave.
- Documentación corregida: qué puede hacer un destinatario con la firma, qué ocurre al restaurar una carpeta a mano y qué no cubre el modelo formal.
- Volver a la 1.4.1 con el mismo almacén no se recomienda: olvidaría las revocaciones recordadas y podría avisar de una conversación dañada.

## [1.4.1] — 2026-12-30

Dos refuerzos de seguridad. Cifrado, formatos y almacén no cambian.

- **Enlaces en una carpeta ajena (Windows):** un USB preparado podía llevar un enlace a un servidor. Al listarlo en el selector de archivos o al
  comprobarlo como copia de CRYPTON, Windows se habría conectado y se habría identificado con la sesión del usuario. El selector ya no enseña los
  enlaces que llevan a la red, y dentro de un medio de CRYPTON un enlace cuenta como alteración: no se sigue ni se instala a través de él.
- **Credencial sugerida:** se oculta al usar otra ventana y no sale en las capturas de pantalla aunque se permitan, como los mensajes y las notas.

## [1.4.0] — 2026-12-30

Cifrado, formatos y almacén no cambian.

- **Comprobar otra copia de CRYPTON** desde *Guardian*: un USB o un paquete descargado, con la clave de publicación que lleva el programa y sin
  ejecutar nada de esa carpeta. Hasta ahora solo se podía con la CLI.
- **Portapapeles (Windows):** lo que se copia desde CRYPTON se quita a los 30 segundos, al bloquear la sesión y al cerrar. Si después se ha copiado
  otra cosa, no se toca.
- **Textos privados ocultos sin foco:** los mensajes, las notas y los textos abiertos dejan de dibujarse mientras se usa otra ventana. Se puede
  desactivar en *Configuración*.
- **Aviso antes del bloqueo por inactividad**, 30 segundos antes. No alarga la sesión: solo lo hace mover el ratón o pulsar una tecla.
- **Ayuda en inglés**, dentro de la aplicación y como página, con tres fichas nuevas en los dos idiomas.
- La página de ayuda dejaba de responder si se buscaba la palabra «constructor».
- `zbus` 5.19.2 y `zvariant` 5.15.2 en Linux (RUSTSEC-2026-0740 y RUSTSEC-2026-0741).

## [1.3.0] — 2026-12-29

Cifrado, formatos y almacén no cambian.

- **Archivos que quedan sin cifrar:** la aplicación recuerda, solo en memoria, lo que has descifrado y los adjuntos guardados. *Inicio* y
  *Descifrar* dejan borrar cada uno, y al cerrar avisa si queda alguno. Con la sesión bloqueada dice cuántos son, no cuáles.
- **Borrar el original después de cifrarlo:** opcional y con confirmación. Antes se descifra el contenedor y se compara con el original; si no
  coincide o no eres destinatario, no se borra. Borrar no garantiza que no se pueda recuperar.
- **Intentos fallidos:** al entrar se dice cuántos hubo en tu cuenta desde el último acceso.
- **Ocultar el nombre del archivo** al cifrar: el contenedor se llama `documento-…` y conserva la extensión.
- **Ayuda dentro de la aplicación** (F1), sin conexión, también con la sesión bloqueada. Solo en español.
- Los grupos nuevos no admiten caracteres invisibles en el nombre, y los textos descifrados señalan algunos más.

## [1.2.0] — 2026-12-29

Cifrado, formatos y almacén no cambian.

- **La sesión se bloquea también** al bloquear Windows, al suspender el equipo y al retirar el medio o la carpeta de datos. Al suspender, la
  credencial se borra de la memoria antes de que el equipo se duerma. Una operación en marcha termina, pero su texto no se enseña. En Linux,
  solo al retirar los datos.
- **Leer un texto sin guardarlo:** *Descifrar* puede mostrar un texto de hasta 256 KiB sin escribir en el disco una copia sin cifrar.
- **Escribir una nota y cifrarla** sin guardarla antes. El resultado es un `.crp` normal, que abren también las versiones anteriores.
- **Capturas de pantalla:** Windows deja fuera toda la aplicación, no solo *Mensajes*. Se puede permitir en Configuración, salvo donde hay
  textos privados.
- **Exportar** identidades, certificados, cambios y listas ya no puede dejar un archivo a medias ni perder el anterior si algo falla.
- **La herramienta que firma las versiones** tiene las mismas protecciones de Windows que los programas, y se comprueba al compilar.
- Página de [ayuda sin conexión](ayuda/README.md) y revisión semanal de avisos de seguridad en las dependencias.
- `zbus` 5.19.1 en Linux (RUSTSEC-2026-0724).

## [1.1.1] — 2026-12-24

Primera versión preparada para que la use cualquiera, en Windows y en Linux. Cifrado, formatos y almacén no cambian.

- **Licencia de uso gratuito**: se puede ver el código y usar los programas publicados sin modificarlos y con fines no comerciales. Copiar,
  modificar o redistribuir sigue reservado. Sin garantías, bajo la responsabilidad de quien lo usa.
- **Avisos de terceros** (`AVISOS-DE-TERCEROS.txt`) con las bibliotecas incluidas y sus licencias; se generan con
  `scripts/avisos-terceros.py` y acompañan al medio portable y al instalador.
- **Un solo paquete para Windows y Linux** (x86-64), y guía para abrirlo en cada sistema: formato del USB, bloqueos del antivirus y permisos.
- **Revisión de seguridad propia** (no sustituye a una externa):
  - Un archivo ajeno junto a los programas del medio, como una DLL, ahora **bloquea**; antes solo avisaba, y Windows podía ejecutarlo. Los
    programas buscan sus bibliotecas solo en el sistema y no arrancan si hay una DLL a su lado. Tampoco se instala ni actualiza así.
  - Los programas publicados ya no llevan dentro las rutas del equipo donde se compilan, que incluían el nombre de usuario.
  - Windows: Control Flow Guard activado, y ya no hace falta `VCRUNTIME140.dll`. Linux: sin volcados de memoria al fallar.
  - Límite de tamaño para los documentos que se importan y el manifiesto; los temporales de la instalación no escriben a través de enlaces.
  - Máximo de memoria al derivar la credencial: 1 GiB (antes 4), para que una copia manipulada no agote el equipo. La aplicación usa 64 MiB.
  - GitHub Actions: permisos de solo lectura, acciones fijadas por su huella y secretos visibles solo al firmar.
  - Windows ya no obedece un `crypton.exe.manifest` ni una carpeta `crypton.exe.local` ajenos, y el escritorio no trabaja en la carpeta del
    `.crp` que se abre.
  - **Marca de internet**: al descifrar un contenedor descargado, o guardar un adjunto, el archivo sigue marcado y Windows avisa al abrirlo.
  - Se rechazan contactos nuevos con caracteres invisibles en el nombre, que los harían parecer otra persona.
  - La memoria de trabajo de Argon2id se borra; los archivos de clave se crean solo para su dueño (Linux); los desbordamientos detienen la operación.
  - Windows ([ADR-0026](docs/adr/0026-modulo-con-unsafe-para-proteger-el-proceso.md)): al fallar no deja copia de la memoria, otros programas del
    usuario no pueden leerla ni meter código, y se activa la pila sombra del procesador (Intel CET, AMD). El único código `unsafe` está en `crypton-hardening`.
  - La credencial de la sesión y el archivo de clave no pasan al archivo de paginación.
  - Lo que se copia no queda en el historial del portapapeles de Windows ni sube a la nube.
  - Una carpeta de datos nueva fuera de las del usuario se cierra a los demás usuarios de Windows, y Guardian avisa si una está abierta.
  - Un descifrado cortado de golpe (apagón, cierre forzado) puede dejar un resto **sin cifrar** en la carpeta de destino. Ahora se avisa al
    volver a descifrar en ella y se puede borrar: botón en la aplicación y `crypton host clean-leftovers`.
  - [Modelo de amenazas](docs/threat-model/README.md) con garantías numeradas, supuestos, sistemas de archivos y escala de gravedad.
  - Controles automáticos: `scripts/comprobar-binarios.py` y `scripts/comprobar-repositorio.py`.
- [SECURITY.md](SECURITY.md): cómo avisar de un fallo y comprobar una descarga. [Plan](docs/revision/clave-de-publicacion.md) por si se
  pierde o se roba la clave de publicación.

## [1.1.0] — 2026-12-24

Segunda versión entregable. Lo principal:

- **Mensajes en archivos**, entre dos personas o en grupos, con claves de un solo uso.
- **Guardian** explica los problemas, vigila con la sesión abierta y repara lo que se puede reparar.
- **Contenedores que no dicen para quién son** (CRP 1.0) y protección post-cuántica opcional.
- **Huellas en 16 palabras**, interfaz en inglés, modo oscuro e instalador para Windows.

**Al actualizar desde la 1.0.0:** el almacén, los contactos y los archivos `.crp` de antes se siguen abriendo. Al revés no: la 1.0.0 no
abre los contenedores nuevos ni un almacén con identidades nuevas. Actualiza todas las instalaciones y haz antes una copia de seguridad.

Sigue sin ser un producto certificado y sin revisión externa.

### Añadido
- **Huellas fáciles de comparar** (ADR-0018): 16 palabras para leer por teléfono y un QR con la huella
  completa. Los contactos se marcan como **huella comprobada** (`crypton contact verify`); al cifrar a uno
  sin comprobar, se avisa.
- **Cambio de identidad en un solo archivo**: al renovar se crea `<huella>.cambio.json`, que los contactos
  importan de una vez. Se puede volver a generar con «Exportar cambio…» o `crypton identity
  export-change`. Los grupos de destinatarios siguen a la identidad nueva.
- **Credenciales nuevas**: medidor, sugerencia de una frase de siete palabras al azar y rechazo de las más
  usadas, las secuencias y las repeticiones. Las que ya tienes siguen valiendo.
- **Recordatorio de copia de seguridad**: si no hay ninguna, si le falta una identidad, si usa la credencial
  anterior o si tiene 90 días.
- **Almacén preparado para un token físico** (ADR-0019): una identidad puede tener su clave privada en un
  token que descifra y firma en su interior. Solo hay uno simulado para las pruebas; ni la aplicación ni la
  CLI lo ofrecen todavía. Los almacenes existentes no cambian.
- **Protocolo de mensajes** (etapa 3, ADR-0020): formato, tarjetas, claves de un solo uso y reglas de la
  conversación, con vectores fijos y un modelo formal.
- **Mensajes en el núcleo** (ADR-0021): enviar, recibir, confirmar, reenviar, conservar y cerrar, con las
  conversaciones selladas en `mensajes/` y fuera de las copias de seguridad.
- **Mensajes en la CLI** (`crypton message`): dos instalaciones conversan intercambiando archivos. El texto no se
  admite como argumento, para que no quede en el historial, y el recibido se muestra sin que pueda manipular la
  terminal. Código de salida nuevo: `10`.
- **Mensajes en el escritorio** (sección *Mensajes*, en español e inglés): el texto recibido está oculto hasta pedirlo, no hay
  botón de copiar ni borradores en disco y, en Windows, la sección no aparece en las capturas de pantalla. Todo
  desaparece al bloquear la sesión.
- **Grupos de conversación** (ADR-0022), en el escritorio y con `crypton message group`: hasta 16 personas, con un archivo
  cifrado para cada una. Se envía a todos o a nadie. Cada mensaje dice quién lo recibe; si no coincide con tu grupo, se
  muestra la diferencia y decides tú. Un código permite comprobar que todos recibieron lo mismo.
- **Guardian explica cada aviso** (ADR-0024): causa probable, en qué se basa y qué hacer, en el escritorio y en
  `crypton diagnose`. Las reglas están en un módulo nuevo, `crypton-guardian`, que solo recibe cantidades y
  códigos: ningún nombre, ruta ni huella. Ahora avisa también de las copias de seguridad.
- **`crypton guardian status`, `plan` y `apply`**: ver el estado sin credencial, saber qué puede arreglar CRYPTON y
  hacerlo tras confirmar.
- Si falla la copia de recuperación del medio, se repara con un paquete firmado de la misma versión:
  `crypton medium repair --from <paquete>`, o eligiendo su carpeta en la pantalla. Antes no se podía.
- **Guardian: motor de políticas.** Reparar el programa y borrar temporales pasan por un plan comprobado, que se
  confirma, caduca a los 5 minutos y vale una vez. La pantalla de software alterado ahora pide confirmación, un
  usuario normal no puede reparar con la sesión abierta y `crypton medium repair` no hace nada si el medio está
  íntegro. Los temporales de menos de 10 minutos ya no se avisan ni se borran: pueden estar en uso.
- **Guardian vigila con la sesión abierta**: repite las comprobaciones cada minuto (los archivos de un medio portable,
  cada 10) y avisa una vez de cada problema nuevo. Detecta además un registro de eventos dañado o acortado, un reloj que
  se atrasa, poco espacio, mensajes guardados dañados y, en Linux, una carpeta de datos abierta a otros usuarios. Si
  cambia el software del medio, bloquea la sesión.
- Recinto para ejecutar programas ajenos sin red ni acceso a archivos (ADR-0025). La aplicación y la CLI no
  lo usan.
- Guardian muestra primero el origen del problema: por ejemplo, el disco lleno antes que la instalación que dejó a medias.
- Medido un asistente de IA local para Guardian: acierta menos que las reglas, así que no se incluye
  ([informe](docs/measurements/2026-12-23-asistente.md)).
- Guía del [modo de dos equipos](docs/user-guide/dos-equipos.md): escribir y leer en un equipo sin red.
- Escritorio: **modo oscuro** (claro, oscuro o el del sistema), **tiempo de bloqueo** de 1, 2, 5, 10 o 15
  minutos y **primeros pasos** guiados en Inicio.
- **Abrir un `.crp` con doble clic** (instalador de Windows, opción marcada por defecto; no cambia la
  asociación si `.crp` ya es de otro programa y se retira al desinstalar). `crypton-desktop` admite
  archivos como argumentos: los selecciona tras iniciar sesión y no descifra nada por sí solo.
- **Descifrar varios contenedores o una carpeta** en la aplicación de escritorio, junto a cada uno o en
  otra carpeta. Uno que falle no detiene al resto; se puede exigir firma válida, y un resultado nunca
  pisa otro archivo ni contenedor del mismo lote.
- **Grupos de destinatarios** y «Los de la última vez» en *Cifrar*. Los grupos se guardan en
  `grupos.conf` (solo nombres y huellas); al usarlos solo se marcan identidades conocidas y activas.
- **Protección post-cuántica, experimental** (D-02, ADR-0017): suite CRP `0x0002` con X-Wing
  (X25519 + ML-KEM-768). Se pide con `--post-quantum` o con la casilla «Protección post-cuántica». Si
  a un destinatario le falta la clave, no se cifra; nunca se pasa a la suite clásica en silencio.
- **Ocultar cuántos destinatarios hay**: casilla en la revisión de *Cifrar* y
  `crypton encrypt --hide-recipient-count`; añade destinatarios falsos hasta 4, 8, 16, 32 o 64.
- **Interfaz en inglés**: Configuración › Preferencias permite elegir español o inglés; el
  cambio se aplica al momento, sin reiniciar. El idioma y el tamaño del texto se guardan en
  `interfaz.conf`, en la carpeta de datos y nunca en el almacén de claves. Los mensajes del
  núcleo (errores, avisos de revocación, hallazgos del diagnóstico) se traducen en la interfaz
  mediante `logic::friendly_error` y plantillas; el núcleo y la CLI siguen en español.
- Traducción sin dependencias nuevas (`i18n.rs`): el texto español es la clave y `i18n/en.rs`
  la tabla inglesa; una prueba comprueba que no falta ningún texto.
- Prueba `screens_fit_in_both_languages` (sin GPU): todas las pantallas, en los dos idiomas y a
  540, 700, 900 y 1200 px, sin elementos fuera de la ventana.
- **Progreso y cancelación**: barra de progreso al cifrar, descifrar y verificar, y botón
  *Cancelar*; una operación cancelada no deja ningún archivo (núcleo: `Progress`,
  `Error::Cancelled`).
- **Cifrar varios archivos o una carpeta** en la aplicación de escritorio: un contenedor por
  archivo, junto al original.
- **Limpiar rastros en Windows**: `crypton host clean-traces` y Guardian → *Rastros en este
  equipo*; borra solo las entradas de la aplicación de escritorio de CRYPTON en D3DSCache (caché
  de la GPU) y MuiCache (registro), que guardan la ruta del medio.
- **Instalador de Windows** (Inno Setup, por usuario, sin administrador); el CI lo crea, lo
  instala, lo prueba y lo desinstala. Firma Authenticode preparada (`scripts/sign-windows.ps1`),
  pendiente de certificado.
- Medición de rastros en Linux (`scripts/rastros-anfitrion.sh`) y en el CI (Linux x86-64, ARM64 y
  Windows como administrador). Las mediciones se publican como anotaciones públicas.
- Documentos para cerrar la etapa 1: inventario de bibliotecas (D-01) y propuesta de CRP 1.0 y
  del mínimo de bloque (D-04, D-10), en `docs/revision/`.
- **Decisiones del autor (2026-12-22)** registradas: D-01 cerrada, con el inventario validado (ADR-0004),
  D-03 cerrada como alcance provisional con el nuevo ADR-0015 (A ahora, token B pospuesto),
  D-04, D-09 y D-10 abiertas con valores provisionales (ADR-0006, 0005, 0003). Solicitud de
  revisión independiente de identidad y autenticación para la puerta G2 → 3
  (`docs/revision/identidad-autenticacion.md`).
- **Medición forense de rastros en el anfitrión (R13)**: `scripts/rastros-anfitrion.ps1` e
  informe `docs/measurements/2026-12-22-rastros-windows.md`. En Windows, ningún dato de la sesión
  (contenido, nombre de archivo, credencial) queda fuera del medio; el sistema sí registra la
  ejecución (caché de sombreadores de Direct3D con la ruta del medio al usar la aplicación de
  escritorio; previsiblemente Prefetch, BAM y Amcache, que necesitan administrador para medirse).
- CI: las mediciones de cada plataforma también se publican en el resumen de la ejecución.
- **Restaurar una copia desde la aplicación**: en el primer uso (carpeta sin almacén), junto a
  «Crear almacén nuevo». Pide la copia, la credencial de un administrador de la copia, la cuenta
  si hay varias y el archivo de clave si lo usaba; «Comprobar sin restaurar» no escribe nada. Un
  fallo cuenta como intento de acceso fallido y no escribe ningún archivo.
- Prueba de capturas (`app::snapshots`, con `egui_kittest`, solo para desarrollo): genera
  imágenes de todas las pantallas a varios anchos para revisarlas. Necesita GPU, por lo que no
  corre en la integración continua.

### Corregido
- **Guardar con dos ventanas abiertas** (Windows): si una leía el almacén justo cuando la otra guardaba, el guardado podía fallar con
  «Acceso denegado». No se perdía nada, pero había que repetirlo. Ahora espera un instante y lo reintenta.
- Escritorio: al terminar de cifrar, al aplicar una revocación y en las identidades sustituidas salía un cuadradito en
  lugar de una flecha. Una prueba comprueba ahora que todos los textos se pueden dibujar.
- **La CLI y la aplicación ya no se pisan los cambios del almacén.** Antes de guardar se comprueba, con
  un turno exclusivo entre procesos, que nadie lo ha cambiado desde que se leyó; si es así no se
  escribe nada y se pide repetir. La aplicación recoge sola los cambios hechos con la CLI.
- Escritorio: **una sola ventana por carpeta de datos**. Con dos abiertas, guardar en una podía borrar
  lo creado en la otra (incluida una identidad). La segunda pasa sus archivos a la primera y termina.
- Escritorio: el bloqueo por inactividad también actúa con la ventana minimizada; antes esperaba a que
  se volviera a mostrar.
- Medición de rastros en Windows: el informe ya no confunde «cero entradas» de Prefetch o BAM con
  «hace falta administrador», y detecta valores nuevos del registro en claves que ya existían
  (MuiCache guarda la ruta de la aplicación de escritorio).
- Escritorio: si la ventana no se puede abrir (equipo sin GPU), un mensaje explica la causa y
  propone la CLI; sale con el código 3.
- Comprobar una copia con una credencial equivocada ya no bloquea la sesión como «error seguro»:
  solo un fallo de la credencial de la sesión la invalida.
- Interfaz: ningún botón ni texto se sale de su panel. Las filas «etiqueta: valor» y las listas
  (identidades, destinatarios, componentes de Guardian, cuentas y autoridades) se reparten en
  varias líneas cuando no caben, en lugar de usar tablas de ancho fijo. Comprobado a 540, 700,
  900 y 1200 px (540 px equivale a la ventana mínima con el texto «Muy grande»).
- Accesibilidad: los campos de los diálogos de renovar y revocar tienen nombre accesible, y el verde de
  estado alcanza el contraste 4,5.
- Accesibilidad: los desplegables (cuenta, identidad, motivo de revocación…) tienen nombre
  accesible, enlazado a su etiqueta.
- Los problemas al comprobar un medio salían en español con la interfaz en inglés.
- **Calidad de las pruebas**: cobertura medida, una hora de *fuzzing* por objetivo y errores introducidos a propósito, de los que
  se detecta el 98,9 % ([informe](docs/measurements/2026-12-23-cobertura-y-fuzzing.md)).

### Cambiado
- **Escritura en trozos de 4 MiB** (256 KiB en el perfil minimal) en lugar de uno por bloque: en una memoria
  USB lenta se espera que cifrar y descifrar vaya unas 3 veces más rápido. El formato no cambia.
- **Listas de revocación: dos plazos** (D-11, ADR-0013). Se avisa a partir de 7 días y no se cifra a
  contactos a partir de 30, en todos los perfiles. Sustituye a la antigüedad máxima y a la acción
  «avisar o rechazar»: `crypton revocation policy` usa ahora `--warn-days` y `--block-days` en lugar
  de `--max-age-days` y `--on-stale`. Descifrar lo propio nunca se bloquea, pero avisa.
- **Identidades v1, con huella nueva** (ADR-0017). Las identidades nuevas añaden una clave X-Wing y su
  huella cubre las tres claves. Las anteriores siguen funcionando y pasan a v1 al rotarlas; los
  contactos deben importar el documento nuevo. **Una versión anterior no lee un almacén con
  identidades v1.**
- Rust mínimo para compilar: 1.89 (antes 1.80).
- **Decisiones registradas:** límite para decidir el papel del token (D-03); HPKE como punto de
  partida para la etapa 3 (D-05).
- **Formato CRP 1.0** (ADR-0016, `docs/specs/crp-v1.0.md`), candidato hasta su revisión externa. Es
  el que se escribe ahora; los contenedores 0.1 y 0.2 se siguen abriendo. **Una instalación anterior
  no abre los contenedores nuevos: hay que actualizarla.**
  - Los contenedores ya no dicen para quién son. *Contenedores*, *Descifrar* y `crypton inspect`
    muestran solo el número máximo de destinatarios.
  - Entradas y extensiones con tipo y longitud, para añadir novedades sin rehacer el formato.
  - Tamaño mínimo de bloque de 4 KiB (1 KiB al leer 0.x).
- Inicio: mosaicos de acceso (icono, título y descripción) a las secciones del rol; el panel
  «Estado» parte los detalles en varias líneas.
- Contenido centrado en pantallas anchas; en la cabecera, la integridad del software se resume
  («Local», «Íntegro»…) con el detalle al pasar el ratón.

## [1.0.0] — 2026-12-21

Primera versión entregable.

### Cambiado
- **Interfaz 1.0**: identidad visual propia (cabecera azul marino con la marca, barra lateral
  con iconos, paneles con sombra y acento, banda de marca en las pantallas de acceso).
- **Adaptable al tamaño de la ventana**: la barra lateral se pliega a iconos por debajo de
  820 px, la cabecera omite textos accesorios y todo el contenido se desplaza en vez de
  recortarse (también las pantallas de acceso).
- Sin anotaciones internas en la interfaz ni en la CLI (códigos de requisitos y decisiones,
  «prototipo», «etapa 2»). El aviso de que no es un producto certificado sigue en la pantalla
  de acceso, en Configuración › Acerca de y en la ayuda de la CLI.
- La sección Comunicaciones (sin funciones) deja de mostrarse; los atajos pasan a Ctrl+1…7.
- Versión del espacio de trabajo: 1.0.0.

## [Sin publicar antes de 1.0.0]

### Añadido
- **Nueva interfaz de escritorio** según la especificación de UI/UX (`docs/ui/README.md`):
  paleta institucional y colores funcionales con símbolo y texto; barra lateral con Inicio,
  Cifrar, Descifrar, Contenedores, Identidades, Comunicaciones (fase 3, sin funciones),
  Guardian y Configuración; asistentes de cifrado y descifrado por pasos; estados de sesión
  diferenciados (bloqueada, autenticando, activa, ejecutando operación, error seguro);
  mensajes de error breves que dicen qué no se ha escrito; atajos de teclado (Ctrl+1…8,
  Ctrl+L, Esc), arrastrar archivos y tamaño de texto ajustable. Sin cambios en el núcleo.
- **Interfaz más compacta**: ventana inicial de 900 × 620, textos y márgenes menores, Inicio
  con un solo panel de estado (una fila por componente). La pantalla de acceso muestra la
  cuenta con la que se entra y el motivo del fallo; la ruta del almacén queda solo en
  Configuración › Acerca de.
- El registro de eventos anota el inicio de sesión como `session.login` (antes aparecía como
  `credential.change`).
- Licencia de uso reservado para el proyecto personal de aprendizaje (`LICENSE`): todos los derechos
  reservados; declarada en todos los paquetes (`license-file`) e incluida en el medio portable.
- **Etapa 2, CRYPTON USB Portable** (ADR-0014, aceptado; `docs/specs/portable-v1.md`, `docs/etapas/etapa-2.md`):
  - Medio portable detectado por `CRYPTON.portable`: perfil portable y datos en el propio medio,
    sin escribir en el anfitrión (RNF-15).
  - Módulo `crypton-update`: manifiesto firmado con Ed25519, verificación de integridad,
    instalación, actualización y reparación atómicas con anti-*rollback* y copia de recuperación
    firmada.
  - Comprobación del software al arrancar en la CLI y en la app de escritorio; si está alterado,
    no se abren claves (código de salida 8) y la app ofrece repararlo.
  - `crypton medium verify|install|repair` (CU-12, CU-13, CU-14); paquete rechazado: código 9.
  - Segundo factor por archivo de clave fuera del medio (alternativa A de D-03):
    `crypton credential key-file create|remove` y `--key-file` (`CRYPTON_KEY_FILE`); en la app,
    en «Configuración» y al desbloquear.
  - Herramienta `crypton-release` (clave de publicación, empaquetado y firma) y scripts
    `scripts/package-portable.ps1` y `.sh`.
  - Pruebas ST-04, ST-05, ST-11, ST-12, robo simulado con segundo factor y rastros en el
    anfitrión (`apps/crypton-cli/tests/portable.rs`); objetivo de fuzzing `release_manifest`;
    trabajo `portable` en CI.
- Cuentas locales con rol (ADR-0013, CU-07): `user`, `admin` y `operator`, cada una con su
  credencial y su contador de intentos.
  - Cada operación se autoriza según el rol; una denegación devuelve `Forbidden` (código de
    salida 6) y queda en el registro.
  - El operador no recibe la KEK del almacén: no puede desellar ninguna clave.
  - `crypton account list|add|remove|unblock`, opción global `--account` (`CRYPTON_ACCOUNT`).
  - Nunca se elimina el último administrador; la copia se restaura con una cuenta de administrador.
- Listas de revocación fechadas y firmadas por una autoridad (ST-14, ADR-0013):
  - `crypton revocation status|policy|authority-add|authority-remove|issue|import`.
  - `crypton contact revoke`: el administrador revoca un contacto sin su registro y lo propaga
    con la lista.
  - Secuencia anti-*rollback*, rechazo de listas de emisores que no son autoridad o fechadas en
    el futuro.
  - Antigüedad máxima por perfil (30 días desktop/minimal, 7 portable; provisional). Si se
    supera: aviso, o rechazo de cifrar a contactos y de `--require-signature` (código 7).
  - Los informes de cifrado, descifrado y verificación incluyen `warnings`.
- `crypton diagnose` (RF-11, CU-11): estado del almacén sin usar claves, para operador o
  administrador.
- App de escritorio: elección de cuenta al desbloquear, pestañas y acciones según el rol,
  pestaña «Administración» (revocación, autoridades, listas, cuentas y diagnóstico), revocar
  contactos y avisos de información de revocación obsoleta.
- Objetivo de fuzzing `revocation_list`.
- ADR-0013 aceptado: roles por cuenta y listas de revocación con antigüedad máxima. Los valores
  de antigüedad máxima siguen siendo provisionales.
- Pruebas de propiedades del formato CRP con `proptest` (ida y vuelta, cualquier byte alterado,
  cortes, entradas arbitrarias).
- Fuzzing con `cargo-fuzz` (`fuzz/`): cabecera, descifrado completo, documentos de identidad y
  revocaciones. Campaña inicial de 12,3 M ejecuciones sin fallos.
- `tools/crypton-bench` e informe `docs/measurements/2026-12-21-windows-x86_64.md` (Argon2id,
  rendimiento por tamaño de bloque, memoria, sobrecarga, binarios).
- ADR-0009 (CI y dependencias) y ADR-0010 (pruebas, fuzzing y mediciones).
- CI: fuzzing breve por objetivo y mediciones informativas en las tres plataformas.
- Firma opcional del remitente (CU-02, ADR-0012): formato CRP 0.2 (`docs/specs/crp-v0.2.md`).
  Firma Ed25519 de cabecera y bloques; remitente y firma cifrados, visibles solo para los
  destinatarios.
  - `crypton encrypt --sign-as`; `verify`/`decrypt` muestran la autoría.
  - `--require-signature` exige un firmante conocido y activo (código de salida 5); `decrypt`
    no escribe nada si no lo es.
  - App de escritorio: selector «Firmar como» y autoría al verificar o descifrar.
  - Vector de interoperabilidad `crp-v0.2-signed.crp`.
  - Los contenedores sin firma se siguen escribiendo como CRP 0.1.
- ADR-0012 aceptado: diseño de la firma del remitente (CRP 0.2).
- Ciclo de vida de claves (RF-16, CU-15, D-08 / ADR-0011):
  - `crypton credential change`: nueva KEK con los parámetros del perfil y claves selladas de
    nuevo en una escritura atómica.
  - `crypton identity rotate`: identidad nueva y revocación `superseded` firmada que nombra a la
    sucesora. Los contactos ven la nueva como «avalada» y la antigua sigue descifrando lo antiguo.
  - `crypton identity revocation-cert`: certificado de revocación anticipado.
  - `crypton backup-check`: comprueba una copia sin restaurarla, desellando todas las claves.
  - Lo mismo en la app de escritorio (pestaña «Claves y copias»; Rotar y Certificado en
    Identidades).
- Manual de recuperación (`docs/user-guide/recuperacion.md`).
- ADR-0011 aceptado: queda cerrada la decisión D-08 (estrategia de recuperación de identidad).
- ADR-0009 y ADR-0010 aceptados: política de CI y dependencias, y estrategia de pruebas, fuzzing
  y mediciones.

### Corregido
- CI: `cargo-deny` aceptaba mal las dependencias internas por ruta y fallaba por
  RUSTSEC-2026-0620 (curve25519-dalek, solo backend AVX-512 con nightly: no se usa; el fuzzing
  fija el backend serie); el script de empaquetado de Linux no era ejecutable.
- El resumen SHA-256 de la firma solo se calcula al firmar o al verificar una firma. Descifrar sin
  firma pasa de ~135 a ~500 MiB/s.

### Cambiado
- `Crypton::verify_backup` y `Crypton::restore` reciben el archivo de clave (`Option<&KeyFile>`).
- `AccountSummary` indica si la cuenta exige archivo de clave.
- `crypton-api` depende también de `crypton-update` y `crypton-platform` (módulo `portable`).
- La CLI ya no fija `--profile desktop` por defecto: desde un medio usa `portable`.
- `keystore.json` pasa a `crypton-keystore/v1`: cuentas que envuelven una KEK aleatoria del
  almacén. Un almacén o una copia v0 se abren sin conversión (su credencial es la cuenta
  `admin`). Un binario anterior no abre un almacén v1.
- Importar y eliminar contactos exige la credencial de un administrador
  (`import_contact`/`remove_contact` reciben la credencial).
- `Crypton::restore` y `Crypton::verify_backup` reciben la cuenta de la copia (`None`: la única).
- `crypton credential change` cambia solo la credencial de la cuenta en uso; ya no vuelve a
  sellar las claves privadas, sino que vuelve a envolver la KEK.
- `contact import`/`contact remove` en la CLI piden la credencial.
- Los permisos de las carpetas privadas se aplican desde `crypton-platform`
  (`restrict_dir_to_owner`): ya no queda código condicional por sistema fuera de ese módulo (RNF-07).
- Política de descifrado por motivo de revocación: `superseded` conserva el descifrado;
  `compromised` y `retired` no (ADR-0007).
- `IdentitySummary` incluye `successor` y `predecessor`.

- `crypton-desktop`: aplicación de escritorio (egui) sobre `crypton-api` (RF-19). Incluye
  creación y desbloqueo del almacén, cifrado con resumen previo y avisos sobre los destinatarios
  (RNF-14), inspección, verificación y descifrado, identidades y contactos, revocación con
  confirmación escrita y copia de seguridad.
- Bloqueo de sesión manual y por 5 min de inactividad (RF-07, CU-08, HU-09), con la máquina de
  estados de `crypton-auth`, que ahora se reexporta en la API.
- Advertencia permanente de equipo no confiable (SC-04).
- CI: bibliotecas de sistema de Linux para la interfaz. `deny.toml`: excepciones de licencia de
  las dependencias gráficas.

## [0.1.0] — 2026-12-21
Primera versión: prototipo de la etapa 1 (CRYPTON Software).

### Añadido
- Workspace modular con 11 bibliotecas y la CLI `crypton`; reglas de dependencia verificadas.
- Contenedor CRP 0.1 (provisional): X25519 + HKDF-SHA-256 + ChaCha20-Poly1305, streaming por bloques.
- Almacén de claves con Argon2id, identidades X25519/Ed25519 autofirmadas, contactos y revocación.
- Política de intentos con espera creciente y máquina de estados de sesión.
- Copia de seguridad/restauración, registro de eventos sin secretos, perfiles desktop/portable/minimal.
- Pruebas KAT, negativas, de seguridad, integración, interoperabilidad, arquitectura y CLI.
- Documentación: arquitectura, especificación CRP 0.1, modelo de amenazas, guía de usuario, ADR 0001–0008.
