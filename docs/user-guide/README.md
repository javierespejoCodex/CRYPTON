# Guía de uso de CRYPTON

> Versión 1.5.1. No es un producto certificado: lee antes los [límites](../threat-model/README.md).

## 0. Si vienes de la versión 1.0.0

1. Haz una copia de seguridad (`crypton backup`) y guárdala fuera del equipo.
2. Actualiza **todas** tus instalaciones y avisa a tus contactos: la 1.0.0 no abre los contenedores que crea la 1.1.0.
3. Abre CRYPTON con tu credencial de siempre. El almacén, los contactos y los archivos `.crp` que ya tenías siguen valiendo.

**No se puede volver atrás** una vez creada o renovada una identidad: la 1.0.0 no lee ese almacén. Para eso sirve la copia del paso 1.
Tu identidad actual sigue funcionando. Para usar mensajes o protección post-cuántica necesitas una nueva: renuévala
([Cifrar](#4-cifrar) explica cómo) y envía el cambio a tus contactos.

## 1. Primer uso

```powershell
crypton init
```

Pide una credencial (mínimo 8 caracteres; usa una frase larga). Se rechazan las más usadas, las
secuencias y las repeticiones. Crea el almacén, con una cuenta
de administrador llamada `admin`, en el directorio de datos del perfil (`crypton info` lo
muestra). Si solo usas esa cuenta, no tienes que hacer nada más: ver [cuentas y roles](#1-bis-cuentas-y-roles). Para otra ubicación: `--home <carpeta>` o la
variable `CRYPTON_HOME`. Desde un medio CRYPTON los datos van al propio medio: ver
[CRYPTON Portable](#11-crypton-portable-medio-usb).

**Si pierdes la credencial no hay recuperación**, salvo con otra cuenta de administrador del mismo almacén o con una copia de seguridad cuya credencial conozcas: no existe ninguna clave de recuperación.

## 1 bis. Cuentas y roles

Cada cuenta tiene su propia credencial y un rol (ADR-0013):

| Rol | Puede |
|---|---|
| `user` (usuario) | cifrar, descifrar, verificar y cambiar su credencial |
| `admin` (administrador) | todo lo anterior, y además crear, revocar y rotar identidades, importar, eliminar y revocar contactos, decidir las autoridades de revocación, hacer copias, gestionar cuentas y diagnosticar |
| `operator` (operador) | diagnosticar y cambiar su credencial; **no tiene acceso a ninguna clave** |

```powershell
crypton account add lucia --role user        # pide tu credencial y la de la cuenta nueva
crypton account add mantenimiento --role operator
crypton account list
crypton --account lucia decrypt informe.pdf.crp
crypton account unblock lucia                # tras demasiados intentos fallidos
crypton account remove lucia
```

Con más de una cuenta hay que indicar con cuál entras: `--account <nombre>` o la variable
`CRYPTON_ACCOUNT`. Una operación que tu rol no permite termina con el código `6` y queda en el
registro. Nunca se puede eliminar el último administrador. Conviene tener **dos cuentas de
administrador** con credenciales guardadas por separado: si pierdes una, la otra sigue
dando acceso.

Límite: usuario y administrador pueden desellar las mismas claves, así que la separación entre
ellos la impone el programa. Solo el operador está separado criptográficamente (ver los
[límites](../threat-model/README.md)).

## 2. Identidades

```powershell
crypton identity create --name "Ana"
crypton identity export Ana -o ana.cid.json
crypton list
```

Entrega `ana.cid.json` a quien vaya a cifrarte archivos. No contiene secretos. Dile también tu
huella por otro canal (teléfono, en persona) para que pueda comprobarla. Para leerla en voz alta, en 16
palabras:

```powershell
crypton identity fingerprint Ana
```

## 3. Contactos

```powershell
crypton contact import luis.cid.json
```

Llama a Luis (no uses el mismo canal por el que te llegó el archivo), pídele sus 16 palabras y márcalo
como comprobado. Solo se acepta si coinciden todas:

```powershell
crypton contact verify Luis --fingerprint "las 16 palabras que te lea"
```

Mientras no lo hagas, `crypton list` lo señala y cifrarle archivos muestra un aviso. Si Luis renueva su
identidad y conserva el nombre, la nueva hereda la comprobación, porque la anterior la firmó. Importar,
comprobar y eliminar contactos es tarea del administrador.

## 4. Cifrar

```powershell
crypton encrypt informe.pdf --to Luis --to Ana
```

Genera `informe.pdf.crp`. Los destinatarios se indican por nombre o por un prefijo de su huella
(al menos 8 caracteres). Inclúyete a ti si quieres poder abrirlo después. La salida nunca
sobrescribe un archivo existente salvo con `--force`.

**Firmar** para que los destinatarios sepan que lo enviaste tú (solo ellos ven quién firma):

```powershell
crypton encrypt informe.pdf --to Luis --sign-as "Tu nombre"
```

El contenedor **no dice para quién es**: solo lo sabe quien puede abrirlo. Sí se ve cuántos
destinatarios hay; para ocultarlo, `--hide-recipient-count` (o la casilla *Ocultar cuántos
destinatarios hay*) añade destinatarios falsos hasta 4, 8, 16, 32 o 64.

**Protección post-cuántica (experimental).** Quien copie hoy un contenedor podría guardarlo y
abrirlo dentro de años con un ordenador cuántico. Para contenido que deba seguir secreto mucho
tiempo:

```powershell
crypton encrypt informe.pdf --to Luis --post-quantum
```

* Añade ML-KEM-768 a X25519: sigue siendo seguro mientras lo sea uno de los dos.
* Es experimental: el estándar es un borrador y la biblioteca no está auditada.
* **Todos** los destinatarios necesitan la clave nueva. Si a alguno le falta, CRYPTON no cifra y te
  dice a quién. `crypton list` marca esas identidades con «sin clave post-cuántica».

Las identidades creadas con versiones anteriores no la tienen. Para obtenerla, rótala
(`crypton identity rotate`, o *Renovar…* en la aplicación) y envía a tus contactos el archivo
`<huella>.cambio.json`. **La huella cambia:** tus contactos importan ese archivo como un contacto.
La identidad antigua sigue abriendo lo que ya recibió.

> **Actualiza todas las instalaciones.** Una versión anterior tampoco lee las identidades nuevas ni un
> almacén que las contenga. Los contenedores nuevos usan CRP 1.0 y una versión
> anterior de CRYPTON no los abre. Los que ya tenías (CRP 0.1 y 0.2) se siguen abriendo.

### Notas

En la aplicación, *Cifrar › Escribir una nota…* cifra un texto (hasta 256 KiB) sin guardarlo antes en el disco. El resultado es un
`.crp` normal: quien lo reciba lo abre como cualquier otro, y al descifrarlo a un archivo obtiene un `.txt`.

## 5. Inspeccionar, verificar y descifrar

```powershell
crypton inspect informe.pdf.crp   # metadatos públicos, sin credencial
crypton verify  informe.pdf.crp   # comprobación completa, no escribe nada
crypton decrypt informe.pdf.crp   # escribe informe.pdf solo si todo verifica
```

Si el contenedor está alterado o truncado, el descifrado falla y **no** queda ningún archivo
parcial.

Si el equipo se apaga o CRYPTON se cierra a la fuerza **mientras descifra**, sí puede quedar un resto
**sin cifrar** en la carpeta de destino (`.crypton-….tmp`). La próxima vez que descifres en ella, CRYPTON avisa y la
aplicación ofrece borrarlo. En la terminal:

```powershell
crypton host clean-leftovers C:\carpeta
```

`verify` y `decrypt` muestran la **autoría**:

* `✔ firmado por Ana`: firma válida de un contacto activo (o de una identidad tuya);
* `⚠ sin firma`: no se puede saber quién lo creó;
* `⚠ firmado por …, pero esa identidad está revocada`: la firma no garantiza la autoría;
* `⚠ firma válida de una identidad desconocida`: importa y verifica su documento.

Con `--require-signature`, solo se acepta un contenedor firmado por una identidad conocida y
activa. Si no lo está, `decrypt` no escribe nada.

En la aplicación, tras verificar un contenedor pequeño puedes pulsar *Leer sin guardar*: si es un texto, se muestra sin escribir en el
disco una copia sin cifrar. Desaparece al cerrarlo, al cambiar de sección o al bloquearse la sesión, y no se puede copiar.

## 6. Revocar una identidad

```powershell
crypton identity revoke Ana --reason compromised
```

Genera `<huella>.revocation.json`. Distribúyelo a tus contactos, que lo aplican con:

```powershell
crypton contact import-revocation <archivo>
```

Una identidad revocada no se reactiva, tampoco eliminando el contacto y volviéndolo a importar: crea una nueva y comparte su documento.

### 6 bis. Listas de revocación y antigüedad máxima (ST-14)

Sin conexión, una revocación tarda en llegar. Para acotar ese retraso, una organización puede
designar una **autoridad de revocación**: una identidad que firma, con fecha, la lista de las
identidades revocadas. Cada instalación que confía en ella sabe cuánto tiempo tiene su última
lista.

En la instalación de la autoridad (administrador):

```powershell
crypton contact revoke Luis --reason compromised        # revocar un contacto sin su registro
crypton revocation issue --as "Autoridad" -o lista.json # emitir la lista (también si no hay cambios)
```

En cada instalación que confía en ella:

```powershell
crypton revocation authority-add "Autoridad"    # administrador, una vez
crypton revocation import lista.json            # cualquier cuenta, cada vez que llegue una lista
crypton revocation status                       # antigüedad de la información
crypton revocation policy --warn-days 7 --block-days 30   # administrador; opcional
```

* **A partir de 7 días** sin lista nueva, CRYPTON avisa al cifrar a contactos, al verificar y al
  descifrar.
* **A partir de 30 días**, no deja cifrar a contactos ni usar `--require-signature` con la firma de
  un contacto: falla con el código `7` y no escribe nada. Cifrar solo para ti y descifrar lo tuyo
  sigue funcionando, con aviso.
* Si aún no ha llegado ninguna lista, avisa siempre y los 30 días cuentan desde que añadiste la
  autoridad. Sin autoridades no hay plazos.
* Son valores iniciales. `--profile-default` vuelve a ellos.
* Cada lista lleva un número de secuencia: no se puede volver a aplicar una más antigua para
  ocultar una revocación. Aplicar dos veces la misma no cambia nada.
* Emitir una lista convierte a la identidad emisora en autoridad de su propia instalación.

## 7. Copia de seguridad

```powershell
crypton backup -o copia.json
crypton --home D:\nueva-ubicacion restore copia.json
```

La copia contiene las claves privadas selladas: sin la credencial no sirven, pero guárdala igual
con cuidado y por separado de la credencial.

La aplicación recuerda hacerla si no hay ninguna, si a la última le falta una identidad, si se hizo con la
credencial anterior o si tiene 90 días. La CLI lo recuerda al crear o rotar una identidad. Solo cuentan
las copias hechas desde esa carpeta de datos (`backup-state.json`): CRYPTON no sabe si aún conservas el archivo.

## 7 bis. Ciclo de vida de claves

```powershell
crypton credential change                               # nueva credencial para tu cuenta
crypton identity rotate Ana --out-dir para-contactos    # sustituir una identidad
crypton identity export-change <huella-antigua> -o ana.cambio.json  # volver a generar el archivo del cambio
crypton identity revocation-cert Ana -o ana.cert.json   # revocación anticipada para guardar aparte
crypton backup-check copia.json                         # comprobar una copia sin restaurarla
```

Al cambiar la credencial, poner o quitar el archivo de clave o eliminar una cuenta se renueva también la clave del almacén: con la
credencial antigua y una copia antigua no se abre lo que crees después. Si varias cuentas de administrador o de usuario la
comparten no se puede renovar, y se avisa. **Si cambiaste la credencial con una versión anterior a la 1.5.0, cámbiala otra vez.**

Procedimientos completos y qué hacer en cada incidente: [manual de recuperación](recuperacion.md).

## 7 ter. Mensajes

Mensajes entre dos personas o en grupos, **sin red**: CRYPTON crea y abre archivos, y tú los llevas en un USB, por correo o en una
carpeta compartida. Con la aplicación (sección **Mensajes**) o con la CLI. Cada mensaje usa una clave que se borra al abrirlo: quien robe
tus claves más tarde no puede leer los que ya abriste y borraste.

Antes de empezar, cada uno importa la identidad del otro y comprueba su huella (§ 3).

**Para lo más delicado**, escribe y lee en un equipo sin red: [mensajes con dos equipos](dos-equipos.md).

**Con la aplicación:**

1. *Crear tarjeta…* y entrégasela a tu contacto: así podrá escribirte. Con la suya, tú a él.
2. *Abrir archivo recibido…* (o arrástralo) sirve para tarjetas, mensajes, confirmaciones y cierres.
3. Elige el contacto, escribe y pulsa *Cifrar y guardar archivo…*. Entrega el `.crp`.
4. El texto recibido está oculto hasta que pulsas *Mostrar el texto*. *Cerrar y borrar* lo elimina; *Conservar* lo guarda sellado.

No hay botón de copiar ni borradores: lo escrito se pierde al bloquearse la sesión. En Windows, esta sección no aparece en
las capturas de pantalla, aunque las permitas en Configuración; en Linux no se puede evitar.

**Con la CLI:**

```powershell
crypton message card Ana -o para-ana.crp       # Luis: permite que Ana le escriba
crypton message receive para-ana.crp           # Ana: ya puede escribir a Luis
crypton message send Luis -o m1.crp            # Ana: pide el texto; termina con una línea con solo un punto
crypton message receive m1.crp                 # Luis: lo lee y decide si lo borra
crypton message send Ana -o m2.crp             # Luis: responder también confirma lo recibido
```

* **El texto enviado no se guarda:** tampoco tú podrás volver a leerlo. Con `--attach` se añaden archivos
  (hasta 16, y 32 MiB en total).
* **Solo se puede enviar mientras queden claves:** unos 8 mensajes seguidos sin respuesta, y 90 días. Si se agotan, hace
  falta que el otro responda o una tarjeta nueva. Cada tarjeta es para una sola persona.
* **El recibido queda sellado en tu almacén hasta que lo borras** (`message delete <id>`). `message keep <id>` lo conserva.
  `message read <id>` lo vuelve a mostrar, y `message save-attachment <id> 1 -o <archivo>` guarda un adjunto, ya sin cifrar.
* El texto recibido se muestra con un margen `│`. Los caracteres que podrían manipular la terminal se ven como `<U+001B>`.

```powershell
crypton message list                                      # conversaciones, sin mostrar el contenido
crypton message ack Ana -o ack.crp                        # confirmar sin responder
crypton message resend <id> -o m1.crp                     # el archivo se perdió: crearlo igual
crypton message notice Luis --file ana.cambio.json -o n.crp   # enviar una revocación o un cambio de identidad
crypton message apply-notice <id>                         # aplicar el que has recibido
crypton message close Luis -o fin.crp                     # cerrar la conversación en los dos equipos
crypton message forget Luis                               # borrarla solo en este
crypton message discard-damaged                           # borrar las dañadas, que no se pueden abrir
```

### Grupos

Un mensaje a un grupo son varios archivos, uno por miembro (hasta 16 personas, contándote). Cada uno tiene que ser contacto tuyo
y haberte dado una tarjeta. En la aplicación: *Grupos de conversación › Nuevo grupo…* y *Escribir al grupo*.

```powershell
crypton message group create "Peña" --with Luis --with Eva   # solo aquí; los demás lo ven al recibir un mensaje
crypton message group cards "Peña" -d tarjetas               # una tarjeta para cada uno
crypton message group send "Peña" -d salida                  # un archivo por miembro, en una carpeta que ya exista
crypton message group adopt <id>                             # usar la lista de un mensaje recibido
crypton message group edit "Peña" --remove Eva               # dejar de enviarle; --add y --rename
crypton message group list                                   # grupos y a quién puedes escribir
```

* **Los nombres de los archivos no dicen para quién son.** CRYPTON lo indica al crearlos. Si te equivocas, el otro no podrá abrirlo.
* **Se envía a todos o a nadie.** Si no puedes escribir a alguien, se dice a quién y no se crea nada.
* **Cada uno tiene su propia lista.** Si sacas a alguien, los demás le siguen enviando hasta que adopten el cambio. Al recibir un
  mensaje cuya lista no coincide con la tuya, se muestra la diferencia. Antes de adoptarla, confirma el cambio con quien lo hizo.
* **El código del mensaje** es igual para todos. Si dudas de que todos hayáis recibido lo mismo, comparadlo por teléfono.
* Quien sale del grupo conserva lo que ya recibió.

**Límites:**

* Si el equipo está infectado, el atacante ve lo que escribes y lees en él.
* El texto queda en la ventana de la terminal, y puede que en su historial: ciérrala al terminar. Un texto en un archivo
  (`--text-file`) sigue ahí sin cifrar.
* Las conversaciones no entran en las copias de seguridad: tras restaurar una hace falta una tarjeta nueva.
* Restaurar una copia de la carpeta de datos hecha a mano, o usar la misma identidad en dos equipos, rompe la conversación.

Desde un programa, la credencial va en la primera línea de la entrada y el texto detrás (con `--credential-stdin`). En Windows
PowerShell 5.1 las tildes se pierden al pasar texto por una tubería: usa `--text-file`.

## 8. Automatización

`--credential-stdin` lee la credencial de la primera línea de la entrada estándar.
`credential change` lee dos líneas: la credencial actual y la nueva. `account add` también lee
dos: la credencial del administrador y la de la cuenta nueva.

Códigos de salida: `0` correcto · `1` error general · `2` contenedor alterado, malformado o no
soportado · `3` autenticación fallida o bloqueada · `4` ninguna identidad propia es destinataria
· `5` se exigió firma de confianza y no la hay · `6` el rol de la cuenta no permite la operación
· `7` la información de revocación está obsoleta y la política lo rechaza · `8` el software del
medio portable está alterado, incompleto o bloqueado · `9` paquete de instalación rechazado
(firma, integridad o versión) · `10` mensaje rechazado, o que no se puede enviar (por ejemplo, sin claves).

`--key-file <archivo>` (o `CRYPTON_KEY_FILE`) aporta el archivo de clave de las cuentas que lo
exigen.

## 8 bis. Diagnóstico

```powershell
crypton --account mantenimiento diagnose
```

Para el operador o el administrador. No desella ninguna clave. Muestra el estado del almacén y
detecta problemas: cuentas bloqueadas, información de revocación obsoleta, autoridades revocadas,
ausencia de identidades activas, temporales de una operación interrumpida o falta de una copia de
seguridad reciente. También un registro de eventos ilegible o con fechas futuras, poco espacio en el
disco y, en Linux, una carpeta de datos abierta a otros usuarios. De cada uno dice la causa probable, en qué se basa (con un código entre
corchetes, siempre el mismo) y qué hacer. También muestra los últimos eventos del registro.

## 9. Registro de eventos

`events.log` en el directorio de datos: una línea JSON por operación con hora, operación,
resultado y, como mucho, una huella corta o un contador. Nunca rutas, contenido ni credenciales.

## 10. Aplicación de escritorio

**Abrirla en Windows:** descomprime el paquete y abre `bin\windows-x86_64\crypton-desktop.exe`. No hay
instalador publicado. Si la usas sin una carpeta de datos propia, tu almacén de claves queda en
`%APPDATA%\CRYPTON`. Mientras los ejecutables no estén firmados, Windows
puede avisar de «editor desconocido» ([firma de código](../revision/firma-de-codigo.md)).

```powershell
crypton-desktop                         # directorio de datos por defecto
crypton-desktop --home D:\datos --profile portable
```

**Doble clic en un `.crp`:** el instalador lo asocia a CRYPTON (puedes desmarcarlo). Se abre la
aplicación, inicias sesión y el contenedor aparece elegido en *Descifrar*; no se descifra nada hasta
que lo autorizas. Si la aplicación ya estaba abierta, se usa esa ventana. Desde un medio portable no
se asocia nada, para no dejar rastros: arrastra el archivo a la ventana.

Puedes usar la CLI con la aplicación abierta: la aplicación recoge sus cambios en un segundo. Si dos
programas guardan a la vez, el segundo no escribe nada y pide repetir la operación. No lo combines
con una versión anterior de CRYPTON, que no hace esta comprobación.

Usa el mismo directorio de datos que la CLI. Al abrirla:

* **Sin almacén**: crea uno eligiendo perfil y credencial (cuenta `admin`), o elige
  **Restaurar una copia**: el archivo de copia, la credencial de una cuenta de administrador de la
  copia (y la cuenta, si tiene varias) y su archivo de clave si lo usaba. *Comprobar sin
  restaurar* no escribe nada. Después se entra con esa misma credencial.
* **Con almacén**: muestra la cuenta (la primera es `admin`; no es el nombre de tu
  identidad) y pide su credencial. Si hay varias cuentas, eliges con cuál entras. La barra
  superior muestra la cuenta y su rol.

La interfaz sigue la especificación de `docs/ui/README.md`: una barra lateral con secciones,
una cabecera con el estado de la sesión y de la integridad del software, y un pie con el último
mensaje y la versión. Si la ventana es estrecha, la barra lateral se pliega a iconos. Las secciones que tu rol no puede usar no aparecen (el operador
solo ve Inicio, Contenedores, Guardian y Configuración).

* **Inicio**: estado del sistema, de la sesión, de la identidad activa, de la integridad del
  software y de cada servicio, cada uno por separado; accesos directos a cifrar y descifrar.
  La primera vez, **Primeros pasos** te guía para crear tu identidad, hacer una copia y cifrar un
  archivo de prueba. Se puede ocultar.
* **Cifrar**: asistente en cinco pasos: archivo (nombre, tamaño y ubicación; se puede
  arrastrar; también **varios archivos o una carpeta**, y entonces cada archivo va a su propio
  contenedor `.crp` junto al original), destinatarios (con estado de confianza, buscador y aviso de nombres repetidos),
  revisión (archivo, destinatarios, identidad emisora, formato y destino), *Autorizar y
  cifrar*, y resultado. El éxito solo se muestra cuando el contenedor está escrito completo;
  desde el resultado puedes verificarlo si eres destinatario. En la revisión, *Ocultar el nombre del archivo* lo llama `documento-…`
  y conserva la extensión. Al terminar, *Borrar los originales…* los elimina si te incluiste como destinatario: antes comprueba que cada
  contenedor se abre y contiene lo mismo. No pasan por la papelera, y un archivo borrado puede recuperarse. Mientras cifra, descifra o
  verifica, una **barra de progreso** muestra cuánto lleva, y **Cancelar** lo detiene sin dejar
  ningún archivo a medias. Si un archivo de un lote falla, el lote se detiene ahí y los
  anteriores quedan cifrados y completos.
  **Grupos**: marca a varias personas, escribe un nombre y pulsa *Guardar lo marcado*; la próxima vez
  basta con pulsar el grupo. *Los de la última vez* repite el último cifrado de la sesión. Comprueba
  siempre los destinatarios en la revisión: quien pueda modificar tu carpeta de datos podría cambiar
  un grupo. `grupos.conf` guarda nombres y huellas sin cifrar.
* **Descifrar**: contenedor → estructura y versión (si es para ti se sabe al verificar) → *Verificar autenticidad* →
  destino → *Autorizar y descifrar* → resultado. Si algo falla no se escribe ningún archivo
  en claro. También **varios contenedores o una carpeta** a la vez: se guardan junto a cada uno o en
  la carpeta que elijas, y si uno falla se sigue con los demás. La autoría se ve al terminar; para no
  abrir nada sin firma conocida, marca *Abrir solo los firmados por una identidad conocida y activa*.
  *Archivos que has dejado sin cifrar* (también en Inicio) recuerda lo descifrado hasta que cierres CRYPTON y deja borrarlo; al cerrar
  avisa si queda algo.
* **Contenedores**: metadatos públicos (versión, algoritmo, tamaño, número máximo de destinatarios), verificación
  de integridad sin escribir nada, exportar una copia y, en un medio portable, ver e importar
  contenedores de `containers/`.
* **Identidades**: identidad activa (la que firma por defecto), aprovisionar identidades
  propias, importar contactos y revocaciones, exportar el documento público, **Renovar…**
  (rotación), **Certificado…** (revocación anticipada) y **Revocar…** (pide escribir el
  nombre). La clave privada nunca se muestra. **Huella…** la enseña en palabras y en QR y permite
  marcar un contacto como comprobado. **Renovar…** crea un solo archivo para tus contactos, que lo
  importan con *Importar contacto…*.
* **Mensajes**: conversar con un contacto o un grupo intercambiando archivos (§ 7 ter).
* **Guardian**: con la sesión abierta repite sus comprobaciones cada minuto (los archivos de un medio
  portable, cada 10) y avisa de lo nuevo; *Comprobar ahora* lo hace al momento. Si cambia el software
  del medio, bloquea la sesión. No es un antivirus. Muestra el estado de los componentes, diagnóstico del almacén, recomendaciones (reglas
  fijas, no IA; si CRYPTON puede encargarse, *Revisar y aplicar…* explica qué hará y pide confirmación), alertas de la sesión, recuperación controlada (aplicar
  listas de revocación, copias), **comprobar otra copia de CRYPTON** (un USB o un paquete descargado, sin ejecutarlo) y **rastros en este equipo** (limpiar la caché de la GPU y MuiCache).
* **Configuración**: idioma, tamaño del texto, aspecto (claro, oscuro o el del sistema), tiempo de
  bloqueo, credencial (con medidor y *Sugerir una frase*), archivo de clave y, para el administrador,
  copias de seguridad, cuentas y política de revocación; versión y plataforma.

Teclado: **Ctrl+1…Ctrl+8** cambia de sección, **Ctrl+L** bloquea la sesión, **F1** abre la ayuda, **Esc** cierra
un diálogo de confirmación y **Tab** recorre los controles.

La sesión se bloquea con **Bloquear sesión** (o Ctrl+L) o tras **5 minutos sin actividad**
(en Configuración: 1, 2, 5, 10 o 15); 30 segundos antes sale un aviso. También al quitar el USB o la carpeta de datos y, en Windows, al bloquear el
equipo (Win+L), cambiar de usuario o suspenderlo. Al bloquearse se descartan la credencial, los resultados mostrados y lo
que estuvieras escribiendo. Un cifrado o descifrado en marcha no se corta: termina solo.
Si quedan archivos descifrados en el disco, la pantalla de acceso dice cuántos, no cuáles. Al entrar se avisa de los intentos fallidos desde
el último acceso.

Mientras usas otra ventana, los mensajes, las notas, los textos abiertos y la frase sugerida se ocultan (se puede cambiar en Configuración). En Windows, lo que
copias desde CRYPTON se quita del portapapeles a los 30 segundos, al bloquear la sesión y al cerrar.

Límite: la credencial pasa por los búferes de la biblioteca gráfica y del sistema de ventanas,
que CRYPTON no puede borrar. Úsala solo en equipos de confianza (ver el modelo de amenazas).

## 11. CRYPTON Portable (medio USB)

Un medio CRYPTON es una carpeta, normalmente en una memoria USB, con el software de cada
plataforma, tus datos y la información para comprobar que el software no se ha alterado
(ADR-0014, [especificación](../specs/portable-v1.md)):

```
CRYPTON/
  CRYPTON.portable        bin/windows-x86_64/   bin/linux-x86_64/   docs/
  manifest/               keystore/   identities/   containers/   recovery/
```

> Un USB no es una caja fuerte: se puede copiar o alterar. Lo que protege tus claves es tu
> credencial y, si lo activas, tu archivo de clave. Ninguno de los dos está en el medio.

### Usarlo

Ejecuta `bin/<tu plataforma>/crypton` (o `crypton-desktop`) desde el medio. No hay nada que
instalar.

#### Abrirlo en cada sistema

Copia la carpeta entera, sin añadir ni quitar nada: cualquier cambio en los programas hace que el medio deje de verificarse. En una
memoria USB, usa el formato **exFAT**, que sirve para Windows y Linux. Cambiar el formato borra todo lo que haya en ella.

* **Windows:** abre `bin\windows-x86_64\crypton-desktop.exe`.
* **Linux:** abre una terminal en `bin/linux-x86_64` y ejecuta `./crypton-desktop`. Compilado en Linux Mint 22.3: en sistemas más
  antiguos puede no abrirse.

Si no se abre:

| Qué aparece | Causa probable | Qué hacer |
|---|---|---|
| Windows: «no tiene acceso al dispositivo, ruta de acceso o archivo especificado» | El antivirus bloquea un programa poco conocido, sobre todo desde un USB | Comprueba el medio desde otra copia de confianza (`crypton medium verify --root <carpeta>`). Si está íntegro, añade **solo** `crypton-desktop.exe` y `crypton.exe` a la lista de confianza del antivirus. No lo desactives ni excluyas el USB entero |
| Windows: aviso de editor desconocido | Los programas no llevan una firma de código reconocida por Windows | Comprueba el medio igual que en el caso anterior antes de continuar |
| «hay bibliotecas que no son de CRYPTON junto al programa» o «archivo ajeno junto a los programas» | Alguien o algo ha añadido un archivo, quizá para ejecutarse con CRYPTON | No lo abras. Bórralo y comprueba el medio; si no sabes de dónde ha salido, vuelve a descargar el paquete en una carpeta nueva |
| Linux: «Permiso denegado» | El USB está en FAT32 y Linux no deja ejecutar desde él, o al copiar se perdió el permiso | Usa exFAT. Si está en el disco: `chmod +x crypton crypton-desktop` |
| Linux: ``version `GLIBC_…' not found`` | El sistema es más antiguo que el usado para compilar | Usa una versión más reciente de Linux |

#### Si la ventana sale en negro en una captura

Es a propósito: Windows no incluye la ventana en capturas, grabaciones ni pantallas compartidas. Para permitirlo, desmarca
*Configuración › Ocultar CRYPTON en las capturas de pantalla*. *Mensajes*, las notas, los textos abiertos y la frase sugerida se ocultan siempre.

#### Qué guarda y qué no

* El perfil es `portable` y los datos se guardan en `keystore/` del medio. CRYPTON no escribe
  nada en el equipo anfitrión: ni configuración, ni temporales, ni rutas.
* El sistema operativo **sí registra que se ejecutó** (BAM, Prefetch y, con la aplicación de
  escritorio, la caché de sombreadores de la GPU y MuiCache, que guardan la ruta del medio). No registra
  contenido, nombres de archivo ni la credencial. Si importa no dejar constancia de dónde se
  usó, en un equipo ajeno usa la CLI ([medición](../measurements/2026-12-22-rastros-windows.md)).
* Funciona sin conexión.
* Antes de nada, el programa comprueba el software del medio:
  * firma del manifiesto;
  * resumen de cada archivo;
  * versión;
  * archivos inesperados: avisa, y si están en `bin/` no abre tus claves. Bórralos sin abrirlos.
* Si algo está alterado, no abre tus claves: la CLI sale con el código 8 y la app muestra qué
  falla y ofrece repararlo.

### Segundo factor: archivo de clave

```powershell
crypton credential key-file create E:\otro-usb\ana.key     # fuera del medio
crypton --key-file E:\otro-usb\ana.key list               # desde ahora, siempre con él
crypton --key-file E:\otro-usb\ana.key credential key-file remove
```

* Con el archivo de clave, quien se lleve el medio y haya visto tu credencial sigue sin poder
  abrir tu cuenta.
* Guárdalo en otro dispositivo y haz una copia: **si lo pierdes, la cuenta no se abre**.
  Recupera el acceso con otra cuenta de administrador o con una copia de seguridad anterior
  (ver el [manual de recuperación](recuperacion.md)).
* CRYPTON se niega a crearlo dentro del medio.
* En la app de escritorio, se crea en *Configuración › Archivo de clave* y se elige al desbloquear.

### Comprobar, actualizar y reparar el software

```powershell
crypton medium verify                                    # el medio desde el que se ejecuta
crypton medium verify --root F:\CRYPTON --pubkey <clave>  # otro medio, desde una copia de confianza
crypton medium install --from paquete\CRYPTON --to F:\CRYPTON   # instalar o actualizar (CU-13)
crypton medium repair                                    # reinstalar desde recovery/ (CU-12)
```

* `repair` solo actúa si el medio está alterado y su copia de recuperación está intacta y firmada. Si no,
  indica un paquete firmado de la misma versión con `--from <paquete>`. Desde la pantalla, la reparación pide confirmación.
* Guardian desde la terminal:

  ```powershell
  crypton guardian status                    # estado y recomendaciones, sin credencial ni nombres
  crypton guardian plan                      # qué puede arreglar CRYPTON ahora, sin hacerlo
  crypton guardian apply clean_temporaries   # borrar restos (administrador u operador)
  crypton guardian apply repair_software     # como medium repair, para el medio en uso
  ```

  `apply` explica la causa y pide confirmación. `status` termina con el código 8 si el programa del medio está alterado.
* `install` solo acepta paquetes firmados con la clave de publicación y de versión posterior a la
  instalada. Nunca acepta versiones bloqueadas por una publicación posterior. Si rechaza el
  paquete (código 9), el medio no cambia.
* Antes de confirmar, se muestra qué se sustituye y qué no se toca: `keystore/`, `identities/`,
  `containers/` y `recovery/`.
* `repair` reinstala la versión instalada desde su copia firmada en `recovery/`, sin conexión.

**Si sospechas que alguien ha alterado el medio**, no te fíes de su propio programa: un programa
alterado puede mentir sobre sí mismo. Compruébalo desde otra copia de confianza con
`medium verify --root`.

### Publicar un medio (mantenimiento)

```powershell
cargo run -p crypton-release -- keygen -o D:\offline\release.key     # una vez; guárdala fuera de línea
./scripts/package-portable.ps1 -Key D:\offline\release.key -Out dist\CRYPTON
```

El script compila con la clave pública incluida, arma `bin/windows-x86_64/` y `docs/`, y firma
el manifiesto. En Linux: `scripts/package-portable.sh`. Si han cambiado las bibliotecas, ejecuta antes
`python scripts/avisos-terceros.py`.

Para un medio con varias plataformas, usa `crypton-release package` con un `--bin` por cada una.
Para retirar versiones vulnerables, sube `--min-version`.

### Rastros en el equipo anfitrión

CRYPTON no escribe nada fuera del medio, pero no controla lo que hace el sistema operativo:
* el registro de programas ejecutados (Prefetch y otros) y, con la aplicación de escritorio, la
  caché de la tarjeta gráfica (D3DSCache), que guarda la ruta del medio. También la guarda
  MuiCache, una clave del registro. Estas dos se pueden borrar: cierra la aplicación y ejecuta
  `crypton host clean-traces` (o, con la aplicación abierta, *Guardian → Limpiar rastros de
  CRYPTON*, que puede dejar los de la sesión en curso). Prefetch, BAM y Amcache **no** se borran;
* el archivo de paginación y los volcados de memoria;
* las cachés del explorador de archivos y la lista de archivos recientes;
* el registro de dispositivos USB;
* el antivirus.

Usa el medio solo en equipos autorizados (ver el [modelo de amenazas](../threat-model/README.md)).
