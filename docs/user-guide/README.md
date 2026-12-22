# Guía de uso de CRYPTON 0.1 (etapa 2)

> Versión 1.0. No es un producto certificado: lee antes los [límites](../threat-model/README.md).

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

## 5. Inspeccionar, verificar y descifrar

```powershell
crypton inspect informe.pdf.crp   # metadatos públicos, sin credencial
crypton verify  informe.pdf.crp   # comprobación completa, no escribe nada
crypton decrypt informe.pdf.crp   # escribe informe.pdf solo si todo verifica
```

Si el contenedor está alterado o truncado, el descifrado falla y **no** queda ningún archivo
parcial.

`verify` y `decrypt` muestran la **autoría**:

* `✔ firmado por Ana`: firma válida de un contacto activo (o de una identidad tuya);
* `⚠ sin firma`: no se puede saber quién lo creó;
* `⚠ firmado por …, pero esa identidad está revocada`: la firma no garantiza la autoría;
* `⚠ firma válida de una identidad desconocida`: importa y verifica su documento.

Con `--require-signature`, solo se acepta un contenedor firmado por una identidad conocida y
activa. Si no lo está, `decrypt` no escribe nada.

## 6. Revocar una identidad

```powershell
crypton identity revoke Ana --reason compromised
```

Genera `<huella>.revocation.json`. Distribúyelo a tus contactos, que lo aplican con:

```powershell
crypton contact import-revocation <archivo>
```

Una identidad revocada no se reactiva: crea una nueva y comparte su documento.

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

Procedimientos completos y qué hacer en cada incidente: [manual de recuperación](recuperacion.md).

## 8. Automatización

`--credential-stdin` lee la credencial de la primera línea de la entrada estándar.
`credential change` lee dos líneas: la credencial actual y la nueva. `account add` también lee
dos: la credencial del administrador y la de la cuenta nueva.

Códigos de salida: `0` correcto · `1` error general · `2` contenedor alterado, malformado o no
soportado · `3` autenticación fallida o bloqueada · `4` ninguna identidad propia es destinataria
· `5` se exigió firma de confianza y no la hay · `6` el rol de la cuenta no permite la operación
· `7` la información de revocación está obsoleta y la política lo rechaza · `8` el software del
medio portable está alterado, incompleto o bloqueado · `9` paquete de instalación rechazado
(firma, integridad o versión).

`--key-file <archivo>` (o `CRYPTON_KEY_FILE`) aporta el archivo de clave de las cuentas que lo
exigen.

## 8 bis. Diagnóstico

```powershell
crypton --account mantenimiento diagnose
```

Para el operador o el administrador. No desella ninguna clave. Muestra el estado del almacén y
detecta problemas: cuentas bloqueadas, información de revocación obsoleta, autoridades revocadas,
ausencia de identidades activas o temporales de una operación interrumpida. También muestra los
últimos eventos del registro.

## 9. Registro de eventos

`events.log` en el directorio de datos: una línea JSON por operación con hora, operación,
resultado y, como mucho, una huella corta o un contador. Nunca rutas, contenido ni credenciales.

## 10. Aplicación de escritorio

**Instalar en Windows:** ejecuta `CRYPTON-<versión>-windows-x86_64-setup.exe`. Se instala para tu
usuario, sin permisos de administrador, con acceso en el menú Inicio. Desinstalarla **no borra**
tu almacén de claves (`%APPDATA%\CRYPTON`). Mientras los ejecutables no estén firmados, Windows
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
  desde el resultado puedes verificarlo si eres destinatario. Mientras cifra, descifra o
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
* **Contenedores**: metadatos públicos (versión, algoritmo, tamaño, número máximo de destinatarios), verificación
  de integridad sin escribir nada, exportar una copia y, en un medio portable, ver e importar
  contenedores de `containers/`.
* **Identidades**: identidad activa (la que firma por defecto), aprovisionar identidades
  propias, importar contactos y revocaciones, exportar el documento público, **Renovar…**
  (rotación), **Certificado…** (revocación anticipada) y **Revocar…** (pide escribir el
  nombre). La clave privada nunca se muestra. **Huella…** la enseña en palabras y en QR y permite
  marcar un contacto como comprobado. **Renovar…** crea un solo archivo para tus contactos, que lo
  importan con *Importar contacto…*.
* **Guardian**: estado de los componentes, diagnóstico del almacén, recomendaciones (reglas
  fijas, no IA), alertas de la sesión, recuperación controlada (reparar el software del medio,
  aplicar listas de revocación) y **rastros en este equipo** (limpiar la caché de la GPU y MuiCache).
* **Configuración**: idioma, tamaño del texto, aspecto (claro, oscuro o el del sistema), tiempo de
  bloqueo, credencial (con medidor y *Sugerir una frase*), archivo de clave y, para el administrador,
  copias de seguridad, cuentas y política de revocación; versión y plataforma.

Teclado: **Ctrl+1…Ctrl+7** cambia de sección, **Ctrl+L** bloquea la sesión, **Esc** cierra
un diálogo de confirmación y **Tab** recorre los controles.

La sesión se bloquea con **Bloquear sesión** (o Ctrl+L) o tras **5 minutos sin actividad**
(en Configuración: 1, 2, 5, 10 o 15). Al bloquearse
se descartan la credencial y los resultados mostrados.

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
  * archivos inesperados.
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
* En la app de escritorio, se crea en *Claves y copias* y se elige al desbloquear.

### Comprobar, actualizar y reparar el software

```powershell
crypton medium verify                                    # el medio desde el que se ejecuta
crypton medium verify --root F:\CRYPTON --pubkey <clave>  # otro medio, desde una copia de confianza
crypton medium install --from paquete\CRYPTON --to F:\CRYPTON   # instalar o actualizar (CU-13)
crypton medium repair                                    # reinstalar desde recovery/ (CU-12)
```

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
el manifiesto. En Linux: `scripts/package-portable.sh`.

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
