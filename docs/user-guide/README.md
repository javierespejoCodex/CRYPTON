# Guía de uso de CRYPTON 0.1

> Prototipo de investigación. Lee antes los [límites](../threat-model/README.md).

## 1. Primer uso

```powershell
crypton init
```

Pide una credencial (mínimo 8 caracteres; usa una frase larga). Crea el almacén, con una cuenta
de administrador llamada `admin`, en el directorio de datos del perfil (`crypton info` lo
muestra). Si solo usas esa cuenta, no tienes que hacer nada más: ver [cuentas y roles](#1-bis-cuentas-y-roles). Para otra ubicación: `--home <carpeta>` o la
variable `CRYPTON_HOME`. Perfil portable (datos junto al ejecutable): `--profile portable`.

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
huella por otro canal (teléfono, en persona) para que pueda comprobarla.

## 3. Contactos

```powershell
crypton contact import luis.cid.json
```

Comprueba que la huella mostrada coincide con la que Luis te dio por otro canal. Importar y
eliminar contactos es tarea del administrador.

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
crypton revocation policy --max-age-days 7 --on-stale reject
```

* La antigüedad máxima es, por defecto, **30 días** en los perfiles desktop y minimal y **7 días**
  en el portable (valores provisionales). `--profile-default` vuelve a ellos.
* Si se supera, o si hay autoridades pero aún no se aplicó ninguna lista, la información está
  **obsoleta**. Con `--on-stale warn` (por defecto) se avisa al cifrar a un contacto y al
  verificar su firma. Con `reject`, cifrar a contactos y `--require-signature` sobre un firmante
  contacto fallan con el código `7`, y no se escribe nada. Cifrar solo para ti sigue funcionando.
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

## 7 bis. Ciclo de vida de claves

```powershell
crypton credential change                               # nueva credencial para tu cuenta
crypton identity rotate Ana --out-dir para-contactos    # sustituir una identidad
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
· `7` la información de revocación está obsoleta y la política lo rechaza.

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

```powershell
crypton-desktop                         # directorio de datos por defecto
crypton-desktop --home D:\datos --profile portable
```

Usa el mismo directorio de datos que la CLI. Al abrirla:

* **Sin almacén**: crea uno eligiendo perfil y credencial (cuenta `admin`).
* **Con almacén**: pide la credencial para desbloquear la sesión y, si hay varias cuentas, con
  cuál entras. La barra superior muestra la cuenta y su rol.

Las pestañas y los botones dependen del rol: el usuario no ve las acciones de administración y
el operador solo ve *Claves y copias* (su credencial) y *Administración* (diagnóstico).

Pestañas:

* **Cifrar**: elige el archivo, marca los destinatarios y elige si firmar (por defecto, con tu
  primera identidad activa). Antes de cifrar se muestra un resumen
  para confirmar. Avisa si no te incluyes (no podrías abrir el contenedor) o si hay identidades
  con el mismo nombre.
* **Descifrar**: al elegir un contenedor muestra sus metadatos públicos y si puedes abrirlo.
  Al verificar o descifrar indica la autoría (en verde si la firma es de confianza).
  *Verificar* comprueba todo sin escribir; *Descifrar* solo escribe el archivo si todo es auténtico.
* **Identidades**: crear identidades propias, exportar documentos públicos, importar contactos y
  revocaciones, revocar identidades propias o contactos (pide escribir el nombre para
  confirmar) y eliminar contactos.
* **Claves y copias**: cambiar la credencial de tu cuenta y, si eres administrador, guardar una
  copia y comprobarla. La restauración, por ahora, con la CLI.
* **Administración**: estado de la revocación y aplicar listas; para el administrador, además,
  antigüedad máxima y acción, autoridades, emitir la lista de la instalación y gestionar
  cuentas (crear, desbloquear, eliminar); y el diagnóstico. Si la información de revocación
  está obsoleta, la pestaña *Cifrar* lo avisa.
* En *Identidades*, para cada identidad propia activa: **Rotar…** (pide un nombre y una carpeta
  donde guardar los archivos para tus contactos) y **Certificado…** (revocación anticipada).
  La lista muestra qué identidad sustituyó a cuál y si una identidad nueva está avalada.

La sesión se bloquea con el botón **Bloquear** o tras **5 minutos sin actividad**. Al bloquearse
se descartan la credencial y los resultados mostrados.

Límite: la credencial pasa por los búferes de la biblioteca gráfica y del sistema de ventanas,
que CRYPTON no puede borrar. Úsala solo en equipos de confianza (ver el modelo de amenazas).
