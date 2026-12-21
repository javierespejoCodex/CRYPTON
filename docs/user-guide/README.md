# Guía de uso de CRYPTON 0.1

> Prototipo de investigación. Lee antes los [límites](../threat-model/README.md).

## 1. Primer uso

```powershell
crypton init
```

Pide una credencial (mínimo 8 caracteres; usa una frase larga). Crea el almacén en el directorio de
datos del perfil (`crypton info` lo muestra). Para otra ubicación: `--home <carpeta>` o la
variable `CRYPTON_HOME`. Perfil portable (datos junto al ejecutable): `--profile portable`.

**Si pierdes la credencial no hay recuperación**: no existe clave maestra.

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

Comprueba que la huella mostrada coincide con la que Luis te dio por otro canal.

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

## 7. Copia de seguridad

```powershell
crypton backup -o copia.json
crypton --home D:\nueva-ubicacion restore copia.json
```

La copia contiene las claves privadas selladas: sin la credencial no sirven, pero guárdala igual
con cuidado y por separado de la credencial.

## 7 bis. Ciclo de vida de claves

```powershell
crypton credential change                               # nueva credencial, claves selladas de nuevo
crypton identity rotate Ana --out-dir para-contactos    # sustituir una identidad
crypton identity revocation-cert Ana -o ana.cert.json   # revocación anticipada para guardar aparte
crypton backup-check copia.json                         # comprobar una copia sin restaurarla
```

Procedimientos completos y qué hacer en cada incidente: [manual de recuperación](recuperacion.md).

## 8. Automatización

`--credential-stdin` lee la credencial de la primera línea de la entrada estándar.
`credential change` lee dos líneas: la credencial actual y la nueva.

Códigos de salida: `0` correcto · `1` error general · `2` contenedor alterado, malformado o no
soportado · `3` autenticación fallida o bloqueada · `4` ninguna identidad propia es destinataria
· `5` se exigió firma de confianza y no la hay.

## 9. Registro de eventos

`events.log` en el directorio de datos: una línea JSON por operación con hora, operación,
resultado y, como mucho, una huella corta o un contador. Nunca rutas, contenido ni credenciales.

## 10. Aplicación de escritorio

```powershell
crypton-desktop                         # directorio de datos por defecto
crypton-desktop --home D:\datos --profile portable
```

Usa el mismo directorio de datos que la CLI. Al abrirla:

* **Sin almacén**: crea uno eligiendo perfil y credencial.
* **Con almacén**: pide la credencial para desbloquear la sesión.

Pestañas:

* **Cifrar**: elige el archivo, marca los destinatarios y elige si firmar (por defecto, con tu
  primera identidad activa). Antes de cifrar se muestra un resumen
  para confirmar. Avisa si no te incluyes (no podrías abrir el contenedor) o si hay identidades
  con el mismo nombre.
* **Descifrar**: al elegir un contenedor muestra sus metadatos públicos y si puedes abrirlo.
  Al verificar o descifrar indica la autoría (en verde si la firma es de confianza).
  *Verificar* comprueba todo sin escribir; *Descifrar* solo escribe el archivo si todo es auténtico.
* **Identidades**: crear identidades propias, exportar documentos públicos, importar contactos y
  revocaciones, revocar (pide escribir el nombre para confirmar) y eliminar contactos.
* **Claves y copias**: cambiar la credencial, guardar una copia y comprobarla. La restauración,
  por ahora, con la CLI.
* En *Identidades*, para cada identidad propia activa: **Rotar…** (pide un nombre y una carpeta
  donde guardar los archivos para tus contactos) y **Certificado…** (revocación anticipada).
  La lista muestra qué identidad sustituyó a cuál y si una identidad nueva está avalada.

La sesión se bloquea con el botón **Bloquear** o tras **5 minutos sin actividad**. Al bloquearse
se descartan la credencial y los resultados mostrados.

Límite: la credencial pasa por los búferes de la biblioteca gráfica y del sistema de ventanas,
que CRYPTON no puede borrar. Úsala solo en equipos de confianza (ver el modelo de amenazas).
