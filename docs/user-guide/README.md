# Guía de uso de CRYPTON 0.1 (CLI)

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

## 5. Inspeccionar, verificar y descifrar

```powershell
crypton inspect informe.pdf.crp   # metadatos públicos, sin credencial
crypton verify  informe.pdf.crp   # comprobación completa, no escribe nada
crypton decrypt informe.pdf.crp   # escribe informe.pdf solo si todo verifica
```

Si el contenedor está alterado o truncado, el descifrado falla y **no** queda ningún archivo
parcial.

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

## 8. Automatización

`--credential-stdin` lee la credencial de la primera línea de la entrada estándar.

Códigos de salida: `0` correcto · `1` error general · `2` contenedor alterado, malformado o no
soportado · `3` autenticación fallida o bloqueada · `4` ninguna identidad propia es destinataria.

## 9. Registro de eventos

`events.log` en el directorio de datos: una línea JSON por operación con hora, operación,
resultado y, como mucho, una huella corta o un contador. Nunca rutas, contenido ni credenciales.
