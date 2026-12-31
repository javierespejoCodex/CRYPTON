# Seguridad

CRYPTON es un proyecto personal de aprendizaje, **sin auditar ni certificar**. No lo uses con información real. Lo que no protege está en el
[modelo de amenazas](docs/threat-model/README.md).

## Avisar de un fallo

Usa **Security → Report a vulnerability** en este repositorio: el aviso solo lo ve el autor. Si esa opción no aparece, abre una incidencia que
diga únicamente que quieres avisar de un fallo de seguridad, **sin detalles**.

Incluye la versión, el sistema, los pasos y qué se consigue. No envíes claves, credenciales ni archivos personales. Lo atiende una sola
persona en su tiempo libre: no hay plazo garantizado ni recompensa. Solo se corrige la última versión publicada.

## Comprobar una descarga

1. Descarga solo desde [Releases](https://github.com/javierespejoCodex/CRYPTON/releases).
2. Compara la huella del archivo con la de `SHA256SUMS`:
   * Windows (PowerShell): `Get-FileHash .\CRYPTON-<versión>-windows.zip`
   * Linux: `sha256sum CRYPTON-<versión>-windows.zip`
3. Descomprime en una carpeta vacía y comprueba la firma de la carpeta `CRYPTON` que lleva dentro con una copia de CRYPTON en la que **ya** confíes:

   ```
   crypton medium verify --root <carpeta> --pubkey 28fac1e87999c25ba4e4c8d161648594b58256d1224db729a0438b4174ce1d41
   ```

La huella detecta una descarga dañada o cambiada fuera de GitHub. No protege si alguien controla la cuenta del autor: para eso está la firma, cuya
clave no está en GitHub. La primera vez no hay copia de confianza, y un programa falso puede decir que está bien.

Si aparece un archivo que no venía en el paquete dentro de `bin/`, sobre todo una `.dll`, no abras CRYPTON desde esa carpeta.
