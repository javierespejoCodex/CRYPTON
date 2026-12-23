# Manual de ciclo de vida de claves y recuperación

Procedimientos de CRYPTON 0.1 para mantener tus claves y recuperarte de pérdidas o compromisos.
Decisión de diseño: [ADR-0011](../adr/0011-ciclo-de-vida-y-recuperacion.md).

> **Principio:** CRYPTON no tiene clave de recuperación. Si pierdes **a la vez** la credencial de
> todas las cuentas de administrador y de usuario del almacén y todas las copias, los datos
> cifrados para ti no se pueden recuperar. Es deliberado.
>
> Con varias cuentas (ADR-0013), perder la credencial de una no es grave: un administrador puede
> eliminarla y crear otra (`crypton account remove` / `account add`). Por eso conviene tener una
> segunda cuenta de administrador con su credencial guardada aparte.

## 1. Al crear una identidad (hazlo una vez)

1. Crea la identidad y comparte su documento público.
2. **Emite un certificado de revocación anticipado** y guárdalo fuera del equipo (USB guardado
   bajo llave, papel impreso o caja fuerte):

   ```powershell
   crypton identity revocation-cert "Ana" -o ana.revocacion-anticipada.json
   ```

   La identidad sigue activa. Quien tenga el certificado puede revocarla, pero no suplantarla ni
   descifrar nada.
3. **Haz una copia de seguridad y compruébala:**

   ```powershell
   crypton backup -o copia.json
   crypton backup-check copia.json
   ```

   Guarda la copia en un lugar distinto de la credencial.

En la app de escritorio: *Identidades → Certificado…* y *Claves y copias → Guardar copia… /
Comprobar copia…*.

## 2. Mantenimiento

| Cuándo | Qué hacer |
|---|---|
| Crees que alguien vio tu credencial, o toca renovarla | `crypton credential change`. Después haz una copia nueva: las anteriores siguen abriéndose con la credencial antigua |
| Renovación periódica de la identidad o cambio de equipo | `crypton identity rotate "Ana" --out-dir para-contactos` y envía `<huella-nueva>.cambio.json` |
| Tras cualquier cambio en identidades o contactos | Haz una copia nueva y compruébala |

**Rotación.** Genera `<huella-nueva>.cambio.json`, con todo lo necesario. Tus contactos lo aplican de una vez:

```powershell
crypton contact import <huella-nueva>.cambio.json
```

Para contactos que aún usen la versión 1.0.0, la CLI genera además las dos partes por separado:
- `<huella-nueva>.cid.json`: el documento público de la identidad nueva;
- `<huella-antigua>.revocation.json`: la revocación de la antigua, firmada por ella y con el nombre
  de la nueva.

Esos contactos importan las dos:

```powershell
crypton contact import-revocation <huella-antigua>.revocation.json
crypton contact import <huella-nueva>.cid.json
```

CRYPTON les indica que la identidad nueva está **avalada** por la anterior. Tú sigues pudiendo
descifrar lo que te enviaron a la identidad antigua.

## 3. Incidentes

| Situación | Procedimiento |
|---|---|
| **Se ha perdido o roto el equipo** (tienes copia y credencial) | En el equipo nuevo: abre CRYPTON y elige **Restaurar una copia** (o `crypton --home <carpeta> restore copia.json`). Si el equipo perdido pudo quedar en manos de terceros, cambia la credencial y rota las identidades |
| **Has olvidado la credencial** (tienes copia) | La copia está sellada con la misma credencial y no sirve. Distribuye tu certificado anticipado, crea un almacén e identidades nuevas y pide que te reenvíen los datos |
| **Robo del equipo o sospecha de compromiso** (tienes acceso) | `crypton identity revoke "Ana" --reason compromised` y distribuye el registro. Una identidad comprometida **no** descifra ni siquiera lo antiguo. Crea una identidad nueva y verifica su huella con tus contactos por otro canal: no hay aval, porque la clave antigua ya no es de fiar |
| **Robo o pérdida sin acceso a las claves** | Distribuye el certificado de revocación anticipado. Tus contactos lo aplican con `crypton contact import-revocation`. Luego crea una identidad nueva |
| **Un dispositivo se retira** | `crypton identity revoke "<identidad>" --reason retired` |
| **Has perdido el archivo de clave** (segundo factor) | La cuenta no se abre sin él. Entra con otra cuenta de administrador y crea una cuenta nueva, o restaura una copia de seguridad hecha antes de activarlo. Si nadie más tiene acceso, trátalo como una credencial olvidada |
| **Te han robado el medio portable** | Sin la credencial (y el archivo de clave, si lo usas) no se abre. Aun así, si pudieron ver la credencial, cámbiala desde una copia y rota o revoca las identidades del medio |
| **El software del medio está alterado** (código 8) | No escribas tu credencial con ese programa. Compruébalo desde una copia de confianza: `crypton medium verify --root <medio> --pubkey <clave>`. Repara con `crypton medium repair --root <medio> --pubkey <clave>` o, si su copia de recuperación también falla, añade `--from <paquete>` con un paquete firmado de la misma versión. Tus datos no se tocan |

## 4. Qué protege y qué no

* La copia y el certificado no contienen claves en claro. La copia sin la credencial no permite
  descifrar.
* El certificado anticipado permite a quien lo tenga **revocar** tu identidad: guárdalo con cuidado.
* Revocar no borra las copias de tus datos que otros ya tengan, ni impide que alguien con tu clave
  privada comprometida descifre lo que ya obtuvo.
* La distribución de revocaciones es manual: hasta que un contacto aplica el registro, puede
  seguir cifrando hacia la identidad revocada.
