# ADR-0011: Ciclo de vida de claves y estrategia de recuperación
Estado: aceptada (cierra D-08)
Fecha: 2026-12-21
Aceptada por: Javier Espejo Sánchez, 2026-12-21

## Contexto
RF-16 y CU-15 piden rotación, copia de seguridad, recuperación y baja documentadas y
autenticadas. HU-11 exige que, tras rotar, las claves antiguas dejen de usarse para cifrar y que
la copia se recupere en una prueba controlada. D-08 pide un modelo de custodia, revocación offline
y recuperación. Riesgos: R03 (fuga de claves) y R08 (pérdida de credenciales).

## Alternativas consideradas
1. **Clave maestra o de recuperación compartida** que pueda descifrar todo: contradice el
   principio de «sin claves maestras» (cap. 7) y crea un objetivo único. Descartada.
2. **Fragmentar la credencial o las claves entre custodios** (Shamir): útil para organizaciones,
   pero añade complejidad y procedimientos. Se pospone.
3. **Copia sellada + certificado de revocación anticipado + rotación con sucesora firmada**:
   sencillo, offline y sin nuevos secretos compartidos. **Elegida.**

## Decisión
| Situación | Mecanismo |
|---|---|
| Cambiar la credencial (sospecha, política, recalibrar Argon2id) | `credential change`: nueva sal y KEK con los parámetros actuales del perfil; todas las claves se sellan de nuevo en una única escritura atómica. Las identidades no cambian |
| Renovar una identidad (rotación periódica o cambio de dispositivo) | `identity rotate`: crea una identidad nueva y revoca la anterior como `superseded`, con un registro firmado por la clave antigua que nombra a la nueva. Los contactos que confiaban en la antigua aceptan la nueva sin otra verificación fuera de banda. La antigua conserva el descifrado de lo ya cifrado y nadie puede volver a cifrar hacia ella |
| Perder el equipo o la credencial | Copia de seguridad (`backup`), que se puede comprobar sin restaurar (`backup-check`). Sin la credencial no hay recuperación: es deliberado |
| Perder las claves sin copia, o compromiso sin acceso al equipo | Certificado de revocación anticipado (`identity revocation-cert`), emitido con la identidad activa y guardado fuera del equipo. Cualquier contacto lo aplica con `contact import-revocation` |
| Compromiso con acceso al equipo | `identity revoke --reason compromised`: la identidad deja de cifrar y de descifrar |
| Baja de un dispositivo | `identity revoke --reason retired` y, si procede, rotación en el dispositivo nuevo |

Nota (ADR-0013): con cuentas, `credential change` cambia la credencial de la cuenta en uso y
vuelve a envolver la KEK del almacén con la clave nueva; las claves privadas ya no se vuelven a
sellar. El efecto para el usuario es el mismo: la credencial antigua deja de abrir el almacén.

Nota (1.5.0): volver a envolver la misma KEK no bastaba. Quien tuviera la credencial antigua y una copia antigua de
`keystore.json` sacaba de ahí la KEK, y con ella abría también lo creado después. Ahora cambiar la credencial, poner o
quitar el archivo de clave y eliminar una cuenta **renuevan la KEK** y vuelven a sellar identidades y conversaciones. Si
otra cuenta con acceso a las claves comparte la KEK no se puede, porque haría falta su credencial: se avisa, y se renueva
al eliminarla. Las conversaciones nuevas se preparan en `mensajes.nuevo/`; manda `keystore.json`, así que un corte a medias
se termina o se descarta la próxima vez.

## Consecuencias
* **Positivas:** no hay claves maestras; todo funciona sin conexión; la confianza se transmite
  de una identidad a su sucesora con una firma comprobable.
* **Negativas:**
  * Quien obtenga un certificado anticipado puede revocar la identidad (denegación de servicio),
    aunque no puede suplantarla ni descifrar nada.
  * Una identidad sustituida sigue descifrando: si se sospecha compromiso, debe usarse
    `compromised`, no la rotación.
  * Las copias anteriores a un cambio de credencial siguen abriéndose con la credencial antigua.
* **Trabajo derivado:** antigüedad máxima de revocaciones (ST-14), revocación por un
  administrador, custodia fragmentada para organizaciones y procedimiento de recifrado de
  contenedores antiguos.

## Verificación
* `crates/crypton-keystore`: `change_credential_reseals_everything`,
  `rotation_links_old_and_new`, `revocation_certificate_does_not_change_state`,
  `verify_backup_detects_problems`.
* `crates/crypton-identity`: `successor_is_signed_and_restricted`, `decryption_policy_by_reason`.
* `crates/crypton-core/tests/end_to_end.rs`: `credential_change_keeps_identities_and_data`,
  `rotation_keeps_old_data_and_endorses_new_identity`,
  `compromised_identity_cannot_decrypt_but_superseded_can`,
  `revocation_certificate_recovers_from_lost_keystore`, `backup_can_be_verified_without_restoring`.
* `apps/crypton-cli/tests/cli.rs`: `key_lifecycle_commands`.
