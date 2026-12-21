# ADR-0007: Modelo de identidad, huellas y revocación
Estado: propuesta (D-08 cerrada por ADR-0011)
Fecha: 2026-12-21

## Decisión
* Identidad = par X25519 (recepción) + par Ed25519 (firma). Ninguna clave se usa para dos fines.
* Huella = SHA-256("CRYPTON/v0/identity-fingerprint" ‖ pk_X25519 ‖ pk_Ed25519).
* Documento público autofirmado (`crypton-identity/v0`, JSON) con nombre, fecha, claves y huella.
* Estados: Activa → Revocada (absorbente). La revocación es un registro firmado por la propia
  identidad (`crypton-revocation/v0`) que se distribuye offline.
* Nunca se cifra hacia una identidad revocada; reimportar su documento no la reactiva.
* Política de descifrado según el motivo (actualizada por ADR-0011):
  * `compromised` y `retired`: la identidad no descifra (ST-13).
  * `superseded` (rotación): conserva el descifrado de lo ya cifrado.
* Un registro `superseded` puede incluir `successor` (huella de la identidad nueva) dentro de lo
  firmado. Sin ese campo, los bytes firmados son los mismos que antes, así que los registros
  anteriores siguen siendo válidos.

## Pendiente
Revocación por un administrador distinto del titular, roles y antigüedad máxima de la lista de
revocación (ST-14). La recuperación de identidad (D-08) se trata en ADR-0011.
