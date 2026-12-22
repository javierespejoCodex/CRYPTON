# ADR-0007: Modelo de identidad, huellas y revocación
Estado: propuesta (D-08 cerrada por ADR-0011)
Fecha: 2026-12-21

## Decisión
> **Actualización (ADR-0017, 2026-12-22):** las identidades nuevas son v1: añaden una clave X-Wing
> y su huella cubre las tres claves. Lo que sigue describe las v0, que se siguen leyendo.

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

* Además del registro firmado por el titular, una identidad puede revocarse mediante una lista
  fechada y firmada por una autoridad de revocación (ADR-0013).

## Pendiente
La recuperación de identidad (D-08) se trata en ADR-0011. La revocación por un administrador,
los roles y la antigüedad máxima de la lista de revocación (ST-14) se tratan en ADR-0013.
