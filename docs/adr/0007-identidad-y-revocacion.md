# ADR-0007: Modelo de identidad, huellas y revocación
Estado: propuesta (D-08 abierta)
Fecha: 2026-12-21

## Decisión
* Identidad = par X25519 (recepción) + par Ed25519 (firma). Ninguna clave se usa para dos fines.
* Huella = SHA-256("CRYPTON/v0/identity-fingerprint" ‖ pk_X25519 ‖ pk_Ed25519).
* Documento público autofirmado (`crypton-identity/v0`, JSON) con nombre, fecha, claves y huella.
* Estados: Activa → Revocada (absorbente). La revocación es un registro firmado por la propia
  identidad (`crypton-revocation/v0`) que se distribuye offline.
* Una identidad revocada no cifra ni descifra; reimportar su documento no la reactiva.

## Pendiente
Revocación por un administrador distinto del titular, roles, antigüedad máxima de la lista de
revocación (ST-14) y estrategia de recuperación de identidad (D-08).
