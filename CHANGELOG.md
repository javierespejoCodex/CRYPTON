# Changelog

## [Sin publicar]

### Añadido
- `crypton-desktop`: aplicación de escritorio (egui) sobre `crypton-api` (RF-19). Incluye
  creación y desbloqueo del almacén, cifrado con resumen previo y avisos sobre los destinatarios
  (RNF-14), inspección, verificación y descifrado, identidades y contactos, revocación con
  confirmación escrita y copia de seguridad.
- Bloqueo de sesión manual y por 5 min de inactividad (RF-07, CU-08, HU-09), con la máquina de
  estados de `crypton-auth`, que ahora se reexporta en la API.
- Advertencia permanente de equipo no confiable (SC-04).
- CI: bibliotecas de sistema de Linux para la interfaz. `deny.toml`: excepciones de licencia de
  las dependencias gráficas.

## [0.1.0] — 2026-12-21
Primera versión: prototipo de la etapa 1 (CRYPTON Software).

### Añadido
- Workspace modular con 11 bibliotecas y la CLI `crypton`; reglas de dependencia verificadas.
- Contenedor CRP 0.1 (provisional): X25519 + HKDF-SHA-256 + ChaCha20-Poly1305, streaming por bloques.
- Almacén de claves con Argon2id, identidades X25519/Ed25519 autofirmadas, contactos y revocación.
- Política de intentos con espera creciente y máquina de estados de sesión.
- Copia de seguridad/restauración, registro de eventos sin secretos, perfiles desktop/portable/minimal.
- Pruebas KAT, negativas, de seguridad, integración, interoperabilidad, arquitectura y CLI.
- Documentación: arquitectura, especificación CRP 0.1, modelo de amenazas, guía de usuario, ADR 0001–0008.
