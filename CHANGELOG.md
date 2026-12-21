# Changelog

## [Sin publicar]

### Añadido
- Pruebas de propiedades del formato CRP con `proptest` (ida y vuelta, cualquier byte alterado,
  cortes, entradas arbitrarias).
- Fuzzing con `cargo-fuzz` (`fuzz/`): cabecera, descifrado completo, documentos de identidad y
  revocaciones. Campaña inicial de 12,3 M ejecuciones sin fallos.
- `tools/crypton-bench` e informe `docs/measurements/2026-12-21-windows-x86_64.md` (Argon2id,
  rendimiento por tamaño de bloque, memoria, sobrecarga, binarios).
- ADR-0009 (CI y dependencias) y ADR-0010 (pruebas, fuzzing y mediciones).
- CI: fuzzing breve por objetivo y mediciones informativas en las tres plataformas.
- Firma opcional del remitente (CU-02, ADR-0012): formato CRP 0.2 (`docs/specs/crp-v0.2.md`).
  Firma Ed25519 de cabecera y bloques; remitente y firma cifrados, visibles solo para los
  destinatarios.
  - `crypton encrypt --sign-as`; `verify`/`decrypt` muestran la autoría.
  - `--require-signature` exige un firmante conocido y activo (código de salida 5); `decrypt`
    no escribe nada si no lo es.
  - App de escritorio: selector «Firmar como» y autoría al verificar o descifrar.
  - Vector de interoperabilidad `crp-v0.2-signed.crp`.
  - Los contenedores sin firma se siguen escribiendo como CRP 0.1.
- ADR-0012 aceptado: diseño de la firma del remitente (CRP 0.2).
- Ciclo de vida de claves (RF-16, CU-15, D-08 / ADR-0011):
  - `crypton credential change`: nueva KEK con los parámetros del perfil y claves selladas de
    nuevo en una escritura atómica.
  - `crypton identity rotate`: identidad nueva y revocación `superseded` firmada que nombra a la
    sucesora. Los contactos ven la nueva como «avalada» y la antigua sigue descifrando lo antiguo.
  - `crypton identity revocation-cert`: certificado de revocación anticipado.
  - `crypton backup-check`: comprueba una copia sin restaurarla, desellando todas las claves.
  - Lo mismo en la app de escritorio (pestaña «Claves y copias»; Rotar y Certificado en
    Identidades).
- Manual de recuperación (`docs/user-guide/recuperacion.md`).
- ADR-0011 aceptado: queda cerrada la decisión D-08 (estrategia de recuperación de identidad).
- ADR-0009 y ADR-0010 aceptados: política de CI y dependencias, y estrategia de pruebas, fuzzing
  y mediciones.

### Corregido
- El resumen SHA-256 de la firma solo se calcula al firmar o al verificar una firma. Descifrar sin
  firma pasa de ~135 a ~500 MiB/s.

### Cambiado
- Los permisos de las carpetas privadas se aplican desde `crypton-platform`
  (`restrict_dir_to_owner`): ya no queda código condicional por sistema fuera de ese módulo (RNF-07).
- Política de descifrado por motivo de revocación: `superseded` conserva el descifrado;
  `compromised` y `retired` no (ADR-0007).
- `IdentitySummary` incluye `successor` y `predecessor`.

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
