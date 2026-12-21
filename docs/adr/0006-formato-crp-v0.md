# ADR-0006: Formato CRP 0.1 y política de versiones
Estado: propuesta (D-04 abierta)
Fecha: 2026-12-21

## Decisión
Se adopta la especificación `docs/specs/crp-v0.1.md`. Versión mayor 0 indica formato
experimental: puede cambiar de forma incompatible antes de 1.0. El lector actual acepta solo 0.1;
el resto se rechaza con un error explícito (RNF-10). Los flags no definidos deben ser cero.

Actualización: el lector acepta también 0.2, que añade la firma opcional del remitente
(ADR-0012). Los contenedores sin firma se siguen escribiendo como 0.1.

## Compatibilidad
`crates/crypton-format/tests/vectors/crp-v0.1-basic.crp` es un vector fijo: cualquier versión que
declare leer 0.1 debe abrirlo (RF-17). Igualmente, `crp-v0.2-signed.crp` para 0.2.
