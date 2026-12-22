# ADR-0006: Formato CRP 0.1 y política de versiones
Estado: sustituida por [ADR-0016](0016-formato-crp-1.0.md) (2026-12-22). CRP 0.1 y 0.2 se siguen leyendo, ya no se escriben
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

## Decisión del autor (2026-12-22)
**CRP 0.2 se mantiene como formato experimental.** D-04 **no se cierra**: antes de fijar
CRP 1.0 hay que resolver tres cuestiones que cambian bytes del formato:

1. **Extensibilidad:** cómo se añadirán suites nuevas (p. ej. la híbrida con ML-KEM, D-02) y
   extensiones sin romper lectores, en lugar de acumular versiones menores.
2. **Privacidad de destinatarios:** la referencia de 16 B permite correlacionar contenedores
   dirigidos a la misma identidad; valorar referencias anónimas.
3. **Firma:** revisar el diseño de la firma del remitente de CRP 0.2 (ADR-0012) antes de
   congelarlo.

Los vectores fijos 0.1 y 0.2 se mantienen: CRP 1.0 deberá seguir abriéndolos o declarar la
migración.

Propuesta de diseño para resolverlas (2026-12-22): [propuesta-crp-1.0.md](../revision/propuesta-crp-1.0.md), aceptada por el autor el mismo día.
