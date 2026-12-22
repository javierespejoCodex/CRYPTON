# Etapa 2 — CRYPTON USB Portable: estado y puerta G2 → 3

Fecha: 2026-12-21. Plan maestro, cap. 14: «Empaquetado Windows/Linux, operación offline,
autenticación, keystore, exportación e importación, diagnóstico de integridad». Prueba de salida:
«primera versión funcional y transportable; pruebas de robo simulado y de anfitrión».

## Requisitos y evidencias

| Requisito | Implementación | Evidencia |
|---|---|---|
| RNF-15 sin instalación permanente; componentes en el medio | Detección de `CRYPTON.portable`; perfil portable y datos en `keystore/` del medio | `portable.rs`: uso desde el medio sin `--home` ni `--profile`; nada en `APPDATA`, `HOME`, `XDG_*` ni temporal |
| Ejecución en Windows y Linux (RNF-06) | `bin/<so>-<arquitectura>/`; scripts de empaquetado `.ps1` y `.sh` | Trabajo `portable` del CI en Windows x86-64, Linux x86-64 y Linux ARM64: arma, firma y verifica el medio con la clave incluida (ejecución 50879943770, commit `8580484`, todo en verde) |
| Operación offline | Ninguna operación usa la red; actualización y reparación desde archivos | Todas las pruebas, sin red |
| Credenciales independientes; claves protegidas (SC-01, R01) | Cuentas con Argon2id; archivo de clave opcional fuera del medio (D-03 A) | ST-01 (robo simulado, con y sin segundo factor), ST-02, ST-03 |
| Diagnóstico de integridad (RF-11, SC-02) | Manifiesto firmado comprobado al arrancar; bloqueo si falla | ST-04, ST-05 (`crypton-update` y `portable.rs`) |
| Actualización firmada con anti-*rollback* (RF-10, RNF-09, SC-05) | `medium install`; suelo `min_version` | ST-11, ST-12 |
| Recuperación del software (RF-12, CU-12, R10) | `recovery/<versión>/` y `medium repair` | Reparación tras alterar el medio, con los datos intactos |
| Artefactos firmados (RNF-16) | `crypton-release`; clave pública incluida al compilar | Empaquetado local con clave de prueba; trabajo `portable` del CI |
| Exportación e importación offline (RF-06) | Contenedores, documentos de identidad, revocaciones y listas como archivos | Pruebas de las etapas 1 y 2 |
| Compatibilidad con versiones físicas futuras | Formato de cuenta con `factor` extensible (alternativa B sin cambios de formato) | ADR-0014 |

## Puerta G2 → 3 (plan maestro, «Criterios de transición»)

| Condición | Estado |
|---|---|
| Identidad y autenticación revisadas | **Sin cumplir, aplazada por el autor** al final de la etapa 4 (2026-12-22; solicitud ya preparada: [documento](../revision/identidad-autenticacion.md)). Implementadas y documentadas (ADR-0007, 0011, 0013, 0014 y 0015); la revisión no la puede hacer quien las escribió |
| Interoperabilidad del formato probada | **Cumplida entre plataformas.** Los vectores CRP 0.1 y 0.2 fijos pasan en Windows x86-64, Linux x86-64 y Linux ARM64 (CI, commit `8580484`); Windows ARM64 compila. CRP 1.0 añade su propio vector fijo (ADR-0016) y es candidato hasta su revisión |
| Límites del anfitrión documentados | **Cumplida.** Modelo de amenazas, § «Límites del anfitrión» y guía § 11 |

Decisiones del autor (2026-12-22):
* **D-03: cerrada** como decisión de alcance provisional: se mantiene A y se pospone B hasta
  definir los requisitos del token ([ADR-0015](../adr/0015-autorizacion-alternativa-a.md)). El
  token **descifrará en su interior**. Queda preparar el almacén antes de congelarlo.
* **D-02: adelantada:** suite híbrida experimental con X-Wing antes de congelar CRP 1.0
  ([ADR-0017](../adr/0017-suite-hibrida-post-cuantica.md)); implementada, con
  identidades v1 y huella nueva. Falta su revisión externa.
* **D-11 (nueva): implementada:** aviso a partir de 7 días y bloqueo a partir de 30 (ADR-0013).
* **D-01: cerrada:** se aceptan RustCrypto y dalek con los riesgos declarados en el inventario
  (ADR-0004).
* **D-04: decidida e implementada** como CRP 1.0 candidato (ADR-0016); se cierra con la revisión
  externa del formato.
* **D-10: cerrada:** bloque de 64 / 16 KiB, mínimo de 4 KiB y escritura agrupada (ADR-0003).
* **D-09: aplazada:** siguen los valores provisionales de Argon2id hasta medir en un equipo modesto real
  (ADR-0005).

**Conclusión.** La etapa 2 está implementada y probada en Windows x86-64, Linux x86-64 y Linux
ARM64. **La puerta G2 → 3 se cruza sin la revisión independiente** de identidad y autenticación, por
decisión del autor: se hará una sola revisión al terminar las etapas 3 y 4. El riesgo que supone está en el
[estado general](estado-general.md), § 4. Antes de la etapa 3 falta preparar el almacén para el token.
