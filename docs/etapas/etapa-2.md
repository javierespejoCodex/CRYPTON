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
| Identidad y autenticación revisadas | **Pendiente de revisión humana.** Implementadas y documentadas (ADR-0007, 0011, 0013 y 0014); la memoria exige revisarlas, y esa revisión no la puede hacer quien las escribió |
| Interoperabilidad del formato probada | **Cumplida entre plataformas.** Los vectores CRP 0.1 y 0.2 fijos pasan en Windows x86-64, Linux x86-64 y Linux ARM64 (CI, commit `8580484`); Windows ARM64 compila. El formato sigue siendo experimental hasta decidir D-04 |
| Límites del anfitrión documentados | **Cumplida.** Modelo de amenazas, § «Límites del anfitrión» y guía § 11 |

Decisiones abiertas que afectan a la etapa:
* **D-03:** alternativa A implementada como prototipo; B queda por evaluar con un token real.
* **D-01 y D-04:** bibliotecas criptográficas y formato CRP definitivo.
* **D-09 y D-10:** parámetros de Argon2id y de antigüedad de revocación.

**Conclusión.** La etapa 2 está implementada y probada en Windows x86-64, Linux x86-64 y Linux
ARM64. **La puerta G2 → 3 no se cruza todavía.** Faltan la revisión de identidad y autenticación
y las decisiones D-03 y D-04. Hasta entonces, las etapas 3 y siguientes no empiezan.
