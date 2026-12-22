# Estado general del proyecto frente a la memoria técnica

Fecha: 2026-12-22. Versión entregable: **1.0.0**. Referencia: memoria técnica
BITCRAFT-CRYPTON-MT-001 v2.0 (cap. 1 «Objetivos generales», cap. 14 «Plan maestro», cap. 15
«Criterios de aceptación» y cap. 17 «Qué se considera éxito de la fase inicial»).

Leyenda: **Cumplido** (hecho y con evidencia) · **Parcial** (hecho en parte o pendiente de una
decisión o revisión) · **No iniciado**.

## 1. Objetivos generales

| # | Objetivo | Estado | Qué hay | Qué falta |
|---|---|---|---|---|
| 1 | Núcleo criptográfico independiente de la interfaz y del SO | **Cumplido** | `crypton-core` sin interfaz; módulos por capas (ADR-0001, 0002); la CLI y el escritorio solo usan `crypton-api`; compila y pasa pruebas en Windows x86-64, Linux x86-64 y Linux ARM64 (Windows ARM64 compila) | — |
| 2 | Proteger archivos y contenedores con autenticación e integridad verificables | **Cumplido** (formato experimental) | Formato CRP 0.1 y 0.2: AEAD por bloques, cabecera autenticada, firma del remitente (ADR-0012); vectores, pruebas negativas y *fuzzing* | Fijar el formato definitivo (D-04) y las bibliotecas (D-01) |
| 3 | Identidades, autorización y ciclo de vida de claves | **Parcial** | Identidades, roles usuario/administrador/operador (ADR-0013), revocación y listas firmadas (ST-14), rotación, certificados y copias selladas (ADR-0011) | Revisión de identidad y autenticación por otra persona (puerta G2); alternativa B de D-03 |
| 4 | Ejecución portable y operaciones esenciales sin Internet | **Cumplido** (etapa 2) | Medio portable con manifiesto firmado, anti-*rollback*, actualización y reparación; nada usa la red; el CI arma y verifica el medio en tres plataformas | Repetir la medición de rastros como administrador, en Linux y con un USB real (en Windows: ningún dato de la sesión fuera del medio; el sistema registra la ejecución) |
| 5 | Comunicaciones directas seguras entre identidades | **No iniciado** | — (etapa 3) | Empieza tras la puerta G2 → 3; antes, estudio de HPKE y MLS (D-05) |
| 6 | Diagnóstico y recuperación sin dar a la IA control sobre secretos | **Parcial** (adelantado) | Diagnóstico sin desellar claves; Guardian con recomendaciones por reglas fijas; reparación firmada del software; copias comprobables y restaurables desde la interfaz | Asistente de IA aislado, monitor y políticas (etapa 4) |
| 7 | USB criptográfico y terminal autónomo reparables y robustos | **No iniciado** | El medio portable software es el precursor | Etapas 5–7, tras la puerta G4 |
| 8 | Documentar decisiones, amenazas, pruebas y límites | **Cumplido** (con decisiones abiertas) | 14 ADR, modelo de amenazas, especificaciones CRP y del medio, guía de usuario, especificación de interfaz, mediciones, estado de la etapa 2 | Cerrar los ADR en «propuesta» (0003–0006); mediciones de Linux y ARM64 en el repositorio |
| 9 | Prácticas profesionales: módulos, pruebas, CI, control de versiones | **Cumplido** | *Workspace* modular; 142 pruebas, vectores, *fuzzing*; CI con formato, *clippy*, pruebas en tres plataformas, política de dependencias, *fuzzing* y mediciones; Git y GitHub | — |

## 2. Etapas del plan maestro

| Etapa | Producto | Estado |
|---|---|---|
| 0 | Investigación | **Cumplida.** ADR iniciales, especificaciones y modelo de amenazas |
| 1 | CRYPTON Software | **Implementada; cierre formal pendiente.** Cumple los 7 criterios de aceptación mínimos (§ 3). Para cerrarla, la memoria pide además ADR aceptados para D-01, D-04 y D-08: D-08 está cerrada (ADR-0011), pero **D-01 (ADR-0004) y D-04 (ADR-0006) siguen en «propuesta»** |
| 2 | CRYPTON USB Portable | **Implementada y probada; puerta G2 → 3 sin cruzar** ([etapa-2.md](etapa-2.md)) |
| 3 | CRYPTON Communications | **No iniciada** |
| 4 | CRYPTON Guardian | **Adelantada en parte:** diagnóstico determinista, recomendaciones por reglas, reparación firmada. Falta lo propio de la etapa: asistente de IA aislado, monitor y políticas |
| 5–8 | Hardware y validación | **No iniciadas.** Solo después de la puerta G4 («nada de hardware» hasta cerrar la etapa 1) |

**Dónde estamos:** al final de la etapa 2. El software de las etapas 1 y 2 está hecho y es la
versión entregable 1.0.0. Antes de empezar la etapa 3 hay que cerrar formalmente la etapa 1 y
cruzar la puerta G2 → 3.

## 3. Criterios de aceptación mínimos del prototipo software (cap. 15)

| Criterio | Estado | Evidencia |
|---|---|---|
| Cifrar y descifrar sin pérdida ni alteración | Cumplido | Pruebas de ida y vuelta, vectores CRP 0.1 y 0.2 |
| Rechazar modificaciones del cifrado o de los datos autenticados | Cumplido | ST-06…ST-09, *fuzzing* |
| Rechazar credenciales incorrectas sin revelar material de clave | Cumplido | ST-01…ST-03 |
| No registrar secretos en los registros | Cumplido | ADR-0008 y sus pruebas |
| Detectar contenedores malformados y versiones no soportadas | Cumplido | Pruebas negativas y *fuzzing* del lector |
| Compilar y pasar las pruebas en las plataformas declaradas | Cumplido | CI en Windows x86-64, Linux x86-64 y Linux ARM64 |
| Documentación de arquitectura, amenazas, uso y limitaciones | Cumplido | `docs/` |

## 4. Qué falta para cerrar las etapas 1 y 2

Decisiones y revisiones que corresponden al autor (no las puede tomar quien escribió el código):

1. **D-01:** aceptar o cambiar las bibliotecas criptográficas (ADR-0004).
2. **D-04:** fijar el formato CRP definitivo (ADR-0006, especificaciones `crp-v0.1` y `crp-v0.2`).
3. **D-09 y D-10:** parámetros de Argon2id y tamaño de bloque (ADR-0005; ya hay mediciones).
4. **Revisión de identidad y autenticación** por otra persona (puerta G2 → 3).
5. **D-03:** evaluar la alternativa B (token físico); requiere un token real.

Trabajo técnico que se puede hacer ya:

6. Añadir al repositorio las mediciones de Linux x86-64 y ARM64. El CI las publica desde ahora
   también en el resumen de cada ejecución (legible sin iniciar sesión); se copian a
   `docs/measurements` tras la próxima ejecución.
7. Medición de rastros (R13): hecha en Windows sin administrador; falta como administrador, en
   Linux y con una memoria USB real.
