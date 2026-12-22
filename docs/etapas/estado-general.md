# Estado general del proyecto frente a la memoria técnica

Fecha: 2026-12-22 (actualizado con las decisiones del autor). Versión entregable: **1.0.0**. Referencia: memoria técnica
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
| 1 | CRYPTON Software | **Implementada; cierre formal pendiente.** Cumple los 7 criterios de aceptación mínimos (§ 3). Para cerrarla, la memoria pide además ADR aceptados para D-01, D-04 y D-08: D-08 está cerrada (ADR-0011); **D-01 está cerrada parcialmente** (falta el inventario de auditorías) y **D-04 sigue abierta** por decisión del autor |
| 2 | CRYPTON USB Portable | **Implementada y probada; puerta G2 → 3 sin cruzar:** revisión independiente solicitada; D-03 cerrada (ADR-0015) ([etapa-2.md](etapa-2.md)) |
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

### Decisiones del autor (2026-12-22)

| Decisión | Decisión del autor | ¿Cerrada? | Dónde |
|---|---|---|---|
| D-01 | Mantener RustCrypto y dalek, sujeto a inventario de auditorías y versiones | Parcialmente | ADR-0004 |
| D-04 | Mantener CRP 0.2 experimental; resolver extensibilidad, privacidad y firma antes de 1.0 | No | ADR-0006 |
| D-09 | 64 MiB / 3 como candidato principal; 19 MiB / 2 como mínimo provisional | No, faltan mediciones | ADR-0005 |
| D-10 | 64 KiB / 16 KiB como valores provisionales | No: aclarar el mínimo de 4 KiB y completar mediciones | ADR-0003 |
| G2 → 3 | Solicitar revisión independiente de identidad y autenticación | No cruzar aún | [Solicitud](../revision/identidad-autenticacion.md) |
| D-03 | Mantener A y posponer B hasta definir los requisitos del token | Sí, como decisión de alcance provisional | ADR-0015 |

Lo que queda para cerrar las etapas 1 y 2:

1. **Validar el inventario de bibliotecas** ([inventario-bibliotecas.md](../revision/inventario-bibliotecas.md),
   preparado el 2026-12-22): propone aceptar ADR-0004 con los riesgos declarados (cierra D-01).
2. **Decidir la propuesta de CRP 1.0** ([propuesta-crp-1.0.md](../revision/propuesta-crp-1.0.md)):
   extensibilidad, destinatarios anónimos, firma y mínimo de 4 KiB; después, implementarla
   (cierra D-04 y parte de D-10).
3. **Medición en un equipo modesto real** y decisión del mínimo de 4 KiB (cierran D-09 y D-10;
   Linux y ARM64 ya medidos).
4. **Resultado de la revisión independiente** (cruza G2 → 3).

Trabajo técnico en curso:

5. Mediciones de Linux x86-64 y ARM64: **hechas** ([comparativa](../measurements/2026-12-22-comparativa.md)).
   Apoyan los valores provisionales; para cerrar D-09 falta un equipo modesto real.
6. Medición de rastros (R13): hecha en Windows (equipo real) y en el CI en Linux x86-64, Linux
   ARM64 y Windows como administrador ([informe](../measurements/2026-12-22-rastros-ci.md)): ningún
   dato de la sesión fuera del medio; Windows registra la ejecución (D3DSCache, BAM). Falta: la
   aplicación de escritorio en un Linux con GPU (sin GPU se cierra al arrancar) y una memoria USB
   real.
7. Interfaz en inglés: pendiente; es un trabajo propio (unos 620 textos de la interfaz y los
   mensajes de error del núcleo).
