# Estado general del proyecto frente a la memoria técnica

Fecha: 2026-12-23 (actualizado con las decisiones del autor). Versión entregable: **1.0.0**. Referencia: memoria técnica
BITCRAFT-CRYPTON-MT-001 v2.0 (cap. 1 «Objetivos generales», cap. 14 «Plan maestro», cap. 15
«Criterios de aceptación» y cap. 17 «Qué se considera éxito de la fase inicial»).

Leyenda: **Cumplido** (hecho y con evidencia) · **Parcial** (hecho en parte o pendiente de una
decisión o revisión) · **No iniciado**.

## 1. Objetivos generales

| # | Objetivo | Estado | Qué hay | Qué falta |
|---|---|---|---|---|
| 1 | Núcleo criptográfico independiente de la interfaz y del SO | **Cumplido** | `crypton-core` sin interfaz; módulos por capas (ADR-0001, 0002); la CLI y el escritorio solo usan `crypton-api`; compila y pasa pruebas en Windows x86-64, Linux x86-64 y Linux ARM64 (Windows ARM64 compila) | — |
| 2 | Proteger archivos y contenedores con autenticación e integridad verificables | **Cumplido** (formato candidato) | Formato CRP 1.0: AEAD por bloques, cabecera autenticada, destinatarios anónimos, firma del remitente (ADR-0016); lee también 0.1 y 0.2; vectores, pruebas negativas y *fuzzing* | Revisión del formato por otra persona (D-04) |
| 3 | Identidades, autorización y ciclo de vida de claves | **Parcial** | Identidades, roles usuario/administrador/operador (ADR-0013), revocación y listas firmadas (ST-14), rotación, certificados y copias selladas (ADR-0011) | Revisión de identidad y autenticación por otra persona (puerta G2); alternativa B de D-03 |
| 4 | Ejecución portable y operaciones esenciales sin Internet | **Cumplido** (etapa 2) | Medio portable con manifiesto firmado, anti-*rollback*, actualización y reparación; nada usa la red; el CI arma y verifica el medio en tres plataformas | Medir los rastros con un USB real, y los de la aplicación de escritorio en un Linux con GPU (en Windows: ningún dato de la sesión fuera del medio; el sistema registra la ejecución) |
| 5 | Comunicaciones directas seguras entre identidades | **Parcial** (mensajes en archivos) | Especificación de mensajes, modelo formal comprobado, protocolo con vectores fijos (ADR-0020), almacén de mensajes y núcleo (ADR-0021), órdenes `crypton message`, sección *Mensajes* del escritorio, guía de dos equipos y grupos (ADR-0022) | Mensajero, después de la etapa 4 y de la revisión externa (ADR-0023) |
| 6 | Diagnóstico y recuperación sin dar a la IA control sobre secretos | **Cumplido** ([etapa-4.md](etapa-4.md)) | Diagnóstico sin desellar claves; Guardian con recomendaciones por reglas fijas; reparación firmada del software; copias comprobables y restaurables desde la interfaz | Nada más en esta etapa: el asistente de IA se midió y no mejora a las reglas ([informe](../measurements/2026-12-23-asistente.md)) |
| 7 | USB criptográfico y terminal autónomo reparables y robustos | **No iniciado** | El medio portable software es el precursor | Etapas 5–7, tras la puerta G4 |
| 8 | Documentar decisiones, amenazas, pruebas y límites | **Cumplido** (con decisiones abiertas) | 25 ADR, modelo formal de los mensajes, modelo de amenazas, especificaciones CRP y del medio, guía de usuario, especificación de interfaz, mediciones, estado de la etapa 2 | Cerrar los ADR en «propuesta» (0003 y 0005) y declarar estable el 0016 |
| 9 | Prácticas profesionales: módulos, pruebas, CI, control de versiones | **Cumplido** | *Workspace* modular; 406 pruebas, vectores, *fuzzing* ([calidad de las pruebas](../measurements/2026-12-23-cobertura-y-fuzzing.md)); CI con formato, *clippy*, pruebas en tres plataformas, política de dependencias, *fuzzing* y mediciones; Git y GitHub | — |

## 2. Etapas del plan maestro

| Etapa | Producto | Estado |
|---|---|---|
| 0 | Investigación | **Cumplida.** ADR iniciales, especificaciones y modelo de amenazas |
| 1 | CRYPTON Software | **Implementada; cierre formal pendiente.** Cumple los 7 criterios de aceptación mínimos (§ 3). Para cerrarla, la memoria pide además ADR aceptados para D-01, D-04 y D-08: D-08 está cerrada (ADR-0011); D-01 también (ADR-0004); **D-04** está implementada como candidata (ADR-0016) y espera la revisión externa |
| 2 | CRYPTON USB Portable | **Implementada y probada.** Puerta G2 → 3 cruzada sin revisión independiente, por decisión del autor; D-03 cerrada (ADR-0015); almacén preparado para el token (ADR-0019) ([etapa-2.md](etapa-2.md)) |
| 3 | CRYPTON Communications | **Pasos completados; sin revisión externa ni prueba con equipos reales**: [especificación](../specs/mensajes-v0.1.md) y [modelo formal](../formal/README.md) hechos; protocolo (`crypton-protocol`), almacén de mensajes, núcleo, CLI, pantalla y grupos programados (pasos 3.1 a 3.6). [Diseño del mensajero](../revision/propuesta-mensajero.md) (3.7) aceptado (ADR-0023) |
| 4 | CRYPTON Guardian | **Terminada; cierre provisional** ([etapa-4.md](etapa-4.md)). Diagnóstico por reglas, vigilancia, motor de políticas y reparación firmada. El asistente de IA se midió y se descartó. Falta la revisión externa |
| 5–8 | Hardware y validación | **No iniciadas.** Solo después de la puerta G4 («nada de hardware» hasta cerrar la etapa 1) |

**Dónde estamos:** al final de la etapa 4, la última sin hardware. La versión entregable es la 1.0.0; lo añadido en las etapas 3 y 4
está en el código y aún no en una versión. Lo siguiente es la **revisión externa** ([guía](../revision/guia-revisor.md)). La puerta G4
no se puede cruzar todavía.

## 3. Criterios de aceptación mínimos del prototipo software (cap. 15)

| Criterio | Estado | Evidencia |
|---|---|---|
| Cifrar y descifrar sin pérdida ni alteración | Cumplido | Pruebas de ida y vuelta, vectores CRP 0.1, 0.2 y 1.0 |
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
| D-01 | Aceptar RustCrypto y dalek con los riesgos del inventario | Sí | ADR-0004 |
| D-04 | Aceptar las recomendaciones de CRP 1.0 (extensiones, destinatarios anónimos, firma); implementado | No del todo: la revisión externa se hará al terminar las etapas sin hardware | ADR-0016 |
| D-09 | 64 MiB / 3 como candidato principal; 19 MiB / 2 como mínimo provisional. La medición en un equipo modesto se deja para mucho más adelante | No, aplazada: siguen los valores provisionales | ADR-0005 |
| D-10 | Mínimo de 4 KiB en el formato; bloque de 64 KiB / 16 KiB, con la escritura agrupada en 4 MiB / 256 KiB | Sí, sin medir en un equipo modesto | ADR-0003, 0016 |
| G2 → 3 | Entregar todo a un revisor externo al terminar las etapas que no dependen del hardware (3 y 4). Se cruza la puerta **sin** la revisión que pide la memoria | Cruzada con ese riesgo aceptado | [Guía](../revision/guia-revisor.md) |
| D-03 | Mantener A hasta las etapas de hardware; el token **descifrará en su interior** (la clave privada no sale) | Sí. El almacén ya está preparado, con un token simulado | ADR-0015, 0019 |
| Firma de código | No comprar un certificado por ahora: es un proyecto personal | Sí, de momento | [firma-de-codigo.md](../revision/firma-de-codigo.md) |
| D-02 | Suite híbrida experimental con X-Wing antes de congelar CRP 1.0; sin mezclar destinatarios; ML-DSA más adelante | Implementada, con huella nueva (opción B); falta la revisión externa | ADR-0017 |
| D-05 | Mensajes en contenedores CRP con claves de recepción de un solo uso, sin historial por defecto | Sí: estándares revisados y [modelo formal](../formal/README.md) comprobado. Falta la revisión externa | ADR-0020 |
| D-11 | Listas de revocación: aviso a partir de 7 días, bloqueo de cifrar a terceros a partir de 30; configurable; secuencia contra listas anteriores | Sí, implementada; los plazos se revisarán con el uso | ADR-0013 |

Lo que queda para cerrar las etapas 1 y 2:

1. ~~Validar el inventario de bibliotecas~~ **Hecho** ([inventario-bibliotecas.md](../revision/inventario-bibliotecas.md),
   2026-12-22): ADR-0004 aceptada con los riesgos declarados; D-01 cerrada.
2. ~~Decidir e implementar CRP 1.0~~ **Hecho** (2026-12-22, ADR-0016). Para cerrar D-04 falta la
   **revisión del formato por otra persona** ([especificación](../specs/crp-v1.0.md), § 9). Hasta entonces CRP 1.0 es candidato.
3. **Medición en un equipo modesto real** (cierra D-09): aplazada por el autor.
4. **Revisión independiente**: ya toca. La [guía](../revision/guia-revisor.md) está lista; falta quien la haga.
   * ~~Suite híbrida X-Wing~~ **Hecha** (D-02, [ADR-0017](../adr/0017-suite-hibrida-post-cuantica.md)): se
     revisa junto con el formato y las identidades.
   * ~~Papel del token~~ **Decidido** (D-03, ADR-0015): descifra en su interior.
   * ~~Preparar el almacén~~ **Hecho** ([ADR-0019](../adr/0019-identidades-en-token.md)): admite identidades
     sin clave privada local. Queda decidir cómo recuperar el acceso si se pierde el token.

> **Riesgo aceptado (2026-12-22).** La memoria pide revisar la identidad y la autenticación antes de la
> etapa 3. El autor prefiere una sola revisión con todo el software terminado. Consecuencia: si el
> revisor encuentra un fallo de diseño en las identidades o en CRP 1.0, habrá que corregirlo también
> en lo construido encima (comunicaciones y Guardian). Hasta la revisión, CRYPTON no se
> presenta como revisado, y la suite post-cuántica sigue siendo experimental.

Trabajo técnico en curso:

5. Mediciones de Linux x86-64 y ARM64: **hechas** ([comparativa](../measurements/2026-12-22-comparativa.md)).
   Apoyan los valores provisionales; para cerrar D-09 falta un equipo modesto real.
6. Medición de rastros (R13): hecha en Windows (equipo real) y en el CI en Linux x86-64, Linux
   ARM64 y Windows como administrador ([informe](../measurements/2026-12-22-rastros-ci.md)): ningún
   dato de la sesión fuera del medio; Windows registra la ejecución (D3DSCache, BAM). Falta: la
   aplicación de escritorio en un Linux con GPU (sin GPU avisa y sale con el código 3) y una memoria USB
   real.
7. Interfaz en inglés: **hecha** (Configuración › Preferencias). El núcleo, la CLI y el aviso de
   arranque sin GPU siguen en español.
