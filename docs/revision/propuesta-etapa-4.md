# Propuesta de diseño: etapa 4, Guardian

Fecha: 2026-12-23. Estado: **aceptada por el autor el 2026-12-23**, con las seis recomendaciones del § 11
([ADR-0024](../adr/0024-guardian-propone-y-un-motor-decide.md)).

## 1. Qué hay que conseguir

La memoria (cap. 10 y 14) pide un módulo auxiliar que vigile, diagnostique y ayude a recuperar CRYPTON **sin acceso a
secretos**. Una IA puede interpretar y proponer, nunca decidir ni ejecutar.

| Función | Requisito | Hoy |
|---|---|---|
| Comprobar la integridad del software | RF-11 | Al arrancar desde un medio |
| Diagnóstico con causa probable, evidencia y acciones | RF-11, RF-15, HU-08 | Hallazgos y recomendaciones por reglas, en frases sueltas |
| Reparación con software firmado | RF-12, CU-12 | Hecha, y desde la pantalla |
| Motor de políticas que valida cada propuesta | SC-07 | Hecho (paso 4.3) |
| Monitor durante la sesión | cap. 10 | Hecho (paso 4.2) |
| Asistente de IA aislado | SC-07, R11 | **Falta** |

La prueba de salida es «módulo auxiliar probado sin acceso a secretos». Al cerrar la etapa hay que dar por tratados R07 (actualización
maliciosa) y R11 (la IA ejecuta una acción peligrosa).

**Un problema de partida:** los hallazgos de hoy son textos con nombres de cuentas y personas. No sirven para decidir de forma
automática ni se le pueden dar a una IA. Lo primero es convertirlos en códigos.

## 2. Idea general

```
núcleo ──resumen sin secretos──▶ monitor ──evidencias──▶ reglas ─────────┐
                                                 │                       ├─▶ propuesta ─▶ motor de políticas ─▶ plan verificado
                                                 └─▶ asistente aislado ──┘                     │                    │
                                                     (opcional)                             rechazo        confirmación del usuario
                                                                                                                    │
                                                                                                          recuperación firmada
```

* **Las reglas y el asistente entran por la misma puerta.** El motor no se fía de ninguno, así que quitar el asistente no cambia nada más.
* Si Guardian falla, cifrar, descifrar y los mensajes siguen funcionando.

## 3. Evidencias

Cada evidencia es un **código de una lista cerrada** con valores tipados: números, versiones, fechas o resultados. Por ejemplo,
`software.archivo_alterado {cantidad: 2}` o `cuenta.bloqueada {cantidad: 1}`.

* No existe ningún campo de texto libre. Así **no caben** nombres de personas, cuentas o archivos, rutas, huellas ni mensajes.
* La pantalla sí puede decir qué cuenta es: lo toma del núcleo, no de Guardian.
* Tampoco cabe un texto escrito por un atacante para engañar a la IA (*prompt injection*), por ejemplo en el nombre de un contacto.

## 4. Monitor

Comprobaciones al abrir la sesión, cada cierto tiempo mientras está abierta y a petición:

| Comprobación | Estado |
|---|---|
| Archivos del programa contra el manifiesto firmado | Existe al arrancar; se repetiría con la sesión abierta |
| Cuentas bloqueadas, listas de revocación, temporales, copias de seguridad | Existen |
| Conversaciones o grupos dañados | Existe en *Mensajes*; se añadiría el número |
| Reloj que retrocede o eventos fechados en el futuro | Nuevo |
| Registro de eventos con líneas ilegibles, o que mengua durante la sesión | Nuevo |
| Espacio libre insuficiente para guardar | Nuevo |
| Permisos de la carpeta de datos demasiado abiertos | Nuevo |

Tal como se ha programado: cada minuto, y los archivos del medio cada 10. El espacio libre se lee con la biblioteca `fs4`,
para no usar `unsafe`. **Los permisos de la carpeta solo se comprueban en Linux:** en Windows haría falta `unsafe`.

**No es un antivirus ni un servicio en segundo plano:** solo funciona con CRYPTON abierto. Quien controle el equipo puede engañarlo
o quitarlo, igual que al propio programa. Detecta averías y manipulaciones torpes.

## 5. Motor de políticas y plan verificado

Las acciones también son una lista cerrada, en tres clases:

| Clase | Ejemplos | Quién la ejecuta |
|---|---|---|
| Informar | Repetir una comprobación, abrir una pantalla | Guardian |
| Software | Reinstalar desde la copia firmada, borrar temporales de CRYPTON | Módulo de recuperación, **tras confirmar** |
| Claves e identidades | Renovar, revocar, cambiar la credencial, restaurar una copia | **Nunca Guardian:** solo abre la pantalla, donde el usuario se autentica como siempre |

Una propuesta solo contiene el código de la acción y las evidencias en que se apoya. **Los datos concretos (qué paquete, qué
carpeta) los pone el motor,** no quien propone. El motor comprueba:

1. que la acción existe y que el rol de la cuenta la permite;
2. que las evidencias citadas son reales y actuales, y justifican esa acción;
3. si afecta al software: firma, versión y compatibilidad, con el verificador que ya existe (`crypton-update`).

Si todo es correcto produce un **plan verificado**: caduca a los pocos minutos, sirve una vez y queda ligado al estado que se
examinó. En Rust, el módulo de recuperación solo aceptará ese tipo, y solo el motor podrá crearlo. Saltárselo no compilará. Antes de ejecutar se
vuelve a comprobar todo.

La pantalla muestra siempre **causa, evidencia y acción**, no solo la conclusión.

## 6. Asistente de IA

### Qué puede aportar, con franqueza

Con evidencias codificadas y una lista corta de causas, unas buenas reglas resuelven la mayoría de los casos, siempre igual y al
instante. Una IA solo podría aportar al **ordenar causas cuando coinciden varios fallos**. Está por demostrar que lo haga mejor. Por eso
se propone medirlo antes de incluirlo (§ 8).

### Opciones

| | A. Sin IA | B. Modelo dentro de CRYPTON | C. Modelo local en un proceso aislado | D. Servicio en la nube |
|---|---|---|---|---|
| Sale información del equipo | No | No | No | Sí |
| Un fallo del modelo alcanza las claves | — | **Sí:** comparte memoria | No, si el aislamiento aguanta | No |
| Coste | Ninguno | Ninguno | Ninguno | De pago |
| Funciona sin conexión | Sí | Sí | Sí | No |
| Cumple la memoria (procesos separados) | — | No | Sí | No (exige red) |

**Recomendación: C, opcional y apagado por defecto.** B y D quedan descartadas.

### Por qué hay que aislarlo

El programa habitual para esto es `llama.cpp`. Consultado el 2026-12-23:
* Su lector de modelos acumula avisos de seguridad de gravedad alta: al menos dos publicados por el proyecto en marzo de 2026, y otros de terceros
  en diciembre. Un archivo de modelo manipulado puede ejecutar código.
* Sus autores piden ejecutar los modelos que no sean de confianza **siempre en un entorno aislado**.
* Su vía privada para comunicar fallos está desactivada, así que pueden hacerse públicos antes de tener arreglo.

Por tanto se trata como **código hostil**:
* Proceso aparte, sin red, sin acceso a la carpeta de CRYPTON y con memoria y tiempo limitados. Windows: AppContainer sin
  permisos de red. Linux: Landlock y `seccomp`. **Es el mismo aislamiento que necesita el mensajero** (ADR-0023): se hace una vez.
* Recibe las evidencias por la entrada estándar y responde por la salida. No abre puertos.
* **Si no se puede aislar, no hay asistente.** Las reglas siguen.

### Qué puede responder

Solo códigos: una causa de la lista, las evidencias en que se apoya y una acción de la lista. Una gramática obliga al
modelo a ese formato y **el motor lo valida igualmente**. No se muestra ningún texto escrito por la IA: las explicaciones son las nuestras,
revisadas y traducidas. Lo peor que puede hacer es señalar una causa equivocada, junto a la evidencia real que la desmiente.

El precio es que no habrá un chat ni explicaciones a medida.

### Modelo

Candidatos para la medición, con licencia Apache 2.0 y archivos publicados por sus autores: Qwen3 de 1,7 mil millones de parámetros (1,8 GB) y de 4 mil millones (2,5 GB).
Necesitan al menos esa memoria libre. **CRYPTON no los distribuye**, ni tampoco `llama.cpp`: el usuario los descarga y CRYPTON solo acepta
archivos cuyo SHA-256 figure en su lista. En el medio portable no se incluyen.

## 7. Amenazas

| Amenaza | Respuesta | Lo que queda |
|---|---|---|
| La IA propone algo dañino, o un atacante la induce | Lista cerrada, motor, confirmación; nunca toca claves | Puede señalar una causa equivocada |
| Filtrar secretos o nombres a la IA | Las evidencias no tienen dónde llevarlos | — |
| Modelo o programa manipulado | Resumen fijado para el modelo, proceso aislado, salida validada | Un fallo del aislamiento del sistema |
| Confirmar sin leer | Se explica qué cambia y qué no; el software no toca los datos | El usuario puede aceptar igualmente |
| El estado cambia entre examinar y ejecutar | El plan caduca y se vuelve a comprobar | — |
| Reparar con una versión antigua o ajena | Firma y versión mínima, ya implementadas | La clave de publicación (SC-05) |
| Borrar el rastro en el registro de eventos | Se avisa si mengua durante la sesión | Entre sesiones no se detecta: el registro no va firmado |
| Avisos constantes que se acaban ignorando | Un aviso por causa, con prioridad, sin repetir en la sesión | — |

## 8. Medición del asistente

Antes de ver ningún resultado se escriben **al menos 60 casos** con su causa correcta, incluidos fallos simultáneos y evidencias
contradictorias. Se comparan las reglas y los dos modelos en este equipo.

**Se incluye solo si,** en los casos con varios fallos, acierta la causa principal al menos 10 puntos más que las reglas, no
empeora en los sencillos y responde en menos de 30 segundos. Si no, la etapa se cierra **sin IA**, con la medición publicada y el
hueco preparado. La memoria pide que esté aislada y sin autoridad, no que se use a cualquier precio.

**Resultado:** las reglas aciertan el 62 %; los modelos, el 51 % y el 49 %. **La etapa se cierra sin IA**
([informe](../measurements/2026-12-23-asistente.md)).

## 9. En el código

* `crypton-guardian`, nuevo: evidencias, reglas, motor y planes. Puede usar `types`, `update` y `platform`; **nunca** `keystore`,
  `core` ni `auth`. La prueba de arquitectura ya lo impide.
* El resumen de estado es un tipo de `crypton-types` (`health`). El núcleo lo rellena, Guardian lo lee y `crypton-api` los une.
* **El lanzador aislado choca con una regla del proyecto:** todo el código de CRYPTON tiene prohibido `unsafe`, y aislar un proceso en Windows
  exige llamadas al sistema que lo usan. Se propone **no levantar la prohibición** y usar bibliotecas externas, evaluadas como las demás (D-01):
  `landlock` y `seccompiler` en Linux, y `rappct` en Windows. **Evaluado en el paso 4.5:** `rappct` no la supera y se usa `win-custody`
  ([ADR-0025](../adr/0025-recinto-para-programas-ajenos.md)).
* CLI: `crypton guardian status`, `plan` y `apply`. Pantalla: la sección *Guardian*, con causas y planes en lugar de frases.

| Prueba | Comprueba |
|---|---|
| ST-15 | Un agente simulado que intenta saltarse el motor: acciones inventadas, evidencias falsas, formato roto, textos enormes |
| ST-16 | Guardian no enlaza con módulos con claves (existe) |
| ST-34 | Con nombres y rutas trampa en el almacén, ninguno aparece en las evidencias |
| ST-35 | Un plan caducado, repetido o de otro estado no se ejecuta |
| ST-36 | El proceso aislado no puede leer el almacén, abrir red ni escribir fuera de su carpeta |
| ST-37 | El asistente se cuelga, muere o agota la memoria: CRYPTON sigue y las reglas responden |

## 10. Orden de trabajo

| Paso | Resultado | Se da por bueno cuando |
|---|---|---|
| 4.1 **(hecho)** | Evidencias y causas codificadas; `crypton-guardian` con las reglas actuales | ST-34, y se conservan todas las recomendaciones de hoy |
| 4.2 **(hecho)** | Monitor | Cada comprobación detecta su avería, provocada a propósito |
| 4.3 **(hecho)** | Motor de políticas y plan verificado; la reparación pasa por él | ST-15 y ST-35 |
| 4.4 **(hecho)** | CLI y pantalla. Además, reparar con un paquete firmado de la misma versión si falla la copia de recuperación del medio | Capturas en español e inglés, claro y oscuro |
| 4.5 **(hecho en Windows; en Linux falta ejecutar las pruebas en el CI)** | Lanzador aislado en Windows y Linux | ST-36 y ST-37 en los dos sistemas |
| 4.6 **(hecho: no se incluye)** | Medición del asistente | Informe, y decisión de incluirlo o no según el § 8 |
| 4.7 **(hecho; el cierre es provisional, ver [etapa-4.md](../etapas/etapa-4.md))** | Cierre: amenazas, riesgos R07 y R11, y documentación para la revisión externa | Un revisor puede empezar sin preguntar |

Los pasos 4.1 a 4.4 son útiles por sí solos y no dependen de la IA.

**Después, la puerta G4 hacia el hardware** pide núcleo estable, mediciones reales, API documentada y pruebas reproducibles. Seguirán
pendientes la medición en un equipo modesto (D-09) y la revisión externa, aplazadas por el autor.

## 11. Decisiones del autor

| Nº | Decisión | Recomendación |
|---|---|---|
| 1 | Orden | **Primero lo determinista** (4.1 a 4.4); la IA, al final |
| 2 | Tipo de IA | **Solo local, opcional y apagada por defecto.** Nada en la nube |
| 3 | Qué puede decir | **Solo códigos de una lista.** Sin chat ni textos suyos |
| 4 | Si se incluye | **Solo si mejora a las reglas** en la medición del § 8 |
| 5 | Aislamiento | **Obligatorio.** Sin él, no hay asistente. Con bibliotecas evaluadas, sin permitir `unsafe` en CRYPTON |
| 6 | Claves e identidades | **Guardian nunca actúa sobre ellas:** solo abre la pantalla |

Los plazos y umbrales son provisionales.

## Fuentes

* `llama.cpp`: [política de seguridad](https://github.com/ggml-org/llama.cpp/blob/master/SECURITY.md),
  [avisos publicados](https://github.com/ggml-org/llama.cpp/security/advisories) y
  [gramáticas](https://github.com/ggml-org/llama.cpp/blob/master/grammars/README.md). De terceros:
  [CVE-2026-131833](https://zerohour.day/cves/CVE-2026-131833).
* Modelos: [Qwen3-1.7B](https://huggingface.co/Qwen/Qwen3-1.7B-GGUF) y [Qwen3-4B](https://huggingface.co/Qwen/Qwen3-4B-GGUF).
* Aislamiento: [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) y
  [Landlock](https://man7.org/linux/man-pages/man7/landlock.7.html) (el control de red TCP exige Linux 6.7; `seccomp` cubre los anteriores).
