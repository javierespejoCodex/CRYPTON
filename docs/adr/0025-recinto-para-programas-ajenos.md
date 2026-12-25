# ADR-0025: Recinto para programas ajenos
Estado: programada; `win-custody` pendiente de que la valide el autor
Fecha: 2026-12-23

## Contexto
El asistente de IA (ADR-0024) y el mensajero (ADR-0023) ejecutan código que se trata como hostil. El aislamiento es obligatorio,
con bibliotecas evaluadas y sin permitir `unsafe` en CRYPTON. La propuesta de la etapa 4 sugería `rappct` para Windows, sujeta a
evaluación.

## Alternativas consideradas
Evaluación del 2026-12-23, leyendo el código publicado:

| Windows | Resultado |
|---|---|
| `rappct` 0.13.3 | **Descartada.** Arranca el programa y *después* le pone los límites; si eso falla, lo deja vivo y suelto. No limita el número de procesos. El fallo está avisado en su proyecto (nº 69) y no hay versión publicada desde octubre de 2025 |
| `win-custody` 0.1.7 | **Elegida.** El proceso nace ya dentro del recinto y de sus límites, hereda solo lo que se le da y se puede comprobar su identidad antes de que ejecute nada. Cada bloque `unsafe` está justificado. Solo depende de los enlaces de Microsoft |
| `sandboxrs-windows` | Descartada: se apoya en `rappct` y en una función experimental de Windows |
| `heel` | Descartada: 39.000 líneas, con servidor web incluido, para lo que aquí se necesita |
| `workbench-appcontainer` | Descartada: pensada para un solo programa y sin límites de memoria |

| Linux | Resultado |
|---|---|
| `landlock` 0.4.8 y `seccompiler` 0.5.0 | **Elegidas.** Las mantienen el autor de Landlock y el proyecto rust-vmm; uso muy amplio |
| `close_fds` 0.3.2 | **Elegida** para cerrar los archivos heredados sin `unsafe` propio. Muy usada y pequeña, pero sin cambios desde 2021: después se comprueba que no quede ninguno |
| `birdcage`, `hakoniwa` | Descartadas por licencia (GPL, LGPL) |

## Decisión
1. **Módulo propio, `crypton-sandbox`,** que no depende de ningún otro de CRYPTON. Entran unos bytes y salen otros.
2. **Windows:** `AppContainer` sin capacidades y un *job*: un solo proceso, memoria máxima y muerte al cerrarse.
3. **Linux (6.2 o posterior):** Landlock, una lista cerrada de llamadas al sistema con `seccomp` y límites de recursos.
   Los archivos abiertos que deje el lanzador se cierran al arrancar el programa; si queda alguno, no arranca.
4. **El recinto se prueba en cada ejecución.** Antes que el programa, `crypton-cage` intenta desde dentro leer los datos privados y
   unos cebos, escribir fuera y conectarse. Si algo le sale bien, el programa no arranca. Cubre lo que no se puede dar por
   supuesto, como una carpeta con permisos abiertos o una memoria USB sin permisos (exFAT).
5. **Sin recinto no se ejecuta.** No hay modo degradado.
6. **`win-custody` se fija a una versión exacta** y se vuelve a leer su código antes de subirla.

## Consecuencias
* **Ningún programa que se distribuye usa este módulo.** La [medición](../measurements/2026-12-23-asistente.md) descartó el asistente. Se conserva
  para el mensajero (ADR-0023), que lo necesita.
* `win-custody` tiene menos de tres meses, un solo autor y ninguna auditoría. Es el punto más débil de esta decisión.
* Un `AppContainer` puede leer Windows y *Archivos de programa*: sabe qué programas hay instalados. También ve la ruta de su
  carpeta, que suele incluir el nombre de la cuenta de Windows. No puede enviarlo a ningún sitio, salvo en su respuesta, y de ella
  solo se aceptan códigos.
* No protege de un fallo del propio Windows o Linux.
* En Windows va un programa a la vez. La carpeta del programa conserva un permiso de lectura para el recinto. Un archivo que se
  *mueva* a ella después mantiene sus permisos y no se podrá leer: hay que copiarlo.
* Con Linux anterior a 6.2 (por ejemplo, Debian 12) no hay aislamiento, y por tanto tampoco asistente.
* El mensajero necesitará red: habrá que ampliar el recinto y volver a probarlo.

## Validación
`crates/crypton-sandbox/tests/cage.rs`, con un programa hostil real (`tests/attacker`) y su contraprueba: suelto, el mismo programa
sí lo consigue.

* **ST-36:** no lee, lista, cambia ni borra lo ajeno; no crea procesos; no hay TCP ni UDP; no recibe el entorno. Si lo privado se puede leer,
  no arranca nada.
* **ST-37:** se cuelga, muere, agota la memoria o inunda la salida: se corta a tiempo y las reglas de Guardian responden igual.

| Sistema | Estado |
|---|---|
| Windows 11 x86-64 | **Pasan.** Comprobado además a mano: sin salida a internet ni DNS, y sin ver ninguna unidad de disco. Usado con `llama.cpp` en 94 ejecuciones |
| Linux x86-64 y ARM64 | **Pasan** en el CI (núcleo 7.0, ejecución [51367681250](https://github.com/javierespejoCodex/CRYPTON/actions/runs/51367681250)). No se ha usado con un programa real, como en Windows |

> **2026-12-25:** `unsafe` se permite solo en `crypton-hardening` ([ADR-0026](0026-modulo-con-unsafe-para-proteger-el-proceso.md)).
