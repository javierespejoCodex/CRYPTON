# ADR-0026: Un solo módulo con `unsafe` para proteger el proceso
Estado: programada; pendiente de que la valide el autor
Fecha: 2026-12-25

## Contexto
Hasta ahora ningún módulo de CRYPTON podía usar `unsafe` (ADR-0001, 0024 y 0025). En Windows eso dejaba sin hacer lo que en Linux ya se hacía:

* Si el programa fallaba, Windows podía guardar o enviar una copia de su memoria, con la credencial dentro.
* Cualquier programa del mismo usuario podía abrir el proceso y leerla.
* La credencial de la sesión podía acabar en el archivo de paginación.
* No se sabía si otros usuarios del equipo podían entrar en la carpeta de datos.

Windows solo ofrece esas protecciones con llamadas que Rust considera `unsafe`.

## Alternativas consideradas
| Alternativa | Resultado |
|---|---|
| Dejarlo como límite documentado | Descartada: es una vía real de fuga de la credencial |
| `secmem-proc`, `win_mitigations` y otras bibliotecas publicadas | Descartadas por su descripción, sin leer su código: ninguna dice cubrir los volcados, que es lo principal, y añadirían código ajeno |
| Permitir `unsafe` en `crypton-platform` | Descartada: lo mezclaría con código que no lo necesita |
| **Módulo propio y mínimo** | **Elegida** |

## Decisión
1. **`crypton-hardening` es el único módulo con `unsafe`.** No depende de ningún otro de CRYPTON y no trata claves, formatos ni archivos
   ajenos. Los demás lo siguen prohibiendo con `forbid`.
2. Cada bloque contiene **una sola llamada** y explica por qué es correcta. El compilador exige las dos cosas.
3. **Al arrancar:** sin informes de error con la memoria, sin bibliotecas de red ni inyectadas en todos los programas, y sin crear otros procesos.
4. **Tras comprobar la carpeta del programa:** los demás programas del usuario solo pueden ver que existe, esperarlo y cerrarlo.
5. **Durante la sesión,** la credencial y el archivo de clave están en páginas bloqueadas, que no van al archivo de paginación.
6. **Carpeta de datos nueva** en un disco fijo: si hereda permisos para otros usuarios, se cierra. Si ya existía, no se toca y Guardian avisa.
7. Todo es de mejor esfuerzo: si el sistema no lo admite, CRYPTON funciona igual que antes.

> **2026-12-29, ampliación:** el módulo también pregunta a Windows si la sesión está bloqueada o desconectada y le pide un aviso antes de
> suspender el equipo. Son cuatro llamadas más, sin claves de por medio. Se pregunta una vez por segundo en lugar de crear una ventana oculta
> que reciba avisos, porque necesita mucho menos `unsafe`. Sus bibliotecas (`wtsapi32`, `powrprof`) se cargan después de comprobar la carpeta.

## Consecuencias
* La afirmación «sin `unsafe`» pasa a ser «`unsafe` en un solo módulo pequeño». Hay que revisarlo a mano.
* **No detiene** a un administrador, a un programa que ya estuviera dentro ni a uno que registre el teclado.
* Las copias breves de la credencial en cada operación, la clave del almacén mientras se usa y los búferes de la interfaz **no** están bloqueados.
  La hibernación copia toda la memoria. Contra eso, cifrar el disco (BitLocker, LUKS).
* Un depurador normal ya no puede engancharse al programa publicado.
* En una memoria USB los permisos no se tocan: su dueño no podría entrar desde otro equipo.

## Validación
* `crates/crypton-hardening`: otro proceso intenta abrir la memoria del protegido y no puede; con uno sin proteger, sí.
* `crypton-testkit/tests/architecture.rs`: ningún otro módulo puede relajar la prohibición.
* **Medido en Windows 11 con los programas compilados para publicar (2026-12-25).** Un programa del mismo usuario abrió la memoria de la versión
  anterior y encontró en ella la credencial; con esta, Windows le deniega el acceso. La aplicación de escritorio abre y un lector de
  pantalla la sigue leyendo.
* **Informes de error, con un programa de prueba y las mismas llamadas:** dos fallos provocados generan informe sin ellas y ninguno con ellas.
* **Sin medir:** la paginación real, la pila sombra en marcha (solo que el programa la pide), Windows ARM64 y la parte de Linux, que solo se ha compilado.
