# CRYPTON — Especificación de la interfaz de usuario (UI/UX)

Estado: **implementada en `apps/crypton-desktop`** (etapa 2). Este documento recoge el escrito de
diseño del autor, adaptado a lo que el código hace hoy. Cada apartado separa lo **actual** de lo
**futuro**; nada futuro aparece en la interfaz como si funcionara.

Código: `apps/crypton-desktop/src/theme.rs` (identidad visual y componentes),
`src/app.rs` (estado, barra lateral, cabecera, pie, teclado, arrastrar archivos),
`src/app/*.rs` (una sección por archivo) y `src/logic.rs` (reglas comprobables sin ventana).

---

## 1. Principios de diseño

1. **Herramienta de ingeniería sobria, con identidad propia.** Sin estética «hacker», sin
   efectos luminosos y sin animaciones decorativas (las animaciones de egui están
   desactivadas). La marca es un escudo plano con cerradura, dibujado en verde azulado.
2. **No prometer más de lo comprobado.** No hay un indicador único de «sistema seguro». Cada
   componente (sistema, sesión, identidad, integridad, servicios) tiene su propio estado.
3. **Sin funciones inventadas.** Lo que no existe (envío directo de mensajes, asistente con IA) no se
   muestra.
4. **Sin anotaciones internas.** La interfaz no muestra códigos de requisitos ni de decisiones
   (CU, ST, D-…). Que no es un producto certificado ni homologado se dice en la pantalla de
   acceso («Úsalo solo en equipos de confianza») y en Configuración › Acerca de.
5. **La interfaz no decide la seguridad.** Solo evita errores del usuario (RNF-14); el núcleo
   vuelve a autorizar y verificar cada operación.

## 2. Paleta y tipografía

| Uso | Color | Hex |
| --- | --- | --- |
| Barra lateral, títulos | Azul marino | `#14284B` |
| Acción principal, sección activa | Verde azulado | `#1B8A8F` |
| Fondo | Blanco cálido | `#F4F5F2` |
| Bordes, separadores | Gris neutro | `#D9DEE5` |
| Texto | Gris oscuro | `#303844` |

**Modo oscuro** (Configuración › Aspecto: claro, por defecto; oscuro; o el del sistema): cambian el fondo
(`#11161D`), los paneles (`#1B222C`), los bordes (`#374250`), el texto (`#D9DFE7`) y los títulos (`#C3D5F3`).
La cabecera, la barra lateral y la acción principal son iguales en los dos. Los colores de estado se
aclaran y conservan su significado. `theme::tests::text_is_readable_in_both_modes` exige un
contraste de 4,5 (WCAG 2.1 AA) en los dos modos. En el código, los colores del contenido son
funciones (`theme::ink()`…) y los de marca, constantes.

Colores funcionales, siempre con **símbolo y texto** (no dependen solo del color):

| Significado | Símbolo | Color |
| --- | --- | --- |
| Completado o verificado | ✔ | verde `#2A752E` |
| Aviso | ⚠ | ámbar `#A86200` |
| Error, bloqueo o crítico | ✖ | rojo `#B71C1C` |
| Información | ℹ | azul `#1F5FA8` |

Tonos de marca: azul marino oscuro `#0E1D38` (barra lateral), `#223D6A` (elemento
seleccionado) y gris azulado `#A9B6C8` (texto secundario sobre azul).

Tipografía: la sans-serif de egui (Ubuntu-Light / Noto) a 13 px; títulos de pantalla a 19 px
con un filete verde azulado; huellas y rutas en monoespaciada. Paneles blancos con esquinas de
6 px, sombra suave y un acento verde azulado junto al título. Diseño compacto y adaptable:
ventana inicial de 900 × 620 (mínimo 680 × 440); por debajo de 820 px de ancho la barra
lateral se pliega a iconos, la cabecera omite los textos accesorios y el contenido se desplaza
en lugar de recortarse. El tamaño del texto se puede ampliar en
Configuración (100 %, 115 %, 130 %).

Idioma: español (por defecto) o inglés, a elegir en Configuración › Preferencias; el cambio
se aplica al momento, sin reiniciar. Todas las preferencias (también el aspecto, el
tiempo de bloqueo y los primeros pasos) se guardan en `interfaz.conf`, en la carpeta de datos y fuera del almacén de claves (no son secretos y se
leen antes de iniciar sesión). Los grupos de destinatarios van en `grupos.conf`, en la misma carpeta.

La ruta del almacén solo se muestra en Configuración › Acerca de; la pantalla de acceso
muestra la cuenta con la que se entra (la cuenta, p. ej. `admin`, no es el nombre de la
identidad).

## 3. Navegación

Barra lateral a la izquierda (azul marino oscuro) con un icono y el nombre de cada sección; la
activa resaltada con una barra verde azulada. Cabecera azul marino con: marca, **estado de la
sesión**, cuenta y rol, **integridad del software**, cuenta atrás del bloqueo automático y el
botón **Bloquear**. Pie con la operación en curso, el último mensaje (el historial al pasar el
ratón), la versión y, si procede, el aviso de plataforma no soportada. Las pantallas de acceso
muestran una banda de marca sobre el formulario.

Las secciones que el rol no puede usar **no se muestran** (ADR-0013):

| Sección | Usuario | Administrador | Operador |
| --- | --- | --- | --- |
| Inicio | ✔ | ✔ | ✔ |
| Cifrar / Descifrar | ✔ | ✔ | — |
| Contenedores | ✔ | ✔ | ✔ (solo metadatos) |
| Identidades | consulta | ✔ | — |
| Mensajes | ✔ | ✔ | — |
| Guardian | ✔ | ✔ | ✔ |
| Configuración | ✔ | ✔ + cuentas, copias, revocación | ✔ |

(Regla probada en `logic::tests::sections_by_role`.)

## 4. Mapa de pantallas

```
Sin almacén ──► Crear almacén ──► (sesión activa) ──► Identidades
            └─► Restaurar una copia ──► (sesión activa) ──► Inicio
Con almacén ──► Sesión bloqueada ──► Autenticando ──► Inicio
Software del medio no íntegro ──► Pantalla de bloqueo + reparación
Sesión activa:
  1 Inicio  2 Cifrar  3 Descifrar  4 Contenedores  5 Identidades
  6 Mensajes  7 Guardian  8 Configuración
  Diálogos: Cerrar y borrar conversación, Revocar, Renovar identidad, Reparar software, selector de archivos
```

## 5. Descripción por pantalla

**Inicio.** Accesos directos «Cifrar un archivo» y «Descifrar un contenedor». Un panel
*Estado* con una fila por componente, cada una con su propio indicador: *Sesión* (estado,
cuenta, rol, segundo factor), *Identidad activa* (nombre, huella, confianza), *Software*
(íntegro y firmado / íntegro sin firma comprobada / no íntegro / instalación local sin
manifiesto), *Revocación* (frescura) y *Sistema* (SO y arquitectura, perfil, última
comprobación). Debajo, *Servicios*: disponibilidad de cada sección. Arriba, para el administrador,
*Primeros pasos* (identidad, copia y archivo de prueba) hasta acabarlos u ocultarlos; después, solo el
recordatorio de copia cuando haga falta.

**Cifrar.** Asistente de cinco pasos (§ 6).

**Descifrar.** Asistente de cinco pasos (§ 7).

**Contenedores.** Abrir un `.crp` (o arrastrarlo) muestra solo **metadatos públicos**: formato
y versión, compatibilidad, algoritmo, tamaño, bloque, cabecera y número máximo de
destinatarios (CRP 1.0 no dice quiénes son; en un contenedor 0.x se ve su nombre si se conoce). Integridad: *Verificar integridad* (sin escribir nada; solo si
alguna identidad propia podría abrirlo). *Exportar copia…* copia el contenedor tal cual. En un medio portable lista
`containers/` e *Importar al medio…* copia uno allí. Las copias comprueban antes la estructura
CRP y nunca sobrescriben.

**Identidades.** Separa conceptos: la *credencial* abre la cuenta; una *identidad* es un par de
claves con nombre; la *clave pública* se comparte (*Exportar pública…*); la *clave privada*
nunca se muestra; la *confianza* es el estado (activa, revocada, sustituida, avalada). Elegir
la *identidad activa* (la que firma por defecto). Administrador: aprovisionar, importar
contactos, *Renovar…* (rotación, CU-15), *Certificado…*, *Revocar…* y eliminar contactos.
Las huellas completas se muestran y los nombres repetidos se marcan. *Huella…* abre la comparación: 16
palabras, QR y huella completa; en un contacto, un campo para lo que diga su titular y *Marcar como
comprobada* (solo si coincide por completo o si se declara haberla comparado de viva voz). Se abre sola
al importar un contacto sin comprobar (ADR-0018). *Exportar cambio…* vuelve a generar el archivo de una
renovación.

**Mensajes** (ADR-0020 a 0022). *Archivo recibido* abre tarjetas y mensajes; *Mensaje abierto* muestra remitente, avisos,
adjuntos y, solo al pedirlo, el texto; *Escribir* elige contacto y contiene el editor; *Conversaciones* enumera lo recibido y lo
enviado sin confirmar, sin contenido. Reglas:

* El texto recibido no se puede seleccionar ni copiar. Los caracteres de control y los que invierten la lectura se ven
  como `<U+202E>` (`logic::visible`).
* Los borradores no se guardan. Al enviar o bloquear se vacían el editor y su historial de deshacer. egui y el sistema de ventanas
  pueden conservar otras copias en memoria, que CRYPTON no puede borrar.
* La ventana se excluye de las capturas de pantalla mientras se ve esta sección (Windows y macOS; en Linux no es posible).
* Sin foco, esta sección, las notas y los textos abiertos no se dibujan (`app/cover.rs`; se puede desactivar en *Configuración*).
* No hay vista previa de adjuntos, y el botón dice que se guardan sin cifrar.
* Si no se puede crear el archivo, lo escrito sigue en el editor.
* *Grupos de conversación* crea, cambia y olvida grupos; al escribir a uno se dice quién lo recibirá. No son los grupos de
  destinatarios de *Cifrar*: van sellados en el almacén, no en `grupos.conf`.
* Un mensaje de grupo muestra a quién se envió, su código y en qué difiere de la lista propia. Adoptarla exige pulsar un botón.
* Con algo a medio escribir, abrir un archivo recibido no cambia a quién va.
* Al elegir un posible mensaje en *Descifrar*, se ofrece abrirlo aquí. Por fuera solo se sabe que podría serlo.

**Guardian.** *Estado de los componentes* (software, sesión, almacén, revocación,
plataforma), con *Comprobar ahora* y la última comprobación; *Diagnóstico del almacén* (sin desellar claves); *Recomendaciones* generadas por
**reglas fijas** (se indica que no son IA), cada una con su causa probable, las evidencias y la
acción, y con *Revisar y aplicar…* si CRYPTON puede hacerla (se confirma en una ventana); *Alertas de esta sesión*; *Recuperación
controlada*: aplicar listas de revocación, ir a copias de seguridad.

**Configuración.** Preferencias (idioma, tamaño del texto, aspecto, tiempo de bloqueo, perfil, almacén,
atajos); credencial (con medidor y sugerencia de frase); archivo de clave (segundo factor); para el administrador: copias de seguridad
(guardar y comprobar), cuentas y roles, revocación (plazos de aviso y bloqueo, autoridades, emitir
lista); *Acerca de* (versión, formatos, plataforma, especificación, licencia).

## 6. Flujo de cifrado

1. **Archivo**: seleccionar o arrastrar; se muestran nombre, tamaño y ubicación; se puede
   cambiar. No se cifra nada todavía.
2. **Destinatarios**: lista con tipo, huella corta y confianza; las revocadas no se pueden
   marcar; buscador por nombre o huella; atajos para marcar los de la última vez (solo en memoria)
   o un grupo guardado; aviso de nombres repetidos. Errores (ninguno, alguno
   revocado) impiden seguir; avisos (no te incluyes, nombres repetidos) se muestran.
3. **Revisión**: archivo, destinatarios, identidad emisora (o sin firma, explicando qué
   implica), formato de salida (CRP 1.0) y destino; sobrescribir es explícito y se puede
   ocultar cuántos destinatarios hay. Si hay
   avisos, hay que marcar «He revisado los avisos».
4. **Autorizar y cifrar**: usa la sesión activa; el núcleo comprueba credencial y rol. Barra
   de progreso (tamaño procesado y porcentaje; en un lote, «Archivo i de n») y botón
   **Cancelar**. Cancelado o interrumpido, no queda contenedor parcial (la API escribe en un
   temporal y renombra al final). En el paso 1 se pueden elegir o arrastrar varios archivos o
   una carpeta: un contenedor por archivo, junto al original.
5. **Resultado**: solo cuando el contenedor está escrito completo: ruta, tamaños, bloques,
   destinatarios, firma, SHA-256 y avisos; *Verificar el contenedor* si eres destinatario.

## 7. Flujo de descifrado

1. **Contenedor**: seleccionar, arrastrar o abrir con doble clic (se elige al iniciar sesión).
2. **Verificación**: se leen estructura y versión (metadatos públicos) y se identifica si una
   identidad propia activa es destinataria («Identidad no autorizada» si no). *Verificar
   autenticidad* comprueba todo el contenedor y la firma sin escribir nada.
3. **Destino**: autoría verificada y avisos; elegir dónde guardar.
4. **Descifrar**: *Autorizar y descifrar*; el núcleo verifica cada bloque.
5. **Resultado**: archivo, tamaño, identidad receptora y autoría.

**Varios contenedores** (o una carpeta): una sola pantalla con la lista, el destino (junto a cada
uno o una carpeta), sobrescribir y «Abrir solo los firmados por una identidad conocida y activa».
La autoría de cada uno se ve en el resultado, después de escribir; quien necesite decidirlo antes
usa esa casilla o abre los contenedores de uno en uno. Los que fallan se listan con su motivo y no
detienen al resto; cancelar conserva los ya terminados.

Si algo falla en cualquier paso, el mensaje dice **«No se ha escrito ningún archivo en
claro»**: el núcleo nunca entrega texto en claro sin verificar (RNF-05).

## 8. Estados de sesión

| Estado | Cuándo | Qué se ve |
| --- | --- | --- |
| Bloqueada | Al abrir, al pulsar *Bloquear sesión* / Ctrl+L, tras 5 min sin actividad | Solo la pantalla de autenticación |
| Autenticando | Mientras se comprueba la credencial | Indicador de progreso |
| Activa | Credencial válida | Barra lateral y secciones del rol |
| Ejecutando operación | Hay una operación en curso | Indicador en cabecera y pie; acciones deshabilitadas |
| Bloqueo temporal | Demasiados intentos fallidos | Cuenta atrás |
| Error seguro | La credencial de la sesión deja de valer durante una operación | Sesión bloqueada con explicación |

Al bloquear se borran credenciales escritas, resultados, verificaciones, metadatos
inspeccionados, diagnósticos y diálogos abiertos; las rutas elegidas se conservan.

## 9. Mensajes, errores y confirmaciones

Mensajes breves y orientados a la acción (`logic::friendly_error`, probado en
`logic::tests::error_messages`). Ejemplos:

* «Archivo cifrado. El contenedor se escribió completo.»
* «No se ha podido verificar la integridad del contenedor: está alterado, truncado o dañado.
  No se ha escrito ningún archivo en claro.»
* «Identidad no autorizada: ninguna identidad propia activa figura entre los destinatarios.»
* «Sesión bloqueada.»
* «La versión del contenedor (CRP x.y) no es compatible.»
* «Credencial incorrecta. El archivo original no se ha modificado y no se ha escrito ningún
  contenedor.»

Confirmaciones: revocar exige escribir el nombre; renovar y reparar abren un diálogo con lo
que va a pasar; eliminar una cuenta exige doble clic; sobrescribir se marca explícitamente.

## 10. Componentes reutilizables (`theme.rs`)

`screen_title`, `card` (panel con título), `notice` (caja de estado con símbolo), `badge`
(etiqueta corta de estado), `kv` / `kv_grid` (filas etiqueta–valor), `primary` y `danger`
(botones), `stepper` (pasos del asistente), `password_field`, `hint`, `path_label`. Las
pantallas solo combinan estos componentes; la futura interfaz *Portable* puede reutilizarlos
porque no dependen del estado de la aplicación.

## 11. Accesibilidad

* Estados con símbolo y texto, no solo color; contraste de texto oscuro sobre fondo claro.
* Teclado: Ctrl+1…Ctrl+8 (secciones), Ctrl+L (bloquear), Esc (cerrar diálogo), Tab y
  Mayús+Tab (recorrer controles), Intro y Espacio (activar); Intro desbloquea.
* Tamaño de texto ampliable; textos de ayuda al pasar el ratón; jerarquía estable (las
  secciones no cambian de sitio).
* egui expone el árbol de accesibilidad (AccessKit) a los lectores de pantalla.

## 12. Actual frente a futuro

| Elemento | Estado |
| --- | --- |
| Inicio, Cifrar, Descifrar, Contenedores, Identidades, Guardian, Configuración | Actual |
| Arrastrar archivos, atajos, tamaño de texto | Actual |
| Cancelar una operación a mitad | Actual: cifrar, descifrar y verificar, con barra de progreso |
| Cifrar varios archivos o una carpeta | Actual: un contenedor por archivo |
| Descifrar varios contenedores o una carpeta | Actual |
| Grupos de destinatarios | Actual: `grupos.conf`, sin secretos |
| Abrir un `.crp` con doble clic | Actual: con el instalador de Windows; una sola ventana por carpeta de datos |
| Interfaz en inglés | Actual: español o inglés, a elegir en Configuración; se aplica sin reiniciar |
| Restaurar copia desde la interfaz | Actual: pantalla de primer uso, «Restaurar una copia» |
| Mensajes entre dos personas y en grupos | Actual: en archivos, sin red |
| Envío directo de mensajes | Futuro: no aparecen |
| Asistente Guardian con IA | Futuro: hoy solo reglas fijas |
| Interfaz Portable separada | Futuro: hoy la misma app detecta el medio |
| Modo oscuro | Actual: claro, oscuro o el del sistema |
| Leer un QR con la cámara | No previsto |

## 13. Arquitectura de la interfaz

```
crypton-desktop
 ├─ theme.rs     identidad visual y componentes (sin estado)
 ├─ logic.rs     reglas de presentación comprobables (secciones por rol, mensajes, avisos)
 ├─ i18n.rs      idioma: tr / trf / tr_dyn; i18n/en.rs, tabla «español → inglés»
 ├─ prefs.rs     preferencias de la interfaz (interfaz.conf, fuera del almacén)
 ├─ groups.rs    grupos de destinatarios (grupos.conf, fuera del almacén)
 ├─ instance.rs  una sola ventana por carpeta de datos
 ├─ app.rs       estado, armazón, teclado, arrastrar, despacho de resultados
 ├─ app/*.rs     una sección por archivo
 ├─ mail.rs      operaciones con mensajes, en el hilo del trabajador
 └─ worker.rs    hilo que llama a crypton-api (Job → Outcome)
        │
        ▼
   crypton-api  (única dependencia de CRYPTON; regla comprobada en
                 crates/crypton-testkit/tests/architecture.rs)
```

La interfaz no contiene criptografía ni toca claves: recoge datos, lanza trabajos al hilo y
muestra resultados (RF-19).

**Traducción.** El texto español es la clave: el código usa `tr("Cifrar")` para un texto fijo
y `trf("{} archivos cifrados.", &[&n])` para uno con valores (`{}` en orden, `{0}`, `{1}`… si
la traducción cambia el orden). Los mensajes del núcleo (errores, avisos, hallazgos) siguen
en español en `crypton-api`; la interfaz los traduce con `tr_dyn`, que reconoce también las
plantillas con valores (p. ej. «contenedor malformado: {}»), y `logic::friendly_error`. Un
texto sin traducción se muestra en español. El idioma es propio de cada hilo: el trabajador
recibe el de la interfaz con cada operación. La prueba
`i18n::tests::every_text_has_an_english_translation` falla si algún `tr`/`trf` del código no
tiene traducción o no tiene los mismos huecos.

## 14. Revisión visual

`apps/crypton-desktop/src/app/snapshots.rs` crea un almacén temporal (identidades y contactos
con nombres largos y un contenedor) y recorre todas las pantallas, en español y en inglés, a
540, 700, 900 y 1200 px de ancho. `screens_fit_in_spanish` y `screens_fit_in_english` (sin GPU, en el CI)
comprueban con el árbol de accesibilidad que ningún elemento pasa del borde derecho; las pruebas
`snapshots_es` y `snapshots_en` guardan además las capturas (`es-…png`, `en-…png`), también en oscuro:

```
CRYPTON_SNAPSHOT_DIR=<carpeta> cargo test -p crypton-desktop snapshots_ -- --ignored
```

Regla de maquetación: nada de tablas de ancho fijo en las pantallas. Se usan filas
«etiqueta: valor» (`theme::kv` / `theme::kv_with`) y filas que se reparten en varias líneas
(`horizontal_wrapped`), de modo que el contenido nunca se sale del panel.

