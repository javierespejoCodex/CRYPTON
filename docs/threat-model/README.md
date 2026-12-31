# Modelo de amenazas y límites de CRYPTON (etapas 1 a 4)

Resumen operativo del modelo de la memoria técnica (cap. 8–9) aplicado a esta versión.

## Garantías

Lo que CRYPTON promete mientras se cumplan los [supuestos](#supuestos). Si una falla, es un fallo de seguridad; al avisar, cita su número.

| | Garantía |
|---|---|
| **G1** | Sin la clave de un destinatario no se lee el contenido de un contenedor |
| **G2** | Un contenedor alterado, cortado o alargado se rechaza, y el archivo de salida no aparece hasta haberlo verificado entero |
| **G3** | Una firma que se muestra como válida la hizo la identidad que se indica |
| **G4** | Quien copia la carpeta de datos sin la credencial no obtiene claves privadas ni mensajes; solo puede probar credenciales |
| **G5** | Nunca se cifra hacia una identidad que consta como revocada |
| **G6** | Un mensaje recibido, cerrado y no conservado no se recupera robando después las claves |
| **G7** | No se instala software que no esté firmado por la clave de publicación, ni uno más antiguo que el del medio |
| **G8** | Cifrar, descifrar y guardar un adjunto no sobrescriben un archivo existente sin pedirlo. Exportar documentos públicos y guardar copias de seguridad sí sustituyen el que haya |
| **G9** | Ni las claves, ni la credencial ni el contenido aparecen en el registro de eventos o en los mensajes de error |

## Supuestos

Si uno no se cumple, las garantías que dependen de él dejan de valer.

* **El equipo no está controlado por un atacante**, y el programa que se ejecuta es el auténtico.
* **El generador de números al azar del sistema** es bueno, y las primitivas (X25519, Ed25519, ChaCha20-Poly1305, Argon2id…) resisten.
* **Las bibliotecas de terceros y el compilador** hacen lo que dicen. Sus versiones están fijadas y se comprueban los avisos publicados, pero
  varias no tienen auditoría ([lista](../revision/guia-revisor.md)).
* **La credencial es larga** y no se comparte; el archivo de clave no viaja con el medio.
* **Las huellas se comparan** con su titular por otro canal.
* **Nadie más escribe en la carpeta de salida** mientras se cifra o descifra: no uses una compartida.
* **La clave de publicación** sigue fuera de línea y en manos del autor.

## Qué protege

| Amenaza | Protección | Prueba |
|---|---|---|
| Robo o copia del directorio de datos / USB (SC-01, R01) | Claves privadas selladas con la KEK del almacén, que solo se guarda envuelta por la clave Argon2id de cada cuenta; ninguna de las dos se escribe en claro | ST-01, ST-03 |
| Robo del USB con la credencial observada (SC-01) | Archivo de clave opcional fuera del medio (alternativa A de D-03): la clave de la cuenta depende de la credencial **y** del archivo; con otro archivo, el fallo es el de una credencial errónea (ADR-0014) | ST-01, IT |
| Software del medio alterado (SC-02, R07) | Manifiesto firmado con Ed25519 por la clave de publicación (incluida en los binarios); al arrancar se comprueban firma, resumen y tamaño de cada archivo, versión y que el programa en curso figura en él; si algo falla no se abren claves (código 8) | ST-04, ST-05 |
| Software del medio alterado con la sesión abierta | Guardian vuelve a comprobar el medio cada 10 minutos; si algo no cuadra, bloquea la sesión. Entre dos pasadas no se nota, y un programa ya alterado podría mentir | `app/watch.rs` |
| Una propuesta (de las reglas o de otro programa) pide una acción peligrosa (SC-07, R11) | Solo se aceptan códigos conocidos; el motor exige evidencias observadas que justifiquen la acción y elige él el paquete, siempre firmado. Hace falta confirmar un plan que caduca a los 5 minutos, vale una vez y se vuelve a comprobar. Nada sobre claves es ejecutable. No protege de un programa ya alterado | ST-15, ST-35 |
| Un programa ajeno intenta leer el almacén, salir a la red o bloquear el equipo (R11) | Recinto sin red ni acceso a archivos ajenos, con memoria y tiempo limitados, que se comprueba desde dentro en cada ejecución (ADR-0025). No lo usa ningún programa distribuido: el asistente de IA se descartó. No protege de un fallo del propio sistema | ST-36, ST-37 |
| Registro de eventos borrado o manipulado | Se avisa de líneas ilegibles, fechas futuras o un registro que se acorta con la sesión abierta. No va firmado: un cambio bien hecho, o entre sesiones, no se detecta | `storage_health`, `monitor` |
| Reloj del equipo atrasado para alargar plazos | Se avisa si se atrasa más de 2 minutos con la sesión abierta, o si hay eventos con fecha futura | `monitor` |
| Actualización maliciosa o antigua (SC-05, R07, R10) | Solo paquetes firmados, de versión posterior y no bloqueada; copia y comprobación antes de sustituir; el medio no cambia si se rechaza; reparación desde la copia firmada de `recovery/` | ST-11, ST-12 |
| Rastros en el anfitrión (R13) | Desde un medio, datos, registro y temporales van al medio; nada en los directorios de datos ni temporales del anfitrión | IT (`portable.rs`) |
| Adivinar la credencial en la aplicación | Espera creciente tras 3 fallos, por cuenta; los intentos simultáneos se prueban de uno en uno | ST-02, `parallel_attempts_are_all_counted` |
| Copia de seguridad preparada para bloquear el equipo | Límite de memoria (256 MiB) y de trabajo total de Argon2id | `a_hostile_backup_cannot_ask_for_minutes` |
| Operación fuera del rol (CU-07 3a) | Cada operación se autoriza según el rol de la cuenta; la denegación se registra. La cuenta de operador no envuelve la KEK: no puede desellar ninguna clave aunque se salte la aplicación. El rol se autentica junto a la KEK envuelta: editarlo en disco invalida la cuenta (ADR-0013) | IT |
| Contacto revocado del que no llegó la revocación (R08, ST-14) | Listas de revocación fechadas y firmadas por una autoridad, con secuencia anti-*rollback*; aviso a partir de 7 días y bloqueo de cifrar a contactos o exigir su firma a partir de 30 (configurable, D-11) | ST-14, IT |
| Manipulación del contenedor | Cabecera con HMAC; bloques AEAD con índice y marca de último bloque en el nonce | ST-06…ST-09 |
| Salida parcial tras un fallo | Escritura en temporal y publicación atómica solo tras verificar todo | IT |
| Restos sin cifrar tras un corte de golpe | Al volver a descifrar en esa carpeta se avisa y se ofrece borrarlos; también con `crypton host clean-leftovers` | IT |
| Equipo desatendido con la sesión abierta | Se bloquea por inactividad, con Windows, al suspender y al retirar los datos | `app/away.rs` |
| Alguien mira la pantalla mientras se usa otra ventana | Los textos privados dejan de dibujarse sin foco (se puede desactivar) | `private_texts_are_covered_without_focus`, `a_suggested_credential_is_private` |
| Carpeta ajena con enlaces a un servidor (Windows) | El selector no los lista y en un medio de CRYPTON cuentan como alteración; el Explorador de Windows queda fuera de este control | `leads_to_network`, `links_inside_a_medium_are_not_followed` |
| Secretos en registros o temporales | Tipo `Secret` sin `Display`/`Debug` útil; registro estructurado sin rutas ni contenido | ST-10 |
| Suplantación de identidad en documentos | Autofirma Ed25519 y huella ligada a las claves | IT |
| Documento de contacto cambiado por el de un atacante | Huella en 16 palabras y QR, marca de comprobada que exige coincidencia completa y aviso al cifrar a quien no la tiene (ADR-0018). No resiste a quien pueda modificar la carpeta de datos | IT |
| Credencial previsible | Se rechazan las más usadas, secuencias y repeticiones; medidor y frase sugerida al azar (56 bits). La estimación es orientativa | IT |
| Uso de identidad revocada | Revocación firmada y estado absorbente. Nunca se cifra hacia ella; una identidad comprometida o dada de baja tampoco descifra. Si una sustituida resulta comprometida o dada de baja, sus sucesoras pierden la marca heredada y se avisa. Las de una lista se recuerdan aunque no sean contactos; un registro suelto de un desconocido no, porque su firma no se puede comprobar, y se dice | ST-13, `revision_1_4_1.rs`, `revision_1_5_0.rs` |
| Pérdida de claves o de la credencial (R08) | Copia sellada comprobable, certificado de revocación anticipado y rotación con sucesora firmada (ADR-0011) | IT |
| Credencial expuesta | Cambio de credencial: sal, clave de cuenta y KEK nuevas, en un solo guardado. Con la credencial antigua y una copia antigua no se abre lo creado después. No se renueva la KEK si la comparten varias cuentas: se avisa | `revision_1_4_1.rs` |
| Suplantación del remitente | Firma Ed25519 opcional de cabecera y bloques, cifrada y ligada al contenedor (ADR-0012, ADR-0016) | IT, ST |
| Saber para quién es un contenedor o relacionar dos | Entradas de destinatario anónimas y barajadas (CRP 1.0); número de destinatarios ocultable | IT |
| Revocación falsificada | Registro firmado por la propia identidad, o lista firmada por una autoridad de confianza | IT, fuzzing |
| Revocación sin la clave del titular | Un administrador revoca el contacto localmente y lo distribuye en una lista firmada (ADR-0013) | IT |
| Leer mensajes ya abiertos robando después las claves | Claves de un solo uso que se borran al abrir; el texto enviado no se guarda (ADR-0020 y 0021) | ST-20, ST-23, modelo formal |
| Mensaje repetido, dirigido a otro o con acuse falso | Contador, destinatario y resumen dentro de lo firmado | ST-17, ST-18, ST-19 |
| Mensajes de un contacto revocado | Se rechazan y se borran las claves que se le dieron | ST-22 |
| Añadir a alguien a un grupo sin que los demás lo noten | La lista va firmada en cada copia, se compara con la propia y solo cambia si se pide (ADR-0022) | ST-24, ST-25 |

## Qué NO protege (límites explícitos)

* **Equipo anfitrión comprometido.** Malware con acceso a la memoria, al teclado o a los archivos
  puede capturar la credencial y el contenido en claro.
* **Ataque fuera de línea a la credencial.** Quien copie `keystore.json` puede probar
  credenciales sin el contador de intentos; solo le frena el coste de Argon2id. Usa credenciales
  largas o activa el archivo de clave, que hace inútil este ataque mientras el archivo no se
  copie con el medio. Un token independiente (alternativa B de D-03) queda para las etapas 5–7; el almacén ya lo admite (ADR-0019).
* **Contador de intentos.** Solo frena a quien prueba desde la aplicación: quien pueda escribir en la carpeta de datos lo borra.
  Por lo mismo, el aviso de intentos fallidos al entrar no detecta a quien pruebe con una copia del almacén ni a quien modifique el registro.
* **Archivos sin cifrar.** La lista de lo descifrado dura lo que la aplicación abierta: no recuerda lo de otras veces, lo que se copió o movió
  después, ni lo que hizo la CLI. Borrar uno de esos archivos, o un original ya cifrado, usa el borrado normal del sistema: puede recuperarse,
  sobre todo en un SSD o un USB, y no toca las copias de seguridad ni la nube. El original se compara con el contenedor justo antes de
  borrarlo; un programa que lo cambie en ese instante podría perder su cambio.
* **Nombre neutro.** Oculta el nombre, no la extensión, el tamaño ni las fechas del archivo.
* **Nombres en el almacén.** `keystore.json` y `contacts.json` dejan ver los nombres de cuentas, identidades y contactos a quien lea la
  carpeta. No pongas en ellos nada que quieras ocultar.
* **Cortes de golpe al descifrar.** Si el equipo se apaga o el proceso se cierra a la fuerza, en la carpeta de destino queda un temporal
  (`.crypton-*.tmp`) con lo descifrado hasta entonces, **sin cifrar**. CRYPTON avisa la próxima vez que descifres *en esa misma carpeta*, no
  antes: no guarda dónde estabas trabajando. Borrarlo no impide una recuperación forense. Para lo delicado, descifra en un disco cifrado.
* **Contenedores antiguos.** Un `.crp` válido se puede volver a entregar más tarde, y CRYPTON no sabe si es el último. Si importa, pon la fecha
  o la versión dentro del contenido. Los mensajes sí llevan contador.
* **Un USB no es una raíz de confianza (cap. 11).** Un programa alterado puede saltarse su propia
  comprobación de integridad: esta detecta daños y alteraciones torpes, no a un atacante que
  reescriba el binario. Frente a él, verifica el medio desde una copia de confianza
  (`crypton medium verify --root … --pubkey …`). Una DLL ajena junto al programa no se carga y bloquea el
  arranque, pero quien pueda dejarla ahí también puede cambiar el programa entero. El estado anti-*rollback* del medio
  (`CRYPTON.portable`) no va firmado: quien pueda escribir en el medio puede bajarlo.
* **Clave de publicación.** Quien la tenga puede publicar software que todos los medios
  aceptarán. Se guarda fuera de línea; su compromiso invalida el modelo (SC-05;
  [plan](../revision/clave-de-publicacion.md)). Las
  compilaciones de desarrollo no la incluyen y solo comprueban resúmenes (lo avisan siempre).
* **Archivo de clave copiado.** Si se guarda junto al medio o se copia con él, deja de ser un
  segundo factor. Perderlo equivale a perder la cuenta.
* **Rastros del sistema operativo en el anfitrión.** CRYPTON no escribe fuera del medio, pero no
  controla la paginación, la hibernación, los volcados de memoria, las cachés del explorador, la
  lista de archivos recientes, el registro de dispositivos USB ni el antivirus. No se promete
  ausencia de rastros en un equipo ajeno (memoria cap. 11): opera solo en equipos autorizados.
* **Autenticidad del remitente.** La firma es opcional (ADR-0012). En un contenedor
  sin firma, el destinatario sabe que no se alteró *tras* cifrarse, pero no quién lo cifró:
  cualquiera con su documento público puede cifrarle archivos. `--require-signature` rechaza
  contenedores sin firma de confianza. La firma no tiene sello de tiempo ni sirve como prueba
  ante terceros.
* **Metadatos visibles de un contenedor.** Quien tenga el archivo ve que es un contenedor CRP, su
  tamaño, si va firmado y el número máximo de destinatarios. El nombre del archivo (por defecto,
  el del original más `.crp`) tampoco se oculta. Los contenedores antiguos (CRP 0.1 y 0.2) llevan
  además una referencia que permite reconocer a cada destinatario: vuelve a cifrarlos si importa.
* **Mensajes.** Quien controle el equipo ve lo que se escribe y se lee en él; para lo delicado está el [modo de dos
  equipos](../user-guide/dos-equipos.md). Restaurar a mano una carpeta de datos antigua devuelve claves ya gastadas: puede abrirse
  otra vez un mensaje viejo, y se pierden los que se envíen con ellas. El transporte
  ve cuándo y por dónde pasa cada archivo. Límites completos: § 9 de la [especificación](../specs/mensajes-v0.1.md).
* **Grupos.** El remitente puede enviar textos distintos a cada miembro: solo se descubre comparando el código. Quien sale
  conserva lo que recibió.
* **Envío por internet.** No existe. Las amenazas de un posible mensajero están en su [propuesta](../revision/propuesta-mensajero.md).
* **Verificación de huellas.** Importar un documento autofirmado no prueba a quién pertenece:
  compara la huella con su titular por un canal independiente.
* **Identidades sustituidas.** Una identidad rotada (`superseded`) sigue descifrando lo antiguo.
  Si se sospecha compromiso hay que revocar como `compromised`, no rotar. Si se descubre después de rotar, `revocation-cert`
  sobre la antigua crea el aviso para los contactos. Hasta que les llegue, la sucesora que hubiera anunciado un ladrón vale.
* **Certificados anticipados.** Quien obtenga uno puede revocar la identidad (denegación de
  servicio), aunque no suplantarla.
* **Copias tras cambiar la credencial.** Las copias anteriores siguen abriéndose con la credencial
  antigua, y lo que contienen no cambia: siguen dando las identidades de entonces. Hay que destruirlas y, si alguien pudo
  tenerlas, renovar o revocar esas identidades.
* **Credenciales cambiadas antes de la 1.5.0.** Aquel cambio no renovó la KEK. Hay que cambiarla otra vez.
* **Separación entre usuario y administrador en el mismo equipo.** Las dos cuentas pueden
  desellar las claves, así que la diferencia entre ellas la impone el software, no la
  criptografía: un usuario con acceso de escritura al directorio de datos y un programa
  modificado podría firmar o revocar en nombre de una identidad. Solo la cuenta de operador
  está separada criptográficamente. Para una separación real, el administrador debe custodiar
  identidades en otra instalación o en un token (etapas 2 y 6).
* **Identidades en un token** (ADR-0019; todavía sin token real). El token protege la clave, no el
  contenido: un equipo comprometido ve lo que se descifra en él y puede pedir operaciones mientras el
  token esté conectado y desbloqueado. Quien escriba en `keystore.json` puede cambiar el número de serie
  (denegación de servicio), pero no hacer pasar otras claves por las de la identidad.
* **Distribución de revocaciones.** Es manual (archivo offline). Entre una revocación y la
  llegada de la lista siguiente, un contacto revocado puede seguir aceptándose: el riesgo se
  acota con el aviso a partir de 7 días y el bloqueo a partir de 30 (valores iniciales, D-11). Sin autoridades configuradas no hay referencia de antigüedad. Un atacante que impida
  que lleguen listas nuevas solo consigue que la información quede obsoleta, lo que se avisa.
* **Autoridad de revocación comprometida.** Puede revocar a cualquiera de las identidades que
  conozca la instalación (denegación de servicio), aunque no suplantarlas. Si se revoca su
  identidad, sus listas dejan de aceptarse.
* **Reloj del equipo.** La antigüedad se calcula con el reloj local: un reloj atrasado hace
  parecer reciente una lista vieja. Se rechazan listas fechadas más de un día en el futuro.
* **Interfaz gráfica.** Mientras la sesión de escritorio está activa, la credencial se guarda en
  memoria (en páginas bloqueadas, borradas al bloquear la sesión). Además, el texto tecleado pasa por los búferes
  de egui y del sistema de ventanas, que no se pueden borrar desde CRYPTON.
* **Portapapeles.** En Windows, lo que copias desde CRYPTON no entra en el historial (Win+V) ni se sube a la nube, y se quita a los
  30 segundos, al bloquear y al cerrar. Mientras está, cualquier programa abierto puede leerlo; si CRYPTON se cierra a la fuerza, se queda. En Linux no se quita y depende del escritorio: algunos guardan historial.
* **Memoria.** Se borran los buffers sensibles cuando el lenguaje lo permite, pero no se impide
  el volcado a disco de toda ella: solo la credencial de la sesión y el archivo de clave están fuera de la paginación. La hibernación la copia
  entera; contra eso, cifra el disco (BitLocker, LUKS). Al fallar, el proceso no deja volcados, y otro programa del mismo usuario
  no puede abrirlo para leerla ([ADR-0026](../adr/0026-modulo-con-unsafe-para-proteger-el-proceso.md)). Un administrador sí puede.
* **Archivos que abres después.** CRYPTON no examina lo que descifra: quien te lo envía puede incluir un programa dañino. En Windows
  conserva la marca de internet para que el sistema avise, pero en exFAT esa marca no existe.
* **Bloqueo con Windows.** El estado de Windows se mira una vez por segundo, y la suspensión la avisa el sistema antes de dormir. Si la ventana
  no responde a tiempo, el equipo se suspende igual y se bloquea al volver. Una operación en marcha conserva sus claves hasta terminar.
* **Notas y textos abiertos.** No pasan por el disco, pero sí por la memoria de la interfaz, que guarda copias que no se pueden borrar y puede
  acabar en la paginación o la hibernación.
* **Capturas de pantalla.** En Windows, la ventana queda fuera de capturas y grabaciones normales (se puede permitir, salvo en *Mensajes*, las
  notas, los textos abiertos y la frase sugerida); una cámara o un programa con privilegios la ven igual. En Linux no hay equivalente.
* **Análisis físico, canales laterales y coerción**: fuera del alcance de esta etapa.
* **Ordenadores cuánticos.** Por defecto no hay protección: un contenedor copiado hoy podría
  descifrarse en el futuro. Con `--post-quantum` se usa la suite híbrida X-Wing (D-02, ADR-0017),
  **experimental**: borrador del IETF y biblioteca sin auditar. Las firmas, incluida la que enlaza
  una identidad rotada con su sucesora, siguen siendo clásicas.

## Sistemas de archivos

El cifrado no depende de dónde se guarde el archivo; lo que hay alrededor, sí.

| Sistema | Qué cambia |
|---|---|
| NTFS (Windows), ext4 (Linux) | Es donde se prueba: permisos, publicación atómica y bloqueos |
| exFAT, FAT32 (habituales en un USB) | No hay permisos: cualquiera con acceso al medio lee la carpeta de datos (sellada). No se conserva la marca de internet. Un apagón al escribir puede dañar el sistema de archivos: haz copias. FAT32 no admite archivos de 4 GiB o más |
| Carpetas de red y sincronizadas | Sin probar. Un servicio de sincronización puede subir el archivo descifrado, o un temporal, mientras se escribe |

## Límites del anfitrión (puerta G2 → 3)

| Rastro posible en el anfitrión | Qué hace CRYPTON | Qué no se puede garantizar |
|---|---|---|
| Archivos de datos y configuración | Desde un medio, todo va a `keystore/` del medio. Una prueba comprueba que no se escribe nada en `APPDATA`, `LOCALAPPDATA`, `HOME`, `XDG_*` ni en el temporal del sistema | Que otro software (antivirus, sincronización) no copie el medio |
| Archivos temporales | Junto al destino, con permisos restrictivos; se borran al fallar. Tras un corte de golpe quedan, y se avisa | Un apagón o cierre forzado; recuperación forense en medios con *wear-leveling* |
| Memoria y volcados | `Secret` con borrado al soltarse; credencial solo durante la sesión y fuera de la paginación; sin volcados al fallar | Paginación del resto de la memoria, hibernación y volcados de todo el sistema |
| Historial y cachés | El registro propio no guarda rutas ni contenido. Medido: ni contenido, ni nombres de archivo, ni credencial fuera del medio ([medición](../measurements/2026-12-22-rastros-windows.md)) | Que el sistema registre la ejecución: caché de sombreadores de Direct3D y MuiCache (ruta del medio, solo con la aplicación de escritorio), Prefetch, BAM y Amcache. `crypton host clean-traces` borra las dos primeras, no el resto |
| Entrada y pantalla | Credencial oculta; aviso en la documentación | *Keyloggers* y capturas de pantalla |
| Registro de dispositivos | — | El sistema registra la conexión del USB |

## Gravedad de un fallo

Se valora lo que se puede demostrar en condiciones realistas, no lo peor imaginable. Si para aprovecharlo hay que romper un supuesto, no es un
fallo de seguridad, aunque puede ser una mejora.

| Gravedad | Cuándo | ¿Se publica con él? |
|---|---|---|
| **Crítica** | Leer contenido o claves, o ejecutar código, con solo entregar un archivo | No |
| **Alta** | Romper una garantía en el uso normal, sin controlar el equipo | No |
| **Media** | Romper una garantía con una condición más: un corte, otra persona en el equipo, un paso poco habitual | No, salvo que quede escrito aquí y avisado al usarlo |
| **Baja** | Efecto pequeño y recuperable | Sí, documentado |
| **Observación** | Documentación, pruebas o endurecimiento, sin garantía rota | Sí |

## Riesgos de la memoria

Revisión del 2026-12-23, al cerrar la etapa 4 (memoria, § 14.4). «Tratado» significa con pruebas propias, **sin revisión externa**.

| Riesgo | Estado | Evidencia | Queda |
|---|---|---|---|
| **R01** Robo del USB (crítico) | Tratado | ST-01 a ST-03 | Ataque fuera de línea a una credencial débil |
| **R02** Equipo comprometido (crítico) | Parcial, por diseño | Bloqueo automático, [modo de dos equipos](../user-guide/dos-equipos.md) | Un programa hostil en el equipo ve lo que se escribe y se descifra |
| **R03** Fuga de claves (crítico) | Tratado | ST-03, ST-10; borrado en memoria | Memoria volcada a disco por el sistema |
| **R04** Repetir un nonce | Tratado | Clave nueva por contenedor e índice de bloque en el nonce (ADR-0003) | — |
| **R05** Manipular un contenedor | Tratado | ST-06 a ST-09, *fuzzing* | — |
| **R06** Forzar una versión más débil | Tratado | Versión y suite autenticadas en la cabecera; versiones desconocidas, rechazadas | Se siguen leyendo CRP 0.1 y 0.2 |
| **R07** Actualización maliciosa (crítico) | Tratado; a la espera de la revisión externa | ST-04, ST-05, ST-11, ST-12 | Robo de la clave de publicación; versión mínima sin firmar |
| **R08** Perder la credencial | Tratado | Copia comprobable, certificado anticipado, recordatorio | Sin copia ni credencial no hay recuperación |
| **R09** Corrupción de datos | Tratado en software | Escritura atómica, detección de daños, avisos de Guardian | Un disco que falla: hacen falta copias |
| **R10** Fallo de recuperación | Tratado | Restauración y reparación probadas en cada cambio | Ensayarla con una memoria USB real |
| **R11** La IA hace algo peligroso | Cerrado en esta versión: no hay IA | ST-15, ST-16, ST-35 | Se vuelve a abrir si se añade una |
| **R12** Batería o alimentación | Etapa 6 | En software, escritura atómica | Hardware |
| **R13** Rastros en el equipo | Parcial, por diseño | [Windows](../measurements/2026-12-22-rastros-windows.md) y [CI](../measurements/2026-12-22-rastros-ci.md): ningún dato de la sesión fuera del medio | El sistema registra que se ejecutó y la ruta del medio |
| **R14** Incompatibilidad | Tratado | Vectores fijos en tres plataformas | — |

Por medir en R13: Prefetch en Windows 11, Amcache, la aplicación de escritorio en un Linux con GPU y una memoria USB real.
