# Modelo de amenazas y límites de CRYPTON 0.1 (etapa 2)

Resumen operativo del modelo de la memoria técnica (cap. 8–9) aplicado a esta versión.

## Qué protege

| Amenaza | Protección en 0.1 | Prueba |
|---|---|---|
| Robo o copia del directorio de datos / USB (SC-01, R01) | Claves privadas selladas con la KEK del almacén, que solo se guarda envuelta por la clave Argon2id de cada cuenta; ninguna de las dos se escribe en claro | ST-01, ST-03 |
| Robo del USB con la credencial observada (SC-01) | Archivo de clave opcional fuera del medio (alternativa A de D-03): la clave de la cuenta depende de la credencial **y** del archivo; con otro archivo, el fallo es el de una credencial errónea (ADR-0014) | ST-01, IT |
| Software del medio alterado (SC-02, R07) | Manifiesto firmado con Ed25519 por la clave de publicación (incluida en los binarios); al arrancar se comprueban firma, resumen y tamaño de cada archivo, versión y que el programa en curso figura en él; si algo falla no se abren claves (código 8) | ST-04, ST-05 |
| Actualización maliciosa o antigua (SC-05, R07, R10) | Solo paquetes firmados, de versión posterior y no bloqueada; copia y comprobación antes de sustituir; el medio no cambia si se rechaza; reparación desde la copia firmada de `recovery/` | ST-11, ST-12 |
| Rastros en el anfitrión (R13) | Desde un medio, datos, registro y temporales van al medio; nada en los directorios de datos ni temporales del anfitrión | IT (`portable.rs`) |
| Adivinar la credencial en la aplicación | Espera creciente tras 3 fallos, por cuenta | ST-02 |
| Operación fuera del rol (CU-07 3a) | Cada operación se autoriza según el rol de la cuenta; la denegación se registra. La cuenta de operador no envuelve la KEK: no puede desellar ninguna clave aunque se salte la aplicación. El rol se autentica junto a la KEK envuelta: editarlo en disco invalida la cuenta (ADR-0013) | IT |
| Contacto revocado del que no llegó la revocación (R08, ST-14) | Listas de revocación fechadas y firmadas por una autoridad, con secuencia anti-*rollback*; aviso a partir de 7 días y bloqueo de cifrar a contactos o exigir su firma a partir de 30 (configurable, D-11) | ST-14, IT |
| Manipulación del contenedor | Cabecera con HMAC; bloques AEAD con índice y marca de último bloque en el nonce | ST-06…ST-09 |
| Salida parcial tras un fallo | Escritura en temporal y publicación atómica solo tras verificar todo | IT |
| Secretos en registros o temporales | Tipo `Secret` sin `Display`/`Debug` útil; registro estructurado sin rutas ni contenido | ST-10 |
| Suplantación de identidad en documentos | Autofirma Ed25519 y huella ligada a las claves | IT |
| Documento de contacto cambiado por el de un atacante | Huella en 16 palabras y QR, marca de comprobada que exige coincidencia completa y aviso al cifrar a quien no la tiene (ADR-0018). No resiste a quien pueda modificar la carpeta de datos | IT |
| Credencial previsible | Se rechazan las más usadas, secuencias y repeticiones; medidor y frase sugerida al azar (56 bits). La estimación es orientativa | IT |
| Uso de identidad revocada | Revocación firmada y estado absorbente. Nunca se cifra hacia ella; una identidad comprometida o dada de baja tampoco descifra | ST-13 |
| Pérdida de claves o de la credencial (R08) | Copia sellada comprobable, certificado de revocación anticipado y rotación con sucesora firmada (ADR-0011) | IT |
| Credencial expuesta | Cambio de credencial: nueva sal y nueva clave de cuenta que vuelve a envolver la KEK del almacén; la credencial antigua deja de abrirlo | IT |
| Suplantación del remitente | Firma Ed25519 opcional de cabecera y bloques, cifrada y ligada al contenedor (ADR-0012, ADR-0016) | IT, ST |
| Saber para quién es un contenedor o relacionar dos | Entradas de destinatario anónimas y barajadas (CRP 1.0); número de destinatarios ocultable | IT |
| Revocación falsificada | Registro firmado por la propia identidad, o lista firmada por una autoridad de confianza | IT, fuzzing |
| Revocación sin la clave del titular | Un administrador revoca el contacto localmente y lo distribuye en una lista firmada (ADR-0013) | IT |

## Qué NO protege (límites explícitos)

* **Equipo anfitrión comprometido.** Malware con acceso a la memoria, al teclado o a los archivos
  puede capturar la credencial y el contenido en claro.
* **Ataque fuera de línea a la credencial.** Quien copie `keystore.json` puede probar
  credenciales sin el contador de intentos; solo le frena el coste de Argon2id. Usa credenciales
  largas o activa el archivo de clave, que hace inútil este ataque mientras el archivo no se
  copie con el medio. Un token independiente (alternativa B de D-03) queda para las etapas 5–7; el almacén ya lo admite (ADR-0019).
* **Un USB no es una raíz de confianza (cap. 11).** Un programa alterado puede saltarse su propia
  comprobación de integridad: esta detecta daños y alteraciones torpes, no a un atacante que
  reescriba el binario. Frente a él, verifica el medio desde una copia de confianza
  (`crypton medium verify --root … --pubkey …`). El estado anti-*rollback* del medio
  (`CRYPTON.portable`) no va firmado: quien pueda escribir en el medio puede bajarlo.
* **Clave de publicación.** Quien la tenga puede publicar software que todos los medios
  aceptarán. Se guarda fuera de línea; su compromiso invalida el modelo (SC-05). Las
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
* **Verificación de huellas.** Importar un documento autofirmado no prueba a quién pertenece:
  compara la huella con su titular por un canal independiente.
* **Identidades sustituidas.** Una identidad rotada (`superseded`) sigue descifrando lo antiguo.
  Si se sospecha compromiso hay que revocar como `compromised`, no rotar.
* **Certificados anticipados.** Quien obtenga uno puede revocar la identidad (denegación de
  servicio), aunque no suplantarla.
* **Copias tras cambiar la credencial.** Las copias anteriores siguen abriéndose con la credencial
  antigua; hay que destruirlas o rehacerlas.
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
  memoria (en un `Secret`, borrado al bloquear). Además, el texto tecleado pasa por los búferes
  de egui y del sistema de ventanas, que no se pueden borrar desde CRYPTON.
* **Memoria.** Se borran los buffers sensibles cuando el lenguaje lo permite, pero no se impide
  el volcado a disco por el sistema (swap, hibernación).
* **Análisis físico, canales laterales y coerción**: fuera del alcance de esta etapa.
* **Ordenadores cuánticos.** Por defecto no hay protección: un contenedor copiado hoy podría
  descifrarse en el futuro. Con `--post-quantum` se usa la suite híbrida X-Wing (D-02, ADR-0017),
  **experimental**: borrador del IETF y biblioteca sin auditar. Las firmas, incluida la que enlaza
  una identidad rotada con su sucesora, siguen siendo clásicas.

## Límites del anfitrión (puerta G2 → 3)

| Rastro posible en el anfitrión | Qué hace CRYPTON | Qué no se puede garantizar |
|---|---|---|
| Archivos de datos y configuración | Desde un medio, todo va a `keystore/` del medio. Una prueba comprueba que no se escribe nada en `APPDATA`, `LOCALAPPDATA`, `HOME`, `XDG_*` ni en el temporal del sistema | Que otro software (antivirus, sincronización) no copie el medio |
| Archivos temporales | Junto al destino, con permisos restrictivos; se borran al fallar | Recuperación forense en medios con *wear-leveling* |
| Memoria y volcados | `Secret` con borrado al soltarse; credencial solo durante la sesión | Paginación, hibernación y volcados del sistema |
| Historial y cachés | El registro propio no guarda rutas ni contenido. Medido: ni contenido, ni nombres de archivo, ni credencial fuera del medio ([medición](../measurements/2026-12-22-rastros-windows.md)) | Que el sistema registre la ejecución: caché de sombreadores de Direct3D y MuiCache (ruta del medio, solo con la aplicación de escritorio), Prefetch, BAM y Amcache. `crypton host clean-traces` borra las dos primeras, no el resto |
| Entrada y pantalla | Credencial oculta; aviso en la documentación | *Keyloggers* y capturas de pantalla |
| Registro de dispositivos | — | El sistema registra la conexión del USB |

## Riesgos de la memoria

* **R01 (robo del USB):** tratado: claves selladas, archivo de clave fuera del medio, bloqueo por
  intentos y revocación; probado con robo simulado (ST-01).
* **R07 (actualización maliciosa) y R10 (fallo de recuperación):** tratados con el manifiesto
  firmado, el anti-*rollback* y la reparación desde `recovery/` (ST-04, ST-05, ST-11, ST-12).
* **R13 (rastros):** tratado dentro de lo que controla CRYPTON (tabla anterior). Medición
  forense en Windows ([informe](../measurements/2026-12-22-rastros-windows.md)): ningún dato de
  la sesión fuera del medio; Windows sí registra la ejecución y la ruta del medio. Tratamiento
  parcial por diseño, como prevé la memoria: se informa al usuario del límite.
* **Pendiente:** medir Prefetch en Windows 11 y Amcache, la aplicación de escritorio en un Linux con GPU y una
  memoria USB real (BAM y la CLI en Linux ya están [medidos](../measurements/2026-12-22-rastros-ci.md)). El empaquetado del medio para Windows x86-64, Linux x86-64 y
  Linux ARM64 ya se arma, firma y verifica en el CI.
