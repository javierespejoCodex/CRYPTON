# ADR-0013: Roles por cuenta y listas de revocación con antigüedad máxima
Estado: aceptada
Fecha: 2026-12-21
Aceptada por: Javier Espejo Sánchez, 2026-12-21

## Contexto
La memoria técnica define tres actores con roles distintos: usuario autorizado, administrador de
identidades (especialización del usuario) y operador de mantenimiento. Las reglas aplicables son
estas:
* Una persona puede adoptar varios roles, pero «cada acción se autoriza según el rol utilizado».
* CU-07 paso 3 exige comprobar que el rol permite la operación; en 3a, se deniega y se registra.
* CU-09, CU-10 y CU-15 son del administrador.
* La máquina de estados de la sesión prevé `desbloquear() [admin autenticado]`.
* Las transiciones de confianza exigen un administrador autenticado.

Sobre la revocación sin conexión (§ «Revocación y funcionamiento offline», SC-06, ST-14):
* Cada lista de revocación lleva fecha y firma.
* La política fija una antigüedad máxima por perfil; si se supera, la interfaz avisa y, según la
  política, rechaza las operaciones sensibles.
* Las listas se distribuyen por USB y se verifican sin conexión.

ADR-0007 dejó pendientes tres cosas: los roles, la revocación por un administrador distinto del
titular y la antigüedad máxima.

Hasta 0.1, el almacén tenía una sola credencial y cualquier proceso que la conociera podía hacer
todo. Solo existían los registros de revocación firmados por el propio titular, sin fecha de
referencia de «estado conocido».

## Alternativas consideradas
**Roles**
1. **Rol como atributo de la sesión** (elegir rol al entrar con la misma credencial): no separa
   nada; cualquiera que conozca la credencial elige el rol que quiera. Descartada.
2. **Cuentas con credencial propia sobre la misma KEK de antes** (derivada de una credencial):
   imposible, porque cada credencial deriva una clave distinta.
3. **Cuentas con credencial propia que envuelven una KEK aleatoria del almacén** (como las
   ranuras de LUKS): cada cuenta tiene su Argon2id y su contador de intentos. El operador no
   recibe la KEK. **Elegida.**

**Revocación sin conexión**
1. **Marca de tiempo de «última confirmación» por contacto**: exige un mensaje por contacto y no
   permite revocar sin la clave del titular. Descartada.
2. **Lista completa, fechada, con número de secuencia y firmada por una autoridad** en la que
   confía cada instalación. **Elegida.**

## Decisión
**Cuentas y roles**
* `keystore.json` pasa a `crypton-keystore/v1`.
* Cada cuenta guarda:
  * nombre;
  * rol;
  * Argon2id con su propia sal;
  * la KEK del almacén envuelta con ChaCha20-Poly1305, con `aad = dominio ‖ rol ‖ nombre`: cambiar
    el rol en disco hace fallar el desenvoltorio.
* El operador solo guarda un bloque de comprobación ligado a su rol y nombre.
* La KEK es la de la jerarquía de la memoria (cap. 7): sella las claves privadas como antes. Ya no
  se deriva directamente de una credencial: es aleatoria. No es una clave compartida entre
  instalaciones.
* Un almacén v0 se lee tal cual:
  * su credencial pasa a ser la cuenta `admin`;
  * su clave derivada actúa como KEK;
  * el primer cambio de credencial la envuelve como las demás;
  * las copias v0 se restauran igual.
* `init` crea la cuenta `admin` (administrador).
* Con una sola cuenta no hace falta indicarla. Con varias, `--account` o `CRYPTON_ACCOUNT`.
* Contador de intentos por cuenta. Los intentos se prueban de uno en uno (`intentos.lock`): en paralelo no se saltan la espera. El administrador puede desbloquear otras cuentas.
* `crypton-auth::authorize` aplica CU-07 completo: autentica, comprueba el permiso y destruye el
  material si se deniega (`Forbidden`, código de salida 6). La denegación se registra.
* Matriz de permisos:

| Operación | usuario | admin | operador |
|---|---|---|---|
| cifrar, descifrar, verificar | ✔ | ✔ | — |
| crear, revocar y rotar identidades; certificado anticipado | — | ✔ | — |
| importar, eliminar y revocar contactos | — | ✔ | — |
| autoridades y política de revocación; emitir listas | — | ✔ | — |
| copia de seguridad (CU-15); restaurar (cuenta admin de la copia) | — | ✔ | — |
| gestionar cuentas (crear, eliminar, desbloquear) | — | ✔ | — |
| diagnóstico (RF-11, CU-11) | — | ✔ | ✔ |
| cambiar la propia credencial | ✔ | ✔ | ✔ |
| aplicar registros o listas de revocación | sin autenticación | | |

Aplicar revocaciones no exige autenticación porque solo puede **quitar** confianza y su firma se
comprueba. Exigir un administrador alargaría la ventana de exposición que ST-14 intenta acotar.

**Listas de revocación (ST-14)**
* Formato `crypton-revocation-list/v0`. Contiene:
  * el emisor;
  * `issued_at_unix`;
  * `sequence`;
  * las entradas, ordenadas por huella y sin repetir;
  * una firma Ed25519 con separación de dominio sobre todos los campos.
* Solo se admiten los motivos `compromised` y `retired`. El emisor no puede incluirse a sí mismo.
* Es la lista completa del emisor, no un incremento.
* **Autoridades:** el administrador decide qué identidades conocidas y activas son autoridad.
  Emitir una lista con una identidad propia la convierte en autoridad de su instalación.
* **Revocación por un administrador:** `contact revoke` revoca localmente un contacto sin su
  registro (`revoked_by = admin`). La lista lo propaga a las demás instalaciones
  (`revoked_by = authority`).
* **Al aplicar una lista**, se rechaza:
  * si el emisor no es autoridad o está revocado;
  * si la firma o la forma canónica no son válidas;
  * si está fechada más de un día en el futuro;
  * si su secuencia es menor que la última aplicada, o igual pero con otra fecha (anti-*rollback*).

  Reaplicar la misma lista no cambia nada.
* **Antigüedad:** se mide desde la lista más reciente de cualquier autoridad activa. Hay tres
  estados:
  * sin autoridades: «no configurada», sin avisos;
  * con autoridades y sin ninguna lista aplicada: «obsoleta»;
  * con lista: «al día» u «obsoleta» según el plazo de aviso.
* **Plazos (D-11, decisión del autor, 2026-12-22):** política configurable, con valores iniciales
  por perfil, hoy iguales en todos:
  * **a partir de 7 días, aviso** al cifrar a contactos y al verificar o descifrar;
  * **a partir de 30 días, bloqueo** de cifrar a contactos y de `--require-signature` cuando el
    firmante es un contacto (`StaleRevocationList`, código de salida 7). No se escribe nada.

  El administrador puede fijar otros o volver a los del perfil; el bloqueo no puede ser anterior al
  aviso. Si hay autoridad pero nunca llegó una lista, se avisa desde el principio y el plazo de
  bloqueo cuenta desde que se añadió la autoridad.
* Cifrar solo para uno mismo, o descifrar sin exigir firma, nunca se bloquea.

> Sustituye al modelo anterior: una antigüedad máxima (7 o 30 días según el perfil) y una acción
> (`warn` o `reject`). Un almacén que tuviera `reject` conserva el bloqueo inmediato al superar
> el plazo de aviso, hasta que se fije un plazo de bloqueo.

## Consecuencias
* **Positivas:**
  * El operador queda separado **criptográficamente**: no puede desellar ninguna clave.
  * Cada cuenta tiene su credencial y su contador.
  * Perder la credencial de una cuenta deja de ser irrecuperable si hay otra cuenta de
    administrador.
  * Las revocaciones pueden emitirse sin la clave del titular.
  * La ventana de exposición de un contacto revocado queda acotada y visible.
* **Negativas:**
  * Usuario y administrador comparten la KEK: la diferencia entre ellos la impone el software.
    Un usuario con escritura en el directorio de datos y un programa modificado podría actuar
    como administrador. Se documenta como límite. La separación real requiere custodiar
    identidades en otra instalación o en un token (etapas 2 y 6).
  * Una autoridad comprometida puede revocar a cualquiera de las identidades que conozca una
    instalación (denegación de servicio), aunque no suplantarlas.
  * La antigüedad depende del reloj local.
  * El formato del almacén cambia. El v0 se lee, pero un binario 0.1 no abrirá un almacén v1.
  * Importar y eliminar contactos exige ahora la credencial de un administrador.
* **Pendiente:**
  * Revisar los plazos de 7 y 30 días con pruebas de uso (D-11).
  * Listas incrementales si llegan a ser grandes.
  * Distribuir las listas por el canal de comunicaciones de la etapa 3.

## Verificación
* `crates/crypton-types`: `names_roundtrip_and_key_access`.
* `crates/crypton-identity`: `revocation_list_signed_canonical_and_bound`,
  `revocation_list_rejects_bad_entries`.
* `crates/crypton-keystore`:
  * cuentas: `accounts_share_master_except_operator`, `role_is_authenticated_with_the_account`,
    `last_admin_cannot_be_removed`, `restore_requires_admin_account`;
  * migración: `v0_keystore_opens_as_admin_and_upgrades_on_credential_change`;
  * listas: `revocation_list_flow_and_anti_rollback`, `authority_must_be_known_active_and_kept`.
* `crates/crypton-auth`: `roles_are_enforced_and_lockout_is_per_account`, `permission_matrix`.
* `crates/crypton-core/tests/end_to_end.rs`: `roles_separate_duties`,
  `admin_unblocks_and_manages_accounts`, `st14_stale_revocation_information_warns_or_rejects`,
  `authority_list_revokes_without_holder_key`.
* `apps/crypton-cli/tests/cli.rs`: `roles_and_revocation_lists` (códigos 6 y 7).
* `apps/crypton-desktop`: `roles_and_revocation_through_worker`.
* Fuzzing: objetivo `revocation_list`.
