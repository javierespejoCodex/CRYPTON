//! Traducción al inglés: texto español (clave) → texto inglés.
//!
//! Los huecos `{}` se rellenan en el mismo orden que en español; para otro
//! orden, `{0}`, `{1}`… La prueba `every_text_has_an_english_translation`
//! comprueba que no falta ningún texto de la interfaz.
//!
//! Vocabulario: almacén (de claves) = keystore · contenedor = container ·
//! credencial = credential · identidad propia = own identity · contacto =
//! contact · huella = fingerprint · medio = medium · archivo de clave = key
//! file · copia de seguridad = backup · aprovisionar = provision · desellar =
//! unseal.

pub const TEXTS: &[(&str, &str)] = &[
    // ------------------------------------------------------- navegación
    ("Inicio", "Home"),
    ("Cifrar", "Encrypt"),
    ("Descifrar", "Decrypt"),
    ("Contenedores", "Containers"),
    ("Identidades", "Identities"),
    ("Guardian", "Guardian"),
    ("Configuración", "Settings"),
    ("{} · solo consulta · Ctrl+{}", "{} · read-only · Ctrl+{}"),
    ("{} (consulta)", "{} (read-only)"),
    // ------------------------------------------------------- armazón
    ("Versión {}", "Version {}"),
    ("Autenticando…", "Authenticating…"),
    ("Ejecutando operación", "Running operation"),
    ("Activa", "Active"),
    ("Error seguro: bloqueada", "Safe error: locked"),
    ("Bloqueada", "Locked"),
    ("Bloqueo temporal ({} s)", "Temporarily locked ({} s)"),
    ("Instalación local (sin manifiesto)", "Local installation (no manifest)"),
    ("Íntegro y firmado", "Intact and signed"),
    ("Íntegro, firma sin comprobar", "Intact, signature not checked"),
    ("No íntegro", "Not intact"),
    ("Íntegro", "Intact"),
    ("Sin firma", "Unsigned"),
    ("Local", "Local"),
    ("Software", "Software"),
    ("Cuenta y rol de la sesión", "Session account and role"),
    ("Integridad del software: {}", "Software integrity: {}"),
    ("🔒 Bloquear", "🔒 Lock"),
    (
        "Bloquear la sesión (Ctrl+L): oculta la información y exige volver a autenticarse.",
        "Lock the session (Ctrl+L): hides the information and requires signing in again.",
    ),
    ("Sesión bloqueada.", "Session locked."),
    (
        "Tiempo hasta el bloqueo automático por inactividad",
        "Time until the automatic lock for inactivity",
    ),
    ("⚠ Plataforma no soportada", "⚠ Unsupported platform"),
    (
        "{} / {} no figura entre las plataformas soportadas: sin garantías.",
        "{} / {} is not among the supported platforms: no guarantees.",
    ),
    ("Listo", "Ready"),
    (
        "Suelta el archivo para usarlo en esta sección.",
        "Drop the file to use it in this section.",
    ),
    (
        "Para usar un archivo arrastrado, abre Cifrar, Descifrar o Contenedores.",
        "To use a dropped file, open Encrypt, Decrypt or Containers.",
    ),
    (
        "No hay archivos que cifrar en lo elegido.",
        "There are no files to encrypt in the selection.",
    ),
    (
        "El archivo de clave no puede guardarse dentro del medio: elige otro dispositivo.",
        "The key file cannot be saved inside the medium: choose another device.",
    ),
    ("Sesión bloqueada por inactividad.", "Session locked for inactivity."),
    (
        "Sesión bloqueada: la credencial de la sesión dejó de ser válida.",
        "Session locked: the session credential is no longer valid.",
    ),
    ("✔ activa", "✔ active"),
    ("propia", "own"),
    ("contacto", "contact"),
    ("(elige)", "(choose)"),
    (
        "No se pudo abrir el almacén: {}",
        "The keystore could not be opened: {}",
    ),
    (
        "No se pudieron guardar las preferencias: {}",
        "The preferences could not be saved: {}",
    ),
    (
        "Software del medio íntegro, pero esta compilación no incluye la clave de publicación: su autenticidad no se ha comprobado.",
        "The medium's software is intact, but this build does not include the release key: its authenticity has not been checked.",
    ),
    // ------------------------------------------------------- progreso
    ("{} Archivo {} de {}.", "{} File {} of {}."),
    ("Cancelando…", "Cancelling…"),
    ("Cancelar", "Cancel"),
    (
        "Detiene la operación sin dejar ningún archivo a medias.",
        "Stops the operation without leaving any half-written file.",
    ),
    // ------------------------------------------------------- resultados
    (
        "Copia restaurada: identidades, contactos y cuentas recuperados. Comprueba el estado en Guardian.",
        "Backup restored: identities, contacts and accounts recovered. Check the status in Guardian.",
    ),
    (
        "Almacén creado. Aprovisiona ahora tu identidad en Identidades.",
        "Keystore created. Now provision your identity in Identities.",
    ),
    (
        "Credencial cambiada. Las copias anteriores siguen usando la credencial antigua: haz una copia nueva.",
        "Credential changed. Earlier backups still use the old credential: make a new backup.",
    ),
    (
        "Tu cuenta exige desde ahora el archivo de clave {}. Guárdalo fuera del medio y haz una copia; las copias de seguridad anteriores no lo exigen.",
        "From now on your account requires the key file {}. Keep it outside the medium and make a copy of it; earlier backups do not require it.",
    ),
    (
        "Tu cuenta ya no exige archivo de clave.",
        "Your account no longer requires a key file.",
    ),
    ("Sesión iniciada: «{}» ({}).", "Signed in: “{}” ({})."),
    (
        "Diagnóstico completado: {} hallazgos.",
        "Diagnostics completed: {} findings.",
    ),
    ("Archivo cifrado: {}", "File encrypted: {}"),
    ("{} archivos cifrados.", "{} files encrypted."),
    ("El lote se detuvo en {}: {}", "The batch stopped at {}: {}"),
    (
        "Contenedor verificado y descifrado.",
        "Container verified and decrypted.",
    ),
    (
        "Contenedor íntegro y auténtico, destinado a «{}». Autoría: {}.{}",
        "Container intact and authentic, addressed to “{}”. Authorship: {}.{}",
    ),
    ("Contenedor verificado.", "Container verified."),
    // Comprobaciones que se recuerdan (Inicio → Sistema).
    (
        "integridad del software al arrancar",
        "software integrity at startup",
    ),
    ("diagnóstico del almacén", "keystore diagnostics"),
    ("reparación del software", "software repair"),
    // ------------------------------------------------------- inicio
    (
        "Estado de cada componente por separado. Ninguno garantiza que el equipo anfitrión sea seguro.",
        "Status of each component separately. None of them guarantees that the host computer is secure.",
    ),
    (
        "Crea un contenedor para una o varias identidades",
        "Create a container for one or more identities",
    ),
    (
        "Verifica y abre un contenedor dirigido a ti",
        "Verify and open a container addressed to you",
    ),
    (
        "Consulta los datos públicos de un .crp",
        "View the public data of a .crp file",
    ),
    (
        "Tus identidades y los contactos de confianza",
        "Your identities and trusted contacts",
    ),
    ("Estado", "Status"),
    ("Sesión", "Session"),
    ("cuenta {} · {}{}", "account {} · {}{}"),
    (" · con archivo de clave", " · with key file"),
    ("Identidad activa", "Active identity"),
    ("activa", "active"),
    ("Ninguna", "None"),
    (
        "No puedes firmar ni recibir contenedores: créala en Identidades.",
        "You cannot sign or receive containers: create it in Identities.",
    ),
    ("No aplica", "Not applicable"),
    ("Tu rol no usa identidades.", "Your role does not use identities."),
    (
        "instalación local: sin manifiesto que comprobar",
        "local installation: no manifest to check",
    ),
    (
        "medio portable · versión {} · {} archivos comprobados",
        "portable medium · version {} · {} files checked",
    ),
    ("Revocación", "Revocation"),
    ("Sin autoridades", "No authorities"),
    ("Al día", "Up to date"),
    ("Obsoleta", "Outdated"),
    (
        "listas de las autoridades configuradas",
        "lists from the configured authorities",
    ),
    ("Sistema", "System"),
    ("Declarada", "Declared"),
    ("No declarada", "Not declared"),
    (
        "{} / {} · perfil {} · última comprobación: {}",
        "{} / {} · profile {} · last check: {}",
    ),
    ("{}, hace {}", "{}, {} ago"),
    ("ninguna (Guardian)", "none (Guardian)"),
    // ------------------------------------------------------- cifrar
    ("Archivo", "File"),
    ("Destinatarios", "Recipients"),
    ("Revisión", "Review"),
    ("Autorizar y cifrar", "Authorize and encrypt"),
    ("Resultado", "Result"),
    (
        "Crea un contenedor CRP que solo podrán abrir las identidades que elijas.",
        "Create a CRP container that only the identities you choose can open.",
    ),
    (
        " No se puede cifrar a contactos hasta aplicar una lista reciente.",
        " Encrypting to contacts is blocked until a recent list is applied.",
    ),
    ("Cifrando", "Encrypting"),
    (
        "Cifrando y escribiendo el contenedor…",
        "Encrypting and writing the container…",
    ),
    (
        "Si cancelas o se interrumpe, no queda ningún contenedor parcial: el archivo solo aparece cuando está completo.",
        "If you cancel or it is interrupted, no partial container is left behind: the file only appears once it is complete.",
    ),
    ("Paso 1 · Archivo", "Step 1 · File"),
    ("{} archivos · {}", "{} files · {}"),
    ("y {} más.", "and {} more."),
    (
        "Cada archivo se cifra en su propio contenedor, junto al original y con la extensión .crp.",
        "Each file is encrypted into its own container, next to the original and with the .crp extension.",
    ),
    ("Nombre", "Name"),
    ("Tamaño", "Size"),
    ("desconocido", "unknown"),
    ("Ubicación", "Location"),
    ("Ningún archivo seleccionado.", "No file selected."),
    ("Cambiar…", "Change…"),
    ("Seleccionar archivos…", "Select files…"),
    (
        "Uno o varios archivos, o una carpeta (sus archivos, sin subcarpetas). También puedes arrastrarlos aquí. No se cifra nada hasta el paso 4.",
        "One or more files, or a folder (its files, without subfolders). You can also drag them here. Nothing is encrypted until step 4.",
    ),
    ("Siguiente: destinatarios", "Next: recipients"),
    ("Paso 2 · Destinatarios", "Step 2 · Recipients"),
    (
        "No hay identidades: aprovisiona la tuya o importa contactos en Identidades.",
        "There are no identities: provision yours or import contacts in Identities.",
    ),
    ("Buscar:", "Search:"),
    ("nombre o huella", "name or fingerprint"),
    (
        "⚠ nombre repetido: comprueba la huella",
        "⚠ repeated name: check the fingerprint",
    ),
    ("Atrás", "Back"),
    ("Siguiente: revisión", "Next: review"),
    ("Paso 3 · Revisión de la operación", "Step 3 · Review of the operation"),
    ("Archivos", "Files"),
    ("{} (un contenedor por archivo)", "{} (one container per file)"),
    ("Identidad emisora", "Sending identity"),
    (
        "Los destinatarios podrán comprobar que lo enviaste tú. Solo ellos ven quién firma.",
        "The recipients will be able to check that you sent it. Only they can see who signs.",
    ),
    (
        "Sin firma: los destinatarios no podrán saber quién creó el contenedor.",
        "Unsigned: the recipients will not be able to know who created the container.",
    ),
    ("Formato de salida", "Output format"),
    ("Destino", "Destination"),
    (
        "Junto a cada archivo, con la extensión .crp",
        "Next to each file, with the .crp extension",
    ),
    (
        "Sobrescribir el destino si ya existe",
        "Overwrite the destination if it already exists",
    ),
    (
        "He revisado los avisos y quiero continuar",
        "I have reviewed the warnings and want to continue",
    ),
    (
        "Paso 4: se autoriza con la sesión activa de «{}». El núcleo vuelve a comprobar tu credencial y tu rol.",
        "Step 4: authorized with the active session of “{}”. The core checks your credential and your role again.",
    ),
    (
        "{} archivos cifrados. Cada contenedor se escribió completo.",
        "{} files encrypted. Each container was written in full.",
    ),
    (
        "Se detuvo en {}: {}. Quedaron sin cifrar {} archivo(s) más; no hay contenedores a medias.",
        "Stopped at {}: {}. {} more file(s) were left unencrypted; there are no half-written containers.",
    ),
    ("Paso 5 · Resultado", "Step 5 · Result"),
    ("Destinatarios: {}. Firma: {}.", "Recipients: {}. Signature: {}."),
    ("sin firma", "unsigned"),
    ("Cifrar otros archivos", "Encrypt other files"),
    (
        "Archivo cifrado. El contenedor se escribió completo.",
        "File encrypted. The container was written in full.",
    ),
    ("Contenedor", "Container"),
    ("{} → {} ({} bloques)", "{} → {} ({} blocks)"),
    ("Firma", "Signature"),
    ("SHA-256 del contenedor", "Container SHA-256"),
    (
        "La autenticidad del contenedor se puede comprobar ahora, porque eres uno de sus destinatarios.",
        "The container's authenticity can be checked now, because you are one of its recipients.",
    ),
    (
        "No te incluiste como destinatario: solo los destinatarios pueden verificar el contenedor.",
        "You did not include yourself as a recipient: only the recipients can verify the container.",
    ),
    ("Verificar el contenedor", "Verify the container"),
    ("Cifrar otro archivo", "Encrypt another file"),
    // ------------------------------------------------------- descifrar
    ("Verificación", "Verification"),
    (
        "Abre un contenedor CRP destinado a una de tus identidades.",
        "Open a CRP container addressed to one of your identities.",
    ),
    ("Descifrando", "Decrypting"),
    (
        "Verificando cada bloque y descifrando…",
        "Verifying each block and decrypting…",
    ),
    (
        "El archivo en claro se escribe aparte y solo se coloca en su destino si todo el contenedor verifica.",
        "The plaintext file is written separately and only moved to its destination if the whole container verifies.",
    ),
    ("Paso 1 · Contenedor", "Step 1 · Container"),
    ("Ningún contenedor seleccionado.", "No container selected."),
    ("Cambiar contenedor…", "Change container…"),
    (
        "Otro programa ha cambiado el almacén: la vista se ha actualizado.",
        "Another program changed the key store: the view has been updated.",
    ),
    (
        "otro programa ha cambiado el almacén de claves mientras tanto; el almacén no se ha modificado, repite la operación",
        "another program changed the key store in the meantime; the key store was not modified, repeat the operation",
    ),
    ("Seleccionar contenedores…", "Select containers…"),
    (
        "Uno o varios, o una carpeta (sus .crp, sin subcarpetas). También puedes arrastrarlos aquí.",
        "One or several, or a folder (its .crp files, without subfolders). You can also drag them here.",
    ),
    ("{} contenedores", "{} containers"),
    ("Cada archivo, junto a su contenedor.", "Each file next to its container."),
    ("Elegir carpeta…", "Choose folder…"),
    ("Junto a cada contenedor", "Next to each container"),
    (
        "Abrir solo los firmados por una identidad conocida y activa",
        "Open only those signed by a known, active identity",
    ),
    (
        "Cada contenedor se verifica por completo antes de escribir su archivo. Si uno falla, de él no se escribe nada y se sigue con los demás. La autoría de cada uno se muestra al terminar.",
        "Each container is fully verified before its file is written. If one fails, nothing is written from it and the rest continue. The author of each one is shown at the end.",
    ),
    ("Autorizar, verificar y descifrar", "Authorize, verify and decrypt"),
    ("{} de {} contenedores descifrados.", "{} of {} containers decrypted."),
    (
        "Cancelado: {} contenedor(es) sin procesar.",
        "Cancelled: {} container(s) not processed.",
    ),
    (
        "No se abrieron (no se ha escrito nada)",
        "Not opened (nothing was written)",
    ),
    ("Archivos descifrados", "Decrypted files"),
    ("Descifrar otros contenedores", "Decrypt other containers"),
    ("No hay contenedores en lo elegido.", "There are no containers in the selection."),
    ("No se encuentra el archivo: {}", "File not found: {}"),
    ("Inicia sesión para abrir «{}».", "Sign in to open “{}”."),
    ("Inicia sesión para abrir «{}» y {} más.", "Sign in to open “{}” and {} more."),
    ("Marcar:", "Select:"),
    ("Los de la última vez", "Same as last time"),
    (
        "Destinatarios del último cifrado de esta sesión. No se guardan en disco.",
        "Recipients of the last encryption in this session. They are not saved to disk.",
    ),
    ("Marca a los miembros de este grupo", "Selects the members of this group"),
    ("Quitar todos", "Clear all"),
    (
        "Del grupo «{}» no se marcaron, porque ya no están disponibles: {}.",
        "Not selected from group “{}”, because they are no longer available: {}.",
    ),
    ("Grupo:", "Group:"),
    ("nombre del grupo", "group name"),
    ("Actualizar con lo marcado", "Update with selection"),
    ("Guardar lo marcado", "Save selection"),
    ("Grupo «{}» guardado.", "Group “{}” saved."),
    ("Eliminar grupo", "Delete group"),
    ("Grupo «{}» eliminado.", "Group “{}” deleted."),
    ("No se pudieron guardar los grupos: {}", "The groups could not be saved: {}"),
    (
        "Paso 2 · Estructura, versión y destinatario",
        "Step 2 · Structure, version and recipient",
    ),
    (
        "Leyendo los metadatos públicos…",
        "Reading the public metadata…",
    ),
    ("Estructura", "Structure"),
    ("✔ cabecera válida", "✔ valid header"),
    ("Versión", "Version"),
    (
        "Destinado a tu identidad «{}» ({}).",
        "Addressed to your identity “{}” ({}).",
    ),
    (
        "Identidad no autorizada: ninguna identidad propia activa puede abrir este contenedor.",
        "Identity not authorized: none of your active own identities can open this container.",
    ),
    (
        "El contenedor no dice para quién es. Al verificarlo se prueba con tus identidades activas.",
        "The container does not say who it is for. Verifying it tries your active identities.",
    ),
    ("como mucho {} (anónimos)", "at most {} (anonymous)"),
    (
        "El contenedor no dice para quién es: solo lo sabe quien puede abrirlo.",
        "The container does not say who it is for: only someone who can open it knows.",
    ),
    (
        "Protección post-cuántica (experimental)",
        "Post-quantum protection (experimental)",
    ),
    (
        "Añade ML-KEM-768 a X25519, para que quien copie hoy el contenedor no pueda abrirlo en el futuro con un ordenador cuántico. Usa un estándar en borrador y una biblioteca sin auditar.",
        "Adds ML-KEM-768 to X25519, so that whoever copies the container today cannot open it in the future with a quantum computer. It uses a draft standard and an unaudited library.",
    ),
    (
        "Sin clave post-cuántica: {}. Hay que rotar esas identidades e importar su documento nuevo, o desmarcar la protección post-cuántica.",
        "No post-quantum key: {}. Rotate those identities and import their new document, or clear post-quantum protection.",
    ),
    (
        "sin clave post-cuántica: {}. Hay que rotar esas identidades e importar su documento nuevo, o cifrar sin esa protección",
        "no post-quantum key: {}. Rotate those identities and import their new document, or encrypt without that protection",
    ),
    ("Protección post-cuántica", "Post-quantum protection"),
    ("sí (experimental)", "yes (experimental)"),
    ("sin clave post-cuántica", "no post-quantum key"),
    (
        "Identidad anterior a la protección post-cuántica. Funciona igual; al rotarla obtiene la clave nueva.",
        "Identity from before post-quantum protection. It works as usual; rotating it adds the new key.",
    ),
    ("Ocultar cuántos destinatarios hay", "Hide how many recipients there are"),
    (
        "Añade destinatarios falsos hasta 4, 8, 16, 32 o 64. Nadie que no pueda abrir el contenedor distingue los verdaderos.",
        "Adds fake recipients up to 4, 8, 16, 32 or 64. Nobody who cannot open the container can tell the real ones apart.",
    ),
    (
        "El contenedor usa una función que esta versión no conoce. Actualiza CRYPTON.",
        "The container uses a feature this version does not know. Update CRYPTON.",
    ),
    (
        "Estos datos son públicos y aún no garantizan nada: la integridad y la autoría se comprueban en el paso siguiente.",
        "This data is public and does not guarantee anything yet: integrity and authorship are checked in the next step.",
    ),
    ("Verificar autenticidad", "Verify authenticity"),
    (
        "Comprueba la integridad de todo el contenedor y la firma, sin escribir nada",
        "Checks the integrity of the whole container and the signature, without writing anything",
    ),
    ("Verificando…", "Verifying…"),
    (
        "Contenedor íntegro, destinado a «{}». Autoría: {}.",
        "Container intact, addressed to “{}”. Authorship: {}.",
    ),
    ("Paso 3 · Destino", "Step 3 · Destination"),
    ("Contenido", "Content"),
    ("Guardar en", "Save to"),
    (
        "El contenido en claro quedará en este equipo: guárdalo solo en un lugar de confianza.",
        "The plaintext will remain on this computer: save it only in a trusted place.",
    ),
    ("Autorizar y descifrar", "Authorize and decrypt"),
    ("Identidad receptora", "Receiving identity"),
    ("Autoría", "Authorship"),
    ("{} ({} bloques)", "{} ({} blocks)"),
    ("Descifrar otro contenedor", "Decrypt another container"),
    // ------------------------------------------------------- contenedores
    (
        "Consulta los datos públicos de un contenedor CRP sin descifrarlo.",
        "View the public data of a CRP container without decrypting it.",
    ),
    ("Abrir contenedor…", "Open container…"),
    ("Importar al medio…", "Import to the medium…"),
    (
        "Copia un contenedor a {} tras comprobar su estructura",
        "Copies a container to {} after checking its structure",
    ),
    (
        "También puedes arrastrar un .crp a esta ventana.",
        "You can also drag a .crp file into this window.",
    ),
    ("En este medio", "On this medium"),
    ("No hay contenedores en {}.", "There are no containers in {}."),
    ("Ningún contenedor abierto.", "No container open."),
    (
        "Se muestran solo metadatos públicos: versión, algoritmo, tamaño y número máximo de destinatarios. El contenido, el remitente y los destinatarios no se revelan.",
        "Only public metadata is shown: version, algorithm, size and maximum number of recipients. The content, the sender and the recipients are not revealed.",
    ),
    ("Metadatos públicos", "Public metadata"),
    ("Leyendo…", "Reading…"),
    ("Formato", "Format"),
    ("Compatibilidad", "Compatibility"),
    ("compatible con esta versión", "compatible with this version"),
    ("Algoritmo", "Algorithm"),
    ("Bloque", "Block"),
    ("Cabecera", "Header"),
    ("Integridad", "Integrity"),
    (
        "La integridad y la autoría solo pueden comprobarse con una identidad destinataria. Esta comprobación no escribe ningún archivo.",
        "Integrity and authorship can only be checked with a recipient identity. This check does not write any file.",
    ),
    (
        "Ninguna identidad propia activa puede abrirlo: la integridad no se puede comprobar desde aquí.",
        "None of your active own identities can open it: integrity cannot be checked from here.",
    ),
    ("Verificar integridad", "Verify integrity"),
    ("Exportar copia…", "Export copy…"),
    (
        "Copia el contenedor tal cual a otra ubicación",
        "Copies the container as it is to another location",
    ),
    ("Descifrar…", "Decrypt…"),
    ("con firma", "signed"),
    ("CRP 1.0 (con firma del remitente)", "CRP 1.0 (signed by the sender)"),
    ("CRP 1.0 (sin firma)", "CRP 1.0 (unsigned)"),
    // ------------------------------------------------------- identidades
    (
        "Una identidad es un par de claves con nombre: la pública se comparte, la privada nunca sale del almacén.",
        "An identity is a named key pair: the public key is shared, the private key never leaves the keystore.",
    ),
    (
        "Solo consulta: aprovisionar, rotar o revocar identidades e importar contactos corresponde al administrador.",
        "Read-only: provisioning, rotating or revoking identities and importing contacts is up to the administrator.",
    ),
    (
        "No hay identidades propias activas. Sin una no puedes firmar ni recibir contenedores.",
        "There are no active own identities. Without one you cannot sign or receive containers.",
    ),
    ("Firma por defecto como:", "Sign by default as:"),
    (
        "Para descifrar se usa automáticamente la identidad a la que va dirigido cada contenedor.",
        "To decrypt, the identity each container is addressed to is used automatically.",
    ),
    ("Aprovisionar identidad propia:", "Provision own identity:"),
    ("Nombre visible", "Display name"),
    ("Crear", "Create"),
    ("Importar contacto…", "Import contact…"),
    (
        "Documento público (.cid.json) de otra persona",
        "Public document (.cid.json) of another person",
    ),
    ("Importar revocación…", "Import revocation…"),
    (
        "Registro firmado por la identidad revocada; no exige autenticación",
        "Record signed by the revoked identity; no authentication required",
    ),
    ("Identidades propias", "Own identities"),
    ("Contactos", "Contacts"),
    ("Ningún contacto importado.", "No contacts imported."),
    ("⚠ nombre repetido", "⚠ repeated name"),
    (
        "Huella completa: compárala por un canal de confianza antes de fiarte de un contacto",
        "Full fingerprint: compare it over a trusted channel before trusting a contact",
    ),
    ("→ sustituida por {}", "→ replaced by {}"),
    ("✔ sucesora avalada de {}", "✔ endorsed successor of {}"),
    ("por la autoridad {}…", "by the authority {}…"),
    ("por el administrador «{}»", "by the administrator “{}”"),
    ("Exportar pública…", "Export public…"),
    (
        "Documento público para compartir. No incluye la clave privada",
        "Public document to share. It does not include the private key",
    ),
    ("Eliminar", "Delete"),
    ("Renovar…", "Renew…"),
    (
        "Rotación: la sustituye por una identidad nueva avalada por esta",
        "Rotation: replaces it with a new identity endorsed by this one",
    ),
    ("Certificado…", "Certificate…"),
    (
        "Certificado de revocación anticipado para guardar fuera del equipo",
        "Advance revocation certificate to keep away from this computer",
    ),
    ("Revocar…", "Revoke…"),
    (
        "Revoca tu identidad con un registro firmado",
        "Revokes your identity with a signed record",
    ),
    (
        "Revoca el contacto por decisión del administrador",
        "Revokes the contact by the administrator's decision",
    ),
    // ------------------------------------------------------- diálogos
    (
        "Se creará una identidad nueva y «{}» ({}) quedará sustituida.",
        "A new identity will be created and “{}” ({}) will be replaced.",
    ),
    ("Renovar identidad", "Renew identity"),
    (
        "La anterior seguirá descifrando lo que ya se te cifró, pero nadie podrá cifrarle contenedores nuevos.",
        "The previous one will still decrypt what was already encrypted to you, but nobody will be able to encrypt new containers to it.",
    ),
    ("Nombre de la nueva:", "Name of the new one:"),
    (
        "Después elige una carpeta: se guardarán allí el documento público nuevo y el registro de revocación firmado, para enviarlos a tus contactos.",
        "Then choose a folder: the new public document and the signed revocation record will be saved there, to send to your contacts.",
    ),
    ("Elegir carpeta y renovar…", "Choose folder and renew…"),
    ("Cancelar (Esc)", "Cancel (Esc)"),
    ("Revocar identidad", "Revoke identity"),
    ("Revocar contacto", "Revoke contact"),
    ("Identidad: «{}» ({})", "Identity: “{}” ({})"),
    (
        "La revocación es irreversible: la identidad dejará de poder cifrar y descifrar.",
        "Revocation is irreversible: the identity will no longer be able to encrypt or decrypt.",
    ),
    (
        "La revocación es irreversible: no podrás cifrarle ni confiar en su firma. Para que otras instalaciones la apliquen, emite después una lista de revocación.",
        "Revocation is irreversible: you will not be able to encrypt to it or trust its signature. For other installations to apply it, issue a revocation list afterwards.",
    ),
    ("Motivo:", "Reason:"),
    ("Escribe «{}» para confirmar:", "Type “{}” to confirm:"),
    ("Revocar y guardar registro…", "Revoke and save record…"),
    ("Reparar el software del medio", "Repair the medium's software"),
    (
        "Se reinstalará el software desde la copia firmada:",
        "The software will be reinstalled from the signed copy:",
    ),
    (
        "Antes de copiar nada se verifica la firma con la clave de publicación incluida en esta compilación. Tus datos (claves, identidades y contenedores) no se tocan.",
        "Before anything is copied, the signature is verified with the release key included in this build. Your data (keys, identities and containers) is not touched.",
    ),
    (
        "Al terminar, cierra y vuelve a abrir CRYPTON.",
        "When it finishes, close and reopen CRYPTON.",
    ),
    ("Verificar y reparar", "Verify and repair"),
    (
        "Software reinstalado y verificado (versión {}). Cierra y vuelve a abrir CRYPTON.",
        "Software reinstalled and verified (version {}). Close and reopen CRYPTON.",
    ),
    ("No se ha podido reparar: {}.", "It could not be repaired: {}."),
    ("No se pudo reparar: {}", "It could not be repaired: {}"),
    // ------------------------------------------------------- guardian
    (
        "Comprobaciones deterministas del software, del almacén y de la revocación.",
        "Deterministic checks of the software, the keystore and revocation.",
    ),
    ("Estado de los componentes", "Component status"),
    (
        "Se bloquea sola tras 5 minutos sin actividad.",
        "It locks itself after 5 minutes without activity.",
    ),
    ("Almacén de claves", "Keystore"),
    ("Sin hallazgos", "No findings"),
    ("{} hallazgos", "{} findings"),
    ("Sin diagnosticar", "Not diagnosed"),
    ("Claves selladas con tu credencial", "Keys sealed with your credential"),
    ("Desconocida", "Unknown"),
    ("Plataforma", "Platform"),
    ("Diagnóstico del almacén", "Keystore diagnostics"),
    (
        "Revisa el almacén sin desellar ninguna clave: cuentas bloqueadas, revocación, temporales y eventos recientes.",
        "Reviews the keystore without unsealing any key: locked accounts, revocation, temporary files and recent events.",
    ),
    ("Ejecutar diagnóstico", "Run diagnostics"),
    ("{} · perfil {}", "{} · profile {}"),
    ("{} ({} activas)", "{} ({} active)"),
    ("{} ({} activos)", "{} ({} active)"),
    ("Cuentas", "Accounts"),
    ("Registro", "Log"),
    (
        "{} eventos · temporales sin borrar: {}",
        "{} events · temporary files not deleted: {}",
    ),
    ("Sin problemas detectados.", "No problems detected."),
    ("Últimos eventos", "Latest events"),
    ("Recomendaciones", "Recommendations"),
    (
        "Generadas por reglas fijas a partir de las comprobaciones anteriores. No son análisis de IA.",
        "Generated by fixed rules from the checks above. They are not AI analysis.",
    ),
    ("No hay recomendaciones pendientes.", "No pending recommendations."),
    ("Alertas de esta sesión", "Alerts in this session"),
    ("Ninguna.", "None."),
    ("Recuperación controlada", "Controlled recovery"),
    (
        "Reinstalar el software del medio desde su copia firmada:",
        "Reinstall the medium's software from its signed copy:",
    ),
    ("Reparar el software…", "Repair the software…"),
    (
        "El medio no tiene copia de recuperación para su versión: repara desde un paquete firmado con la CLI (crypton medium repair).",
        "The medium has no recovery copy for its version: repair it from a signed package with the CLI (crypton medium repair).",
    ),
    (
        "Esta compilación no incluye la clave de publicación: repara con la CLI indicando --pubkey.",
        "This build does not include the release key: repair with the CLI passing --pubkey.",
    ),
    (
        "Instalación local: la reparación del software se hace reinstalando CRYPTON.",
        "Local installation: the software is repaired by reinstalling CRYPTON.",
    ),
    ("Aplicar lista de revocación…", "Apply revocation list…"),
    (
        "Lista firmada por una autoridad; no exige autenticación",
        "List signed by an authority; no authentication required",
    ),
    ("Copias de seguridad…", "Backups…"),
    (
        "Para restaurar una copia del almacén, abre CRYPTON en un equipo o carpeta sin almacén y elige «Restaurar una copia» (con la credencial de la copia).",
        "To restore a keystore backup, open CRYPTON on a computer or folder without a keystore and choose “Restore a backup” (with the backup's credential).",
    ),
    ("Rastros en este equipo", "Traces on this computer"),
    (
        "CRYPTON no guarda en el equipo ni tus archivos, ni sus nombres, ni tu credencial. El sistema sí registra que se ejecutó un programa.",
        "CRYPTON does not store your files, their names or your credential on the computer. The system does record that a program was run.",
    ),
    (
        "Windows guarda la ruta de esta aplicación en la caché de la tarjeta gráfica (D3DSCache) y en el registro (MuiCache). Puedes borrar esas entradas; las de la sesión actual pueden estar en uso o volver a crearse: para borrarlas del todo, cierra la aplicación y ejecuta «crypton host clean-traces».",
        "Windows stores this application's path in the graphics card cache (D3DSCache) and in the registry (MuiCache). You can delete those entries; the ones for the current session may be in use or be created again: to delete them completely, close the application and run “crypton host clean-traces”.",
    ),
    ("Limpiar rastros de CRYPTON", "Clear CRYPTON traces"),
    (
        "No se pudieron borrar todas las entradas del registro (MuiCache).",
        "Not all registry entries (MuiCache) could be deleted.",
    ),
    (
        "No hay entradas de CRYPTON en el registro (MuiCache).",
        "There are no CRYPTON entries in the registry (MuiCache).",
    ),
    (
        "Registro (MuiCache): {} entradas de CRYPTON borradas.",
        "Registry (MuiCache): {} CRYPTON entries deleted.",
    ),
    (
        "Borra solo las entradas de CRYPTON; las de otros programas no se tocan.",
        "Deletes only CRYPTON's entries; those of other programs are not touched.",
    ),
    (
        "Caché de la GPU: {} entradas de CRYPTON borradas.",
        "GPU cache: {} CRYPTON entries deleted.",
    ),
    (
        "Caché de la GPU: {} borradas; {} en uso por esta sesión (se borra con la aplicación cerrada: crypton host clean-traces).",
        "GPU cache: {} deleted; {} in use by this session (it is deleted with the application closed: crypton host clean-traces).",
    ),
    (
        "No hay entradas de CRYPTON en la caché de la GPU.",
        "There are no CRYPTON entries in the GPU cache.",
    ),
    (
        "Prefetch y otros registros de Windows no se pueden borrar desde CRYPTON. En un equipo ajeno, la CLI deja menos rastro que la aplicación de escritorio.",
        "Prefetch and other Windows records cannot be deleted from CRYPTON. On someone else's computer, the CLI leaves fewer traces than the desktop application.",
    ),
    (
        "Sin manifiesto: fuera de un medio CRYPTON.",
        "No manifest: outside a CRYPTON medium.",
    ),
    ("Versión {} · {} archivos · {}", "Version {} · {} files · {}"),
    ("firma verificada", "signature verified"),
    ("firma sin comprobar", "signature not checked"),
    (
        "Usa una compilación con la clave de publicación incluida para comprobar la autenticidad del software.",
        "Use a build that includes the release key to check the software's authenticity.",
    ),
    (
        "Esta plataforma no está declarada: no hay garantías de funcionamiento.",
        "This platform is not declared: there are no guarantees that it works.",
    ),
    (
        "No tienes ninguna identidad propia activa: pide al administrador que te aprovisione una.",
        "You have no active own identity: ask the administrator to provision one for you.",
    ),
    (
        "En un medio portable conviene exigir un archivo de clave guardado fuera del medio (Configuración).",
        "On a portable medium it is advisable to require a key file kept outside the medium (Settings).",
    ),
    (
        "Ejecuta el diagnóstico del almacén al menos una vez por sesión.",
        "Run the keystore diagnostics at least once per session.",
    ),
    (
        "Solo hay una cuenta de administrador: guarda una copia de seguridad del almacén por si pierdes su credencial.",
        "There is only one administrator account: keep a backup of the keystore in case you lose its credential.",
    ),
    (
        "Solo cuentan los registros firmados por cada titular.",
        "Only records signed by each holder count.",
    ),
    (
        "{} Aplica una lista de revocación reciente.",
        "{} Apply a recent revocation list.",
    ),
    (
        "Última lista de hace {} días (se avisa a partir de {}).",
        "Latest list from {} days ago (a warning is shown after {}).",
    ),
    ("Obsoleta.", "Outdated."),
    // ------------------------------------------------------- sesión
    (
        "Demasiados intentos fallidos. Espera {} s.",
        "Too many failed attempts. Wait {} s.",
    ),
    ("Cifrado de archivos sin conexión", "Offline file encryption"),
    (
        "Úsalo solo en equipos de confianza.",
        "Use it only on trusted computers.",
    ),
    ("Crear almacén nuevo", "Create new keystore"),
    ("Restaurar una copia", "Restore a backup"),
    ("Crear el almacén de claves", "Create the keystore"),
    ("Carpeta de datos", "Data folder"),
    ("Perfil de ejecución:", "Execution profile:"),
    (
        "El perfil ajusta la protección de la credencial y el tamaño de bloque al tipo de equipo.",
        "The profile adapts the credential protection and the block size to the type of computer.",
    ),
    (
        "Credencial nueva (mínimo {} caracteres)",
        "New credential (at least {} characters)",
    ),
    ("Repite la credencial", "Repeat the credential"),
    ("Las credenciales no coinciden.", "The credentials do not match."),
    (
        "Se creará la cuenta «admin». Si pierdes su credencial y no hay otra cuenta de administrador, las claves no se pueden recuperar.",
        "The “admin” account will be created. If you lose its credential and there is no other administrator account, the keys cannot be recovered.",
    ),
    ("Crear almacén", "Create keystore"),
    ("Restaurar una copia de seguridad", "Restore a backup"),
    (
        "Recupera identidades, contactos, cuentas y configuración desde un archivo de copia hecho con «Guardar copia…».",
        "Recovers identities, contacts, accounts and settings from a backup file made with “Save backup…”.",
    ),
    ("Copia", "Backup"),
    ("sin elegir", "not chosen"),
    ("Elegir copia…", "Choose backup…"),
    ("Se restaura en", "Restored to"),
    (
        "Cuenta (vacío si la copia solo tiene una)",
        "Account (empty if the backup has only one)",
    ),
    (
        "Credencial de administrador de la copia",
        "Administrator credential of the backup",
    ),
    ("Archivo de clave:", "Key file:"),
    ("Quitar", "Remove"),
    ("ninguno", "none"),
    ("Elegir…", "Choose…"),
    (
        "Solo si la cuenta de la copia usaba archivo de clave.",
        "Only if the backup's account used a key file.",
    ),
    (
        "Las claves siguen selladas con la credencial de la copia: después entrarás con esa misma credencial.",
        "The keys remain sealed with the backup's credential: afterwards you will sign in with that same credential.",
    ),
    ("Comprobar sin restaurar", "Check without restoring"),
    (
        "Abre la copia con la credencial y comprueba que todas las claves se pueden desellar. No escribe nada.",
        "Opens the backup with the credential and checks that all keys can be unsealed. It writes nothing.",
    ),
    ("Restaurar", "Restore"),
    ("Iniciar sesión", "Sign in"),
    (
        "La sesión se bloqueó porque su credencial dejó de ser válida. Vuelve a autenticarte.",
        "The session was locked because its credential is no longer valid. Sign in again.",
    ),
    ("Elige tu cuenta", "Choose your account"),
    ("Cuenta:", "Account:"),
    ("Contraseña de la cuenta", "Account password"),
    (
        "Es la credencial de la cuenta, no el nombre de tu identidad. Tras 3 fallos hay que esperar unos segundos.",
        "It is the account's credential, not your identity's name. After 3 failures you have to wait a few seconds.",
    ),
    ("Desbloquear", "Unlock"),
    (
        "El software de este medio no es íntegro",
        "The software on this medium is not intact",
    ),
    (
        "CRYPTON no abre tus claves con un programa que puede estar alterado.",
        "CRYPTON does not open your keys with a program that may have been tampered with.",
    ),
    ("Problemas detectados", "Problems detected"),
    ("Medio", "Medium"),
    (
        "Tus datos (keystore/, identities/, containers/) no se han tocado.",
        "Your data (keystore/, identities/, containers/) has not been touched.",
    ),
    (
        "Se puede reinstalar el software desde la copia firmada del medio:",
        "The software can be reinstalled from the medium's signed copy:",
    ),
    ("Reparar el software", "Repair the software"),
    (
        "Repáralo desde una copia de confianza de CRYPTON: crypton medium repair --root <medio> --pubkey <clave de publicación>, o instala de nuevo un paquete firmado con crypton medium install.",
        "Repair it from a trusted copy of CRYPTON: crypton medium repair --root <medium> --pubkey <release key>, or install a signed package again with crypton medium install.",
    ),
    // ------------------------------------------------------- configuración
    (
        "Preferencias, seguridad de tu cuenta y, si eres administrador, cuentas, copias y revocación.",
        "Preferences, your account's security and, if you are an administrator, accounts, backups and revocation.",
    ),
    ("Preferencias", "Preferences"),
    ("Idioma / Language:", "Language / Idioma:"),
    ("Tamaño del texto:", "Text size:"),
    ("Normal", "Normal"),
    ("Grande", "Large"),
    ("Muy grande", "Very large"),
    (
        "El idioma y el tamaño del texto se guardan en esta carpeta de datos, fuera del almacén de claves.",
        "The language and text size are saved in this data folder, outside the keystore.",
    ),
    ("Perfil de ejecución", "Execution profile"),
    (
        "{} (fijado al crear el almacén)",
        "{} (set when the keystore was created)",
    ),
    ("Bloqueo por inactividad", "Lock for inactivity"),
    ("5 minutos", "5 minutes"),
    ("Atajos de teclado", "Keyboard shortcuts"),
    (
        "ir a cada sección de la barra lateral",
        "go to each section of the sidebar",
    ),
    ("bloquear la sesión", "lock the session"),
    ("Tab / Mayús+Tab", "Tab / Shift+Tab"),
    (
        "moverse entre controles; Espacio o Intro los activa",
        "move between controls; Space or Enter activates them",
    ),
    (
        "cerrar el diálogo de confirmación abierto",
        "close the open confirmation dialog",
    ),
    ("Credencial de la cuenta", "Account credential"),
    (
        "Cambia la credencial de tu cuenta «{}». Las demás cuentas, tus identidades y tus datos no cambian.",
        "Change the credential of your account “{}”. The other accounts, your identities and your data do not change.",
    ),
    ("Credencial actual", "Current credential"),
    ("Repite la credencial nueva", "Repeat the new credential"),
    (
        "Las credenciales nuevas no coinciden.",
        "The new credentials do not match.",
    ),
    ("Cambiar credencial", "Change credential"),
    ("Archivo de clave (segundo factor)", "Key file (second factor)"),
    ("Exigido", "Required"),
    (
        "Tu cuenta exige un archivo de clave además de la credencial. Sin él no se abre, ni siquiera con la credencial.",
        "Your account requires a key file in addition to the credential. Without it the account does not open, not even with the credential.",
    ),
    ("No exigido", "Not required"),
    (
        "Un archivo de clave guardado fuera de este medio (otro USB, el móvil…) hace que quien se lleve el medio y conozca tu credencial siga sin poder abrir tu cuenta. Si lo pierdes, la cuenta no se abre: guarda una copia.",
        "A key file kept outside this medium (another USB stick, your phone…) means that whoever takes the medium and knows your credential still cannot open your account. If you lose it, the account does not open: keep a copy.",
    ),
    ("Sustituir por uno nuevo…", "Replace with a new one…"),
    ("Crear archivo de clave…", "Create key file…"),
    ("Dejar de exigirlo", "Stop requiring it"),
    ("Copias de seguridad", "Backups"),
    (
        "Guarda en un archivo el almacén completo: identidades, contactos y claves privadas. Las claves siguen selladas con la credencial, así que la copia no sirve sin ella; guárdala igualmente en un lugar seguro y separado de la credencial.",
        "Saves the whole keystore to a file: identities, contacts and private keys. The keys remain sealed with the credential, so the backup is useless without it; even so, keep it in a safe place, separate from the credential.",
    ),
    ("Guardar copia…", "Save backup…"),
    (
        "Comprobar una copia sin restaurarla:",
        "Check a backup without restoring it:",
    ),
    (
        "Credencial de la copia (vacío: la actual)",
        "Backup credential (empty: the current one)",
    ),
    ("Comprobar copia…", "Check backup…"),
    (
        "Verifica que la copia se abre y que todas las claves se pueden desellar",
        "Verifies that the backup opens and that all keys can be unsealed",
    ),
    (
        "Para restaurar una copia: abre CRYPTON en un equipo o carpeta sin almacén y elige «Restaurar una copia».",
        "To restore a backup: open CRYPTON on a computer or folder without a keystore and choose “Restore a backup”.",
    ),
    ("Cuentas y roles", "Accounts and roles"),
    (
        "Usuario: cifra y descifra. Administrador: además identidades, contactos, copias y cuentas. Operador: solo diagnóstico, sin acceso a claves.",
        "User: encrypts and decrypts. Administrator: also identities, contacts, backups and accounts. Operator: diagnostics only, no access to keys.",
    ),
    ("{} (tú)", "{} (you)"),
    ("con archivo de clave", "with key file"),
    ("sin segundo factor", "no second factor"),
    ("bloqueada {} s", "locked {} s"),
    ("Doble clic para eliminar la cuenta", "Double-click to delete the account"),
    ("Nueva cuenta", "New account"),
    ("nombre (letras, cifras, . _ -)", "name (letters, digits, . _ -)"),
    (
        "Credencial de la cuenta (mínimo {} caracteres)",
        "Account credential (at least {} characters)",
    ),
    ("Repítela", "Repeat it"),
    ("Crear cuenta", "Create account"),
    (
        "Se avisa a partir de {} días y no se cifra a contactos a partir de {}{}.",
        "A warning is shown after {} days and encrypting to contacts is blocked after {}{}.",
    ),
    (" (plazos del perfil)", " (the profile's limits)"),
    ("(desconocida)", "(unknown)"),
    ("lista n.º {}, hace {} días", "list no. {}, {} days ago"),
    ("sin listas aplicadas", "no lists applied"),
    ("Avisar (días):", "Warn (days):"),
    ("Bloquear (días):", "Block (days):"),
    ("Fijar", "Set"),
    ("Usar los del perfil", "Use the profile's"),
    ("Nueva autoridad:", "New authority:"),
    ("Confiar", "Trust"),
    ("Emitir lista firmada por:", "Issue list signed by:"),
    ("Emitir lista…", "Issue list…"),
    (
        "Incluye todas las identidades revocadas como compromised o retired que conoce esta instalación",
        "Includes every identity revoked as compromised or retired that this installation knows",
    ),
    ("Acerca de", "About"),
    ("Formato de contenedor", "Container format"),
    ("CRP 1.0 (también lee 0.1 y 0.2)", "CRP 1.0 (also reads 0.1 and 0.2)"),
    ("declarada", "declared"),
    ("no declarada", "not declared"),
    ("Especificación", "Specification"),
    (
        "No es un producto homologado ni certificado. Úsalo solo en equipos de confianza: un equipo comprometido puede capturar la credencial y el contenido en claro. Licencia de uso reservado (archivo LICENSE).",
        "This is not an approved or certified product. Use it only on trusted computers: a compromised computer can capture the credential and the plaintext. Restricted-use licence (LICENSE file).",
    ),
    // ------------------------------------------------------- destinatarios
    (
        "Selecciona al menos un destinatario.",
        "Select at least one recipient.",
    ),
    (
        "«{}» está revocada y no puede recibir contenedores.",
        "“{}” is revoked and cannot receive containers.",
    ),
    (
        "No te incluyes como destinatario: no podrás abrir este contenedor tú mismo.",
        "You are not including yourself as a recipient: you will not be able to open this container yourself.",
    ),
    (
        "Hay varias identidades llamadas «{}»: comprueba las huellas.",
        "There are several identities called “{}”: check the fingerprints.",
    ),
    // ------------------------------------------------------- errores
    ("Credencial incorrecta.", "Wrong credential."),
    (
        "Acceso bloqueado temporalmente por intentos fallidos. Espera {} s.",
        "Access temporarily locked after failed attempts. Wait {} s.",
    ),
    (
        "Sesión bloqueada. Vuelve a autenticarte.",
        "Session locked. Sign in again.",
    ),
    (
        "Ninguna identidad propia activa puede abrir este contenedor.",
        "None of your active own identities can open this container.",
    ),
    (
        "No se ha podido verificar la integridad del contenedor: está alterado, truncado o dañado.",
        "The container's integrity could not be verified: it is tampered with, truncated or damaged.",
    ),
    (
        "La versión del contenedor (CRP {}.{}) no es compatible.",
        "The container version (CRP {}.{}) is not supported.",
    ),
    (
        "El contenedor usa un algoritmo que esta versión no admite.",
        "The container uses an algorithm that this version does not support.",
    ),
    ("Autoría no garantizada: {}.", "Authorship not guaranteed: {}."),
    (
        "Operación no autorizada: la cuenta «{}» ({}) no puede {}.",
        "Operation not authorized: the account “{}” ({}) cannot {}.",
    ),
    (
        "La información de revocación está obsoleta: {}.",
        "The revocation information is outdated: {}.",
    ),
    ("La identidad {} está revocada.", "The identity {} is revoked."),
    (
        "Operación cancelada: no se ha guardado nada.",
        "Operation cancelled: nothing has been saved.",
    ),
    (
        "El archivo de destino ya existe. Marca «Sobrescribir» o elige otro nombre.",
        "The destination file already exists. Tick “Overwrite” or choose another name.",
    ),
    (
        "{} El archivo original no se ha modificado y no se ha escrito ningún contenedor.",
        "{} The original file has not been modified and no container has been written.",
    ),
    (
        "{} No se ha escrito ningún archivo en claro.",
        "{} No plaintext file has been written.",
    ),
    // ------------------------------------------------------- trabajador
    (
        "Copia válida: perfil {}, {} cuentas, {} identidades ({} activas), {} contactos; todas las claves se pueden desellar.",
        "Valid backup: profile {}, {} accounts, {} identities ({} active), {} contacts; all keys can be unsealed.",
    ),
    (
        "Identidad «{}» sustituida por «{}» ({}). Envía a tus contactos {} y {}.",
        "Identity “{}” replaced by “{}” ({}). Send {} and {} to your contacts.",
    ),
    (
        "Certificado de revocación guardado en {}. La identidad sigue activa; guarda el archivo fuera de este equipo.",
        "Revocation certificate saved to {}. The identity is still active; keep the file away from this computer.",
    ),
    ("Identidad «{}» creada. Huella: {}", "Identity “{}” created. Fingerprint: {}"),
    (
        "Contacto «{}» importado. Huella: {} — compruébala con su titular por un canal independiente antes de cifrarle datos.",
        "Contact “{}” imported. Fingerprint: {} — check it with its holder over an independent channel before encrypting data to it.",
    ),
    ("Revocación aplicada: «{}» ({}) → {}", "Revocation applied: “{}” ({}) → {}"),
    ("Documento público guardado en {}", "Public document saved to {}"),
    (
        "Identidad revocada. Distribuye {} a tus contactos para que la apliquen.",
        "Identity revoked. Distribute {} to your contacts so that they apply it.",
    ),
    ("Contacto «{}» eliminado.", "Contact “{}” deleted."),
    (
        "Contacto «{}» revocado ({}). Emite una lista de revocación para que otras instalaciones lo apliquen.",
        "Contact “{}” revoked ({}). Issue a revocation list so that other installations apply it.",
    ),
    ("Cuenta «{}» creada ({}).", "Account “{}” created ({})."),
    ("Cuenta «{}» eliminada.", "Account “{}” deleted."),
    ("Cuenta «{}» desbloqueada.", "Account “{}” unlocked."),
    (
        "«{}» es ahora autoridad de revocación. Aplica sus listas con «Aplicar lista…».",
        "“{}” is now a revocation authority. Apply its lists with “Apply list…”.",
    ),
    (
        "{} ya no es autoridad de revocación.",
        "{} is no longer a revocation authority.",
    ),
    (
        "Política de revocación actualizada.",
        "Revocation policy updated.",
    ),
    (
        "Lista de revocación guardada en {}. Distribúyela a las instalaciones que confían en esta autoridad.",
        "Revocation list saved to {}. Distribute it to the installations that trust this authority.",
    ),
    ("Lista n.º {} de «{}» aplicada. {}", "List no. {} from “{}” applied. {}"),
    (
        "Ninguna identidad conocida cambia de estado.",
        "No known identity changes state.",
    ),
    ("Revocadas: {}.", "Revoked: {}."),
    (
        "Contenedor copiado a {}. Su contenido no se ha modificado.",
        "Container copied to {}. Its content has not been modified.",
    ),
    (
        "Copia de seguridad guardada en {}. Las claves siguen protegidas por tu credencial.",
        "Backup saved to {}. The keys remain protected by your credential.",
    ),
    ("Creando el almacén de claves…", "Creating the keystore…"),
    (
        "Restaurando la copia de seguridad…",
        "Restoring the backup…",
    ),
    ("Comprobando la credencial…", "Checking the credential…"),
    ("Creando la identidad…", "Creating the identity…"),
    ("Importando el contacto…", "Importing the contact…"),
    ("Aplicando la revocación…", "Applying the revocation…"),
    ("Exportando la identidad…", "Exporting the identity…"),
    ("Revocando la identidad…", "Revoking the identity…"),
    ("Eliminando el contacto…", "Deleting the contact…"),
    ("Revocando el contacto…", "Revoking the contact…"),
    ("Creando la cuenta…", "Creating the account…"),
    ("Eliminando la cuenta…", "Deleting the account…"),
    ("Desbloqueando la cuenta…", "Unlocking the account…"),
    (
        "Cambiando las autoridades de revocación…",
        "Changing the revocation authorities…",
    ),
    (
        "Cambiando la política de revocación…",
        "Changing the revocation policy…",
    ),
    (
        "Emitiendo la lista de revocación…",
        "Issuing the revocation list…",
    ),
    (
        "Aplicando la lista de revocación…",
        "Applying the revocation list…",
    ),
    ("Diagnosticando…", "Diagnosing…"),
    ("Cifrando…", "Encrypting…"),
    ("Cifrando los archivos…", "Encrypting the files…"),
    ("Verificando y descifrando…", "Verifying and decrypting…"),
    ("Leyendo metadatos…", "Reading metadata…"),
    ("Copiando el contenedor…", "Copying the container…"),
    (
        "Guardando la copia de seguridad…",
        "Saving the backup…",
    ),
    ("Cambiando la credencial…", "Changing the credential…"),
    ("Cambiando el archivo de clave…", "Changing the key file…"),
    ("Rotando la identidad…", "Rotating the identity…"),
    (
        "Emitiendo el certificado de revocación…",
        "Issuing the revocation certificate…",
    ),
    (
        "Comprobando la copia de seguridad…",
        "Checking the backup…",
    ),
    // ------------------------------------------------------- valores del núcleo
    ("usuario", "user"),
    ("administrador", "administrator"),
    ("operador", "operator"),
    ("comprometida", "compromised"),
    ("sustituida", "superseded"),
    ("dada de baja", "retired"),
    ("sustituida (solo descifrado)", "superseded (decryption only)"),
    ("revocada ({})", "revoked ({})"),
    (
        "sin firma: no se puede saber quién lo creó",
        "unsigned: there is no way to know who created it",
    ),
    ("firmado por {} ({}){}", "signed by {} ({}){}"),
    (", identidad propia", ", own identity"),
    (
        "firmado por {} ({}), pero esa identidad está {}: la firma no garantiza la autoría",
        "signed by {} ({}), but that identity is {}: the signature does not guarantee authorship",
    ),
    (
        "firma válida de una identidad desconocida ({}): importa y verifica su documento para saber quién es",
        "valid signature from an unknown identity ({}): import and verify its document to know who it is",
    ),
    // Operaciones (`Operation::describe`, «la cuenta X no puede …»).
    ("cifrar", "encrypt"),
    ("descifrar", "decrypt"),
    ("verificar contenedores", "verify containers"),
    ("aprovisionar identidades", "provision identities"),
    ("revocar identidades", "revoke identities"),
    ("rotar identidades", "rotate identities"),
    (
        "emitir certificados de revocación",
        "issue revocation certificates",
    ),
    ("importar contactos", "import contacts"),
    ("eliminar contactos", "delete contacts"),
    ("revocar contactos", "revoke contacts"),
    (
        "cambiar la política de revocación",
        "change the revocation policy",
    ),
    ("emitir listas de revocación", "issue revocation lists"),
    ("hacer copias de seguridad", "make backups"),
    ("gestionar cuentas", "manage accounts"),
    ("cambiar su credencial", "change their credential"),
    ("ejecutar el diagnóstico", "run diagnostics"),
    ("iniciar sesión", "sign in"),
    // Errores del núcleo (`crypton-types/src/error.rs`).
    (
        "autenticación fallida: credencial incorrecta",
        "authentication failed: wrong credential",
    ),
    (
        "acceso bloqueado temporalmente por intentos fallidos; vuelve a intentarlo en {} s",
        "access temporarily locked after failed attempts; try again in {} s",
    ),
    (
        "la sesión está bloqueada; vuelve a autenticarte",
        "the session is locked; sign in again",
    ),
    (
        "ninguna identidad local activa puede abrir este contenedor",
        "no active local identity can open this container",
    ),
    (
        "fallo de integridad o autenticidad: el contenedor está alterado, truncado o corrupto",
        "integrity or authenticity failure: the container is tampered with, truncated or corrupt",
    ),
    ("autoría no garantizada: {}", "authorship not guaranteed: {}"),
    ("la cuenta «{}» ({}) no puede {}", "the account “{}” ({}) cannot {}"),
    ("lista de revocación obsoleta: {}", "outdated revocation list: {}"),
    ("software no íntegro: {}", "software not intact: {}"),
    ("paquete rechazado: {}", "package rejected: {}"),
    (
        "versión de formato CRP no soportada: {}.{}",
        "unsupported CRP format version: {}.{}",
    ),
    (
        "el contenedor usa una función que esta versión no conoce (extensión 0x{}); actualiza CRYPTON",
        "the container uses a feature this version does not know (extension 0x{}); update CRYPTON",
    ),
    (
        "suite criptográfica no soportada: 0x{}",
        "unsupported cryptographic suite: 0x{}",
    ),
    ("contenedor malformado: {}", "malformed container: {}"),
    ("operación fuera de política: {}", "operation outside policy: {}"),
    ("la identidad {} está revocada", "the identity {} is revoked"),
    ("identidad no encontrada: {}", "identity not found: {}"),
    (
        "la referencia «{}» coincide con varias identidades; usa una huella más larga",
        "the reference “{}” matches several identities; use a longer fingerprint",
    ),
    (
        "documento de identidad o de revocación no válido: {}",
        "invalid identity or revocation document: {}",
    ),
    (
        "ya existe un almacén de claves en {}",
        "a keystore already exists in {}",
    ),
    (
        "no hay almacén de claves en {}; ejecuta `crypton init`",
        "there is no keystore in {}; run `crypton init`",
    ),
    (
        "datos persistentes dañados o no válidos: {}",
        "persistent data damaged or invalid: {}",
    ),
    (
        "el archivo de destino ya existe: {} (usa --force para sobrescribir)",
        "the destination file already exists: {} (use --force to overwrite)",
    ),
    (
        "operación cancelada; no se ha guardado nada",
        "operation cancelled; nothing has been saved",
    ),
    ("error criptográfico interno: {}", "internal cryptographic error: {}"),
    ("error de entrada/salida: {}", "input/output error: {}"),
    // Detalles de los errores de formato y de política del núcleo.
    ("cabecera truncada", "truncated header"),
    (
        "flags reservados distintos de cero",
        "reserved flags other than zero",
    ),
    (
        "la versión no corresponde a los flags",
        "the version does not match the flags",
    ),
    (
        "longitud de cabecera fuera de política",
        "header length outside policy",
    ),
    ("longitud de cabecera inconsistente", "inconsistent header length"),
    ("tamaño de bloque fuera de política", "block size outside policy"),
    ("archivo de clave dañado", "damaged key file"),
    ("el contacto {} ya está importado", "the contact {} is already imported"),
    (
        "el nombre de cuenta debe tener entre 1 y {} caracteres: letras y cifras ASCII, «.», «_» o «-»",
        "the account name must have between 1 and {} characters: ASCII letters and digits, “.”, “_” or “-”",
    ),
    (
        "el nombre de identidad debe tener entre 1 y {} caracteres, sin espacios en los extremos ni caracteres de control",
        "the identity name must have between 1 and {} characters, without leading or trailing spaces or control characters",
    ),
    (
        "el perfil {} no está disponible en esta versión",
        "the profile {} is not available in this version",
    ),
    (
        "es una autoridad de revocación: quítala antes de las autoridades",
        "it is a revocation authority: remove it from the authorities first",
    ),
    (
        "es una identidad propia: usa la revocación",
        "it is an own identity: use revocation",
    ),
    (
        "es una identidad propia: usa su revocación firmada",
        "it is an own identity: use its signed revocation",
    ),
    (
        "esa identidad ya es una identidad local",
        "that identity is already a local identity",
    ),
    (
        "falta el archivo de clave de la cuenta",
        "the account's key file is missing",
    ),
    (
        "hace falta la KEK del almacén para crear esta cuenta",
        "the keystore KEK is needed to create this account",
    ),
    (
        "hay varias cuentas ({}): indica con cuál entras",
        "there are several accounts ({}): say which one you sign in with",
    ),
    ("indica al menos un destinatario", "give at least one recipient"),
    (
        "los plazos de la lista de revocación deben ser mayores que cero",
        "the revocation list limits must be greater than zero",
    ),
    (
        "el plazo de bloqueo no puede ser menor que el de aviso",
        "the blocking limit cannot be shorter than the warning limit",
    ),
    (
        "la copia tiene varias cuentas: indica con cuál abrirla",
        "the backup has several accounts: say which one to open it with",
    ),
    (
        "la credencial debe tener al menos {} caracteres",
        "the credential must have at least {} characters",
    ),
    (
        "la credencial nueva debe ser distinta de la actual",
        "the new credential must be different from the current one",
    ),
    (
        "la cuenta «{}» exige su archivo de clave (segundo factor)",
        "the account “{}” requires its key file (second factor)",
    ),
    (
        "no es un archivo de clave de CRYPTON",
        "it is not a CRYPTON key file",
    ),
    ("no existe la cuenta «{}»", "the account “{}” does not exist"),
    (
        "no se puede eliminar el último administrador",
        "the last administrator cannot be deleted",
    ),
    (
        "no se puede leer el archivo de clave {}: {}",
        "the key file {} cannot be read: {}",
    ),
    (
        "solo se emiten certificados de identidades propias",
        "certificates are only issued for own identities",
    ),
    (
        "solo se puede firmar con una identidad propia",
        "you can only sign with an own identity",
    ),
    (
        "solo se pueden revocar identidades propias; para un contacto, importa su registro de revocación",
        "only own identities can be revoked; for a contact, import its revocation record",
    ),
    (
        "solo se pueden rotar identidades propias",
        "only own identities can be rotated",
    ),
    (
        "solo una identidad propia puede emitir listas",
        "only an own identity can issue lists",
    ),
    (
        "un administrador solo revoca contactos como compromised o retired",
        "an administrator only revokes contacts as compromised or retired",
    ),
    (
        "un certificado anticipado no puede ser de sustitución: usa la rotación",
        "an advance certificate cannot be a replacement: use rotation",
    ),
    ("ya existe la cuenta «{}»", "the account “{}” already exists"),
    (
        "ya existe una identidad propia activa llamada «{}»",
        "an active own identity called “{}” already exists",
    ),
    ("{} no es autoridad", "{} is not an authority"),
    (
        "{} no es una autoridad de revocación de esta instalación",
        "{} is not a revocation authority of this installation",
    ),
    ("{} ya es autoridad de revocación", "{} is already a revocation authority"),
    // Avisos de revocación y hallazgos del diagnóstico.
    (
        "no se ha aplicado ninguna lista de revocación de las autoridades configuradas: un contacto revocado podría no constar como tal",
        "no revocation list from the configured authorities has been applied: a revoked contact might not appear as such",
    ),
    (
        "la última lista de revocación tiene {} días (límite para cifrar a contactos: {}): un contacto revocado después podría no constar como tal; aplica una lista reciente",
        "the latest revocation list is {} days old (limit for encrypting to contacts: {}): a contact revoked since then might not appear as such; apply a recent list",
    ),
    (
        "la cuenta «{}» está bloqueada por {} intentos fallidos",
        "the account “{}” is locked after {} failed attempts",
    ),
    (
        "la autoridad {} ya no es una identidad conocida",
        "the authority {} is no longer a known identity",
    ),
    (
        "la autoridad «{}» está revocada: sus listas ya no se aceptan",
        "the authority “{}” is revoked: its lists are no longer accepted",
    ),
    (
        "no hay ninguna identidad propia activa",
        "there is no active own identity",
    ),
    (
        "{} archivos temporales de una operación interrumpida en el directorio de datos",
        "{} temporary files from an interrupted operation in the data folder",
    ),
];
