# Cifrar un archivo
claves: nómina, factura, contrato, privado, confidencial, nadie más, sin que lo vean, esconder, cifrar, proteger, pdf, documento, foto, solo lo lea, enviar un archivo, mandar un archivo, encriptar, poner contraseña a un archivo
frases: cifrar | archivo | quiero mandar un documento sin que lo vea nadie más | pasarle el dni a alguien | proteger un pdf | ponerle contraseña a un word | mandar algo privado
1. Abre **Cifrar** y pulsa *Seleccionar archivos…* (o arrastra el archivo a la ventana).
2. Elige los destinatarios: solo ellos podrán abrirlo. **Márcate también tú** si quieres poder abrirlo después.
3. Revisa los datos y pulsa *Autorizar y cifrar*.
El resultado es un archivo nuevo terminado en `.crp`, junto al original. Ese es el que se envía.

# El original después de cifrar
claves: sigue estando, el de antes, el archivo de antes, original, borrar, se borra, desaparece, queda sin cifrar
frases: sigue estando el de antes | se elimina el archivo normal | tengo dos archivos ahora
Al cifrar, CRYPTON crea un archivo `.crp` nuevo y **no borra el original**, que sigue en su sitio sin cifrar.
Si no lo quieres ahí, pulsa *Borrar los originales…* al terminar de cifrar. CRYPTON comprueba antes que puedes abrir el `.crp` y que contiene lo mismo; si algo no coincide, no lo borra. Solo aparece si te incluiste como destinatario. No pasa por la papelera, y aun así a veces un archivo borrado se puede recuperar del disco.

# Cifrar varios archivos o una carpeta
claves: carpeta, varios, fotos, muchos, lote, entera
frases: tengo muchos documentos | uno por uno | todas las fotos a la vez | un montón de archivos
Sí. En **Cifrar** puedes elegir varios archivos o una carpeta entera. Cada archivo se cifra en su propio `.crp`, junto al original. Si uno falla, el proceso se detiene ahí y los anteriores quedan bien cifrados.

# Abrir o descifrar un archivo .crp
claves: abrir, descifrar, leer un archivo, ver un archivo, contenedor, desencriptar, crp, recibido, me han mandado, me han enviado
frases: descifrar | abrir | crp | con qué se abre esto | me ha llegado un archivo raro | cómo leo lo que me han enviado | descifro un archivo
1. Abre **Descifrar** y pulsa *Seleccionar contenedores…*, o arrastra el `.crp` a la ventana. Si instalaste CRYPTON, también vale el doble clic.
2. Pulsa *Verificar autenticidad*.
3. Elige dónde guardarlo y pulsa *Autorizar y descifrar*.
Solo funciona si el archivo se cifró para ti. Si es un mensaje, se abre en **Mensajes** › *Abrir archivo recibido…*.

# Leer un texto sin guardarlo
claves: sin guardar, sin dejar rastro, solo leer, solo ver, sin descargar, texto, nota
frases: leer sin guardar | ver el texto sin crear un archivo | que no quede copia en el ordenador
1. En **Descifrar**, elige el `.crp` y pulsa *Verificar autenticidad*.
2. Pulsa *Leer sin guardar*.
Sirve para textos de hasta 256 KiB, como una nota o un `.txt`; no para PDF, Word ni fotos. No se guarda en el disco, no se puede copiar y desaparece al cerrarlo, al cambiar de sección o al bloquearse la sesión.
ver: Cifrar una nota | El archivo descifrado

# Cifrar una nota
claves: nota, notas, apuntar, bloc, apuntes
frases: una nota secreta | apuntar algo secreto | escribir un texto y cifrarlo | guardar una nota privada
1. En **Cifrar**, pulsa *Escribir una nota…* y escribe.
2. Elige los destinatarios. Si es para ti, márcate tú.
3. Pulsa *Elegir dónde guardarla…* y después *Autorizar y cifrar*.
El texto no se guarda en el disco antes de cifrarlo. Si la sesión se bloquea antes, se pierde.
ver: Leer un texto sin guardarlo | Cifrar solo para mí

# Un .crp que no es para mí
claves: no es para mí, no puedo abrir, identidad no autorizada, ajeno, de otra persona, romper
frases: ninguna identidad local activa puede abrir este contenedor | identidad no autorizada | abrir el archivo de otro
No se puede abrir. Un `.crp` solo lo abren los destinatarios elegidos al cifrarlo, y no hay ninguna llave maestra. Si debería ser para ti, pide a quien lo envió que lo cifre otra vez eligiéndote como destinatario, con tu identidad actual.

# He olvidado la contraseña (credencial)
claves: se me fue de la cabeza, no consigo entrar, no puedo entrar, clave de entrar, olvidado, olvidar, no me acuerdo, no recuerdo, he perdido la contraseña, perdido, recuperar, contraseña, credencial, clave, restablecer
frases: contraseña | credencial | la contraseña | no sé qué puse para entrar | no me acuerdo de la clave | se me ha olvidado | recuperar mi cuenta
**CRYPTON no tiene forma de recuperar una contraseña olvidada.** Es a propósito: no existe ninguna clave de recuperación. Solo hay dos salidas:
- entrar con **otra cuenta de administrador** del mismo almacén, si la creaste;
- restaurar una **copia de seguridad cuya contraseña sí recuerdes**.
Si no tienes ninguna, hay que crear un almacén y una identidad nuevos y pedir que te reenvíen los archivos.

# Alguien ha visto mi contraseña
claves: saben mi contraseña, sabe mi clave, compañero, visto, cambiar la contraseña, contraseña nueva, modificar, contraseña, cambiar credencial, sabe mi contraseña, espiado
frases: mi ex conoce mi contraseña | me han pillado la clave | quiero cambiar la contraseña | poner otra contraseña
1. Ve a **Configuración**, escribe la actual y la nueva, y pulsa *Cambiar credencial*.
2. Haz una copia de seguridad nueva. **Las copias antiguas siguen abriéndose con la contraseña antigua**: destrúyelas.
3. Si la cambiaste antes de la versión 1.5.0, cámbiala otra vez: aquel cambio protegía menos.
Si además pudieron copiar tus datos, renueva o revoca tu identidad en **Identidades**.

# Elegir una buena contraseña
claves: buena contraseña, segura, fuerte, larga, frase
frases: qué contraseña pongo | es segura mi contraseña | cuántas letras tiene que tener
Usa una frase larga de palabras sin relación entre sí; el mínimo son 8 caracteres. En **Configuración**, *Sugerir una frase* propone una y el medidor te orienta. **No la escribas nunca en este asistente** ni en ningún otro programa que no sea CRYPTON.

# Archivo de clave (segunda protección)
claves: segundo factor, perder el archivo de clave, he perdido el archivo de clave, segunda protección, además, archivo de clave, doble, extra
frases: doble factor | algo más para entrar | he perdido el archivo de clave | proteger más mi cuenta
Es un archivo que hace falta además de la contraseña. Se crea en **Configuración** › *Archivo de clave (segundo factor)* › *Crear archivo de clave…*. Guárdalo en otro dispositivo, nunca en el mismo USB que CRYPTON, y haz una copia: **si lo pierdes, la cuenta no se abre**.

# Hacer una copia de seguridad
claves: copias, cada cuánto, dónde guardar la copia, copia, backup, respaldo, seguridad, guardar copia
frases: copia | copias | hay que respaldar algo | guardar mis claves | no quiero perder nada | cada cuánto hago copias
1. Entra como administrador y ve a **Configuración** › *Copias de seguridad*.
2. Pulsa *Guardar copia…* y guárdala en otro dispositivo.
3. Compruébala con *Comprobar copia…*.
No la guardes junto a la contraseña. Haz una nueva cuando cambies identidades, contactos o contraseña. Las conversaciones de Mensajes no entran en la copia. CRYPTON no sube nada a internet: las copias se hacen a mano.

# Restaurar una copia de seguridad
claves: pasar todo, estropeado, disco, migrar, restaurar, recuperar copia, se ha roto, avería, disco duro, formatear, ordenador nuevo, roto, otro equipo, cambio de ordenador
frases: voy a cambiar de pc | se me ha roto el ordenador | tengo un equipo nuevo | recuperar mis datos con la copia
Abre CRYPTON en el equipo nuevo, elige *Restaurar una copia*, selecciona el archivo y escribe la contraseña que tenía la cuenta cuando hiciste la copia. *Comprobar sin restaurar* la prueba sin escribir nada.

# Añadir un contacto
claves: añadir, amigo, contacto, importar, persona, agregar
frases: contacto | contactos | meter a un amigo | agregar a alguien | me ha dado un archivo cid | cómo paso mi identidad
1. Pide a esa persona su archivo de identidad, que termina en `.cid.json`. Lo saca de **Identidades** › *Exportar pública…*. No contiene secretos.
2. En **Identidades**, pulsa *Importar contacto…* y elígelo.
3. Pulsa *Huella…* y comprobad las 16 palabras por teléfono o en persona.
Ya puedes elegirlo como destinatario.

# La otra persona necesita CRYPTON
claves: mi contacto, tener, instalado, la otra persona, los dos, también
frases: mi madre no tiene crypton | puede abrirlo sin el programa | mandar a alguien que no lo tiene | uno con contraseña
Sí. Para abrir lo que le envíes necesita CRYPTON y su propia identidad. Antes de cifrarle nada, tiene que darte su archivo de identidad (`.cid.json`).

# La huella: las 16 palabras
claves: de verdad, es él, es ella, se hace pasar, suplantar, falso, huella, decir mi huella, dar mi huella, 16 palabras, dieciséis, palabras, comprobar, verificar contacto, qr
frases: huella | tengo que decirle a alguien mi huella | comparar unas palabras por teléfono | cómo sé que es de verdad | se hace pasar por mi contacto | contacto sin comprobar
Sirven para comprobar que la identidad que has recibido es de verdad de esa persona y nadie la ha cambiado por el camino. Llámala, que te lea sus 16 palabras y compáralas en **Identidades** › *Huella…*. Si coinciden **todas**, pulsa *Marcar como comprobada*. Si alguna no coincide, no le cifres nada. No uses el mismo medio por el que te llegó el archivo.

# Crear tu identidad
claves: qué es una identidad, acabo de instalar, por dónde empiezo, nuevo, identidad, crear identidad, primera vez, empezar, primeros pasos
frases: identidad | empezar | es la primera vez | estoy perdido | por dónde empiezo | acabo de instalarlo | qué es una identidad
Una identidad es un par de claves con nombre: la pública se comparte y la privada no sale nunca del almacén. Se crea en **Identidades** › *Aprovisionar identidad propia*, escribiendo un nombre y pulsando *Crear*. La primera vez, **Inicio** › *Primeros pasos* te guía para crearla, hacer una copia y cifrar un archivo de prueba.

# Saber quién envió un archivo
claves: de verdad me lo ha mandado, comprobar quién, quién, firmado, sin firma, firmar, firma, autoría, remitente, autenticidad, enviado
frases: no sale el nombre de quien lo mandó | pone sin firma | quién me ha mandado esto
Míralo en *Autoría*, al verificar o descifrar:
- **firmado por…**: lo firmó ese contacto;
- **sin firma**: no se puede saber quién lo creó;
- **identidad desconocida**: la firma es válida, pero no tienes a esa persona como contacto.
La seguridad de que es quien dice depende de haber comprobado su huella.

# Enviar un mensaje
claves: mensaje, escribir, mensajes enviados, releer, mandar, secreto, conversación, hablar, chat
frases: mensaje | mensajes | tiene chat | escribir a alguien | hablar en secreto | releer lo que mandé | cerré el mensaje sin guardarlo | he perdido lo que estaba escribiendo
CRYPTON no envía nada por internet: crea archivos y tú los llevas por correo, USB o como quieras.
1. Intercambiad vuestras identidades y comprobad las huellas.
2. La otra persona pulsa **Mensajes** › *Crear tarjeta…* y te da ese archivo. Ábrelo con *Abrir archivo recibido…*.
3. Elige el contacto, escribe y pulsa *Cifrar y guardar archivo…*. Entrégale el `.crp`.
Lo que envías no se guarda: no podrás volver a leerlo.

# Leer, borrar o conservar un mensaje
claves: borrar mensaje, leído, cerrar, conservar, mostrar el texto
frases: borrar una conversación | quiero guardar un mensaje | ver el texto recibido
Ábrelo con **Mensajes** › *Abrir archivo recibido…* y pulsa *Mostrar el texto*. Después, *Cerrar y borrar* lo elimina y *Conservar* lo guarda sellado en tu almacén.

# No me deja enviar más mensajes
claves: agotado, acabado, acabaron, se terminaron, cuántos mensajes, tarjeta, límite, 8 mensajes, 90 días, no puedo enviar
frases: no quedan claves de un solo uso para este contacto | se acabaron los mensajes | pide una tarjeta nueva
Cada tarjeta permite 8 mensajes seguidos sin respuesta y dura 90 días. Se renueva cuando la otra persona te responde o te da una tarjeta nueva.

# Grupos
claves: varios amigos, a la vez, todos, tres, grupo, varias personas, miembros
frases: mandar lo mismo a varios | hablar con tres amigos | toda la peña | cuántas personas caben
En **Mensajes** hay grupos de hasta 16 personas, contándote. Se crea un archivo para cada miembro, y cada uno tiene que ser contacto tuyo y haberte dado una tarjeta. Comprueba qué archivo es para quién: el nombre no lo dice.

# Usar CRYPTON desde un USB
claves: usb, pendrive, exfat, fat32, formato, portátil, portable, trabajo, llevar, otro ordenador, memoria
frases: usb | pendrive | llevarlo en un pendrive | qué formato tiene que tener el usb | se instala o no
Sí. Copia la carpeta CRYPTON entera a un USB con formato **exFAT**, sin añadir ni quitar nada, y abre `bin\windows-x86_64\crypton-desktop.exe` (en Linux, `./crypton-desktop` desde `bin/linux-x86_64`). Tus datos se guardan en el USB. Úsalo solo en equipos de confianza en los que tengas permiso: Windows deja constancia de que se ejecutó un programa, y un equipo infectado puede ver lo que escribes.

# Me han robado o he perdido el USB o el equipo
claves: perdí el usb, he perdido el usb, me han quitado, robo del portátil, extraviado, robado, robo, perdido usb, ladrón, robaron
frases: se llevaron el ordenador | perdí la memoria en el metro | me lo han quitado
Sin tu contraseña (y el archivo de clave, si lo usas) no se puede abrir tu cuenta, aunque quien lo tenga puede probar contraseñas sin límite.
1. Restaura tu copia de seguridad en otro equipo.
2. Si pudieron ver tu contraseña o era corta, cámbiala y **revoca** tus identidades en **Identidades** › *Revocar…*.
3. Envía el archivo de revocación a tus contactos y crea una identidad nueva.

# El antivirus bloquea CRYPTON
claves: antivirus, cuarentena, avast, norton, kaspersky, amenaza, bloquea, no me deja abrir, no se abre, 360, defender, no tiene acceso
frases: antivirus | avast lo elimina | lo pone en cuarentena | dice que es un troyano | ha desaparecido el programa
Puede pasar porque es un programa poco conocido. **No desactives el antivirus ni excluyas el USB entero.**
1. Comprueba tu CRYPTON desde otra copia de confianza: **Guardian** › *Comprobar otra copia de CRYPTON*, o `crypton medium verify --root <carpeta>`.
2. Solo si está íntegro, añade `crypton-desktop.exe` y `crypton.exe` a la lista de confianza del antivirus.

# Windows avisa de «editor desconocido»
claves: editor desconocido, windows protegió, smartscreen, virus, aviso
frases: windows protegió su equipo | sale una pantalla azul al abrirlo | no reconoce el programa
Aparece porque los programas no llevan una firma de código reconocida por Windows. Ese aviso no dice que sea un virus, pero tampoco que no lo sea: antes de continuar, comprueba que tu copia es la original desde otro CRYPTON de confianza, en **Guardian** › *Comprobar otra copia de CRYPTON*.

# El software está alterado o hay que repararlo
claves: alterado, reparar, íntegro, código 8, dañado, biblioteca ajena
frases: el software de este medio no es íntegro | archivo ajeno junto a los programas | hay bibliotecas que no son de CRYPTON
**No escribas tu contraseña en un programa que avisa de que está alterado.** Compruébalo desde otra copia de confianza, en **Guardian** › *Comprobar otra copia de CRYPTON* o con `crypton medium verify --root <carpeta>`. Reparar no necesita tu contraseña y no toca tus datos. Si no sabes de dónde ha salido el cambio, descarga el paquete de nuevo en una carpeta nueva.

# Linux: permiso denegado o no se abre
claves: linux, permiso denegado, glibc, mint, chmod
frases: linux | no arranca en ubuntu | no se ejecuta en linux
- **Permiso denegado:** el USB está en FAT32 o se perdió el permiso al copiar. Usa exFAT o, si está en el disco, ejecuta `chmod +x crypton crypton-desktop`.
- **GLIBC not found:** tu Linux es demasiado antiguo; usa una versión más reciente.

# La captura de pantalla sale negra
claves: captura, negra, negro, pantallazo, grabar pantalla
frases: no puedo hacer pantallazo | se ve negro al compartir pantalla
Es a propósito. En Windows, CRYPTON no aparece en capturas, grabaciones ni pantallas compartidas. Si lo necesitas, desmarca *Ocultar CRYPTON en las capturas de pantalla* en **Configuración**. Los mensajes, las notas y los textos abiertos se ocultan siempre.

# El texto se oculta al cambiar de ventana
claves: oculto, tapado, en blanco, otra ventana, cambiar de ventana, detrás
frases: oculto mientras usas otra ventana | desaparece el mensaje al pinchar en otro programa | copiar a mano mirando el texto
Es a propósito, para que no lo lea quien mire tu pantalla. Los mensajes, las notas, los textos abiertos y la frase sugerida se ocultan mientras usas otro programa y vuelven al regresar a CRYPTON: no se pierde nada. Si necesitas tenerlos a la vista, desmarca *Ocultar mensajes, notas y textos abiertos al usar otra ventana* en **Configuración**. No protege de un programa malicioso.

# Lo que copio desaparece del portapapeles
claves: portapapeles, pegar, copiar y pegar, ctrl v, win v, historial del portapapeles, 30 segundos
frases: no me deja pegar | no se pega nada | se ha borrado lo que copié | no sale en el historial del portapapeles
En Windows, lo que copias desde CRYPTON se quita del portapapeles a los 30 segundos, y también al bloquear la sesión o cerrar la aplicación. No entra en el historial (Win+V) ni en la nube. Si lo necesitabas, cópialo otra vez. Si mientras tanto copias otra cosa, CRYPTON no la toca. Mientras está ahí, otro programa puede leerlo.

# Bloqueo automático de la sesión
claves: me echa, me saca, sesión abierta, más rato, sesión, bloqueo, vuelve a pedir la contraseña, pide otra vez, entrar de nuevo, bloquear, inactividad, tiempo, minutos, se cierra sola
frases: me echa del programa | se cierra la sesión sola | me pide entrar otra vez | que no se bloquee | la sesión se bloquea en
La sesión se bloquea sola tras 5 minutos sin actividad. En **Configuración** › *Bloquear sin actividad tras* puedes elegir 1, 2, 5, 10 o 15 minutos; no se puede quitar. CRYPTON avisa 30 segundos antes: para seguir, mueve el ratón o pulsa una tecla. También se bloquea al retirar el USB y, en Windows, al bloquear o suspender el equipo. Para bloquearla al momento, pulsa **Ctrl+L**. Si has dejado archivos descifrados en el disco, la pantalla de acceso dice cuántos.

# Se cortó la luz mientras descifraba
claves: de golpe, en mitad, a medias, se colgó, se apagó, luz, apagón, apagado, cortado, interrumpido, resto, tmp, se cerró
frases: se quedó sin batería | se cerró de golpe | archivo crypton tmp | restos de operaciones interrumpidas
Puede haber quedado un resto **sin cifrar** en la carpeta donde ibas a guardar el archivo (`.crypton-….tmp`). Vuelve a descifrar en **esa misma carpeta**: CRYPTON avisa y ofrece *Borrar los restos*.

# Cuentas: administrador, usuario y operador
claves: administrador, crear cuenta, marido, familia, otra persona en mi equipo, usuario, operador, rol, cuentas, diferencia, varias personas mismo ordenador
frases: cuenta | cuentas | crear otra cuenta | que lo use mi familia | qué puede hacer cada uno
- **Usuario:** cifra, descifra, verifica y cambia su contraseña.
- **Administrador:** además gestiona identidades, contactos, copias y cuentas.
- **Operador:** solo diagnostica; no tiene acceso a ninguna clave.
Conviene tener dos cuentas de administrador. Se crean en **Configuración** › *Cuentas y roles*.

# Protección post-cuántica
claves: cuántica, postcuántica, post-cuántica, cuántico, futuro
frases: ordenadores cuánticos | sin clave post-cuántica
Es una protección extra por si dentro de años un ordenador cuántico pudiera abrir lo que hoy se copie. Es **experimental** y solo compensa para algo que deba seguir secreto mucho tiempo. Se marca al cifrar, y todos los destinatarios necesitan una identidad reciente.

# Desinstalar CRYPTON
claves: lo quito, quitarlo del ordenador, eliminar el programa, pierdo mis cosas, desinstalar, desinstalado, quitar programa, perder claves
frases: quitar el programa | pierdo mis cosas si lo borro
Desinstalar **no borra** tus claves: siguen en `%APPDATA%\CRYPTON`. Al instalarlo otra vez, entras con la misma contraseña.

# Funciona sin internet
claves: se suben, servidor, subir, mandar a internet, internet, conexión, red, nube, online, sincronizar, wifi
frases: no tengo cobertura | se suben mis archivos a algún sitio | hace falta wifi | manda datos a alguien
CRYPTON funciona sin conexión. No se conecta a internet, no sube nada a la nube y no sincroniza equipos.

# Sistemas compatibles
claves: versión, ipad, teléfono, chromebook, windows, linux, mac, iphone, android, móvil, app, descargar, compatible, tablet
frases: va en mac | funciona en un samsung | tengo un ipad | hay app para el móvil
CRYPTON es para ordenadores con **Windows** o **Linux**. No hay versión para iPhone, Android ni Mac.

# ¿Es seguro? ¿Puedo usarlo con datos reales?
claves: fiar, fiarme, garantía, seguro, seguridad, fiable, me puedo fiar, legal, hackear, imposible, romper, datos reales, clientes, médicos, empresa, auditado, confiar, información real
frases: lo ha revisado algún experto | me puedo fiar | se puede romper | sirve para mi empresa
**No lo uses todavía con información real o delicada.** CRYPTON no ha pasado una auditoría externa ni está certificado, y ningún programa es imposible de romper. Tampoco protege si el ordenador está infectado. Úsalo para probar y aprender.

# Renovar o revocar una identidad
claves: renovar, revocar, rotar, caducar, identidad nueva, anular
frases: anular mi identidad | me han robado las claves | caduca la identidad
- *Renovar…* cambia tu identidad por una nueva, avalada por la anterior. Envía a tus contactos el archivo del cambio; lo que recibiste antes se sigue abriendo.
- *Revocar…* la anula para siempre. Úsalo si te han robado las claves: esa identidad ya no abrirá ni lo antiguo.
- *Me robaron la clave…* aparece en una identidad ya renovada. Crea un aviso para que tus contactos dejen de fiarse de la antigua.
Las dos están en **Identidades**.

# Qué es CRYPTON y para qué sirve
claves: qué es, para qué sirve, cómo funciona, explicación
frases: qué hace este programa | no entiendo para qué es | por qué usarlo
CRYPTON cifra archivos y mensajes para que solo puedan abrirlos las personas que tú elijas. Funciona en tu ordenador o desde un USB, sin conexión y sin cuentas en internet. Es un proyecto personal de aprendizaje **sin auditar**: no lo uses todavía con información real.
ver: Crear tu identidad | Cifrar un archivo | Palabras que usa CRYPTON

# Palabras que usa CRYPTON
claves: significa, significado, palabra, diccionario, qué es un contenedor, almacén, tarjeta, credencial, glosario
frases: qué es un contenedor | qué es el almacén | qué quiere decir credencial | qué es una tarjeta | no entiendo esa palabra
- **Credencial:** la contraseña de tu cuenta.
- **Almacén:** donde CRYPTON guarda tus claves, protegidas con la credencial.
- **Identidad:** tus claves con un nombre. Una parte se comparte y la otra no.
- **Contenedor:** un archivo cifrado, terminado en `.crp`.
- **Huella:** 16 palabras que distinguen una identidad de otra.
- **Tarjeta:** el archivo que permite a alguien escribirte mensajes.
- **Revocar:** anular una identidad para siempre.
- **Medio:** el USB o la carpeta desde donde se usa CRYPTON.

# Cifrar solo para mí
claves: solo para mí, para mí mismo, yo solo, sin enviar, uso propio, guardar cifrado
frases: quiero proteger mis cosas | cifrar sin mandar a nadie | guardar mis archivos cifrados | esconder archivos en mi ordenador | fotos comprometidas | que no lo encuentren en mi ordenador
En **Cifrar**, elige como destinatario solo tu propia identidad. Nadie más podrá abrirlo. Recuerda:
- el original sin cifrar sigue en su sitio hasta que lo borres;
- sin tu contraseña y sin copia de seguridad, **tú tampoco podrás abrirlo**.
ver: El original después de cifrar | Hacer una copia de seguridad

# Enviar el .crp por correo, WhatsApp o la nube
claves: whatsapp, correo, email, gmail, drive, dropbox, telegram, adjuntar al correo, enviar cifrado
frases: por dónde lo mando | se puede subir a drive | mandarlo por correo | pasar el archivo cifrado | pueden cotillear lo que mando | lo puede leer whatsapp | el correo ve lo que hay dentro
Sí. Puedes enviarlo por donde quieras: CRYPTON no lo envía, lo haces tú. Mándalo como **documento** y asegúrate de elegir el que termina en `.crp`, no el original. El servicio que uses verá el nombre, el tamaño y a quién se lo mandas, pero no el contenido.
ver: Qué se ve de un archivo cifrado | La otra persona necesita CRYPTON

# Qué se ve de un archivo cifrado
claves: se ve, nombre del archivo, cómo se llama, ocultar el nombre, tamaño, metadatos, ocultar destinatarios, cuántos destinatarios
frases: saben para quién es | se nota el nombre | que no se vea el nombre | qué puede ver un extraño | esconder a quién se lo mando
Quien tenga el `.crp` ve el **nombre del archivo**, su tamaño, si va firmado y cuántos destinatarios tiene. No ve el contenido ni para quién es. Si el nombre dice demasiado, marca *Ocultar el nombre del archivo* antes de cifrar: el `.crp` se llamará `documento-` y unas letras al azar. Se conserva la extensión, y quien lo reciba tampoco verá el nombre original. Para no mostrar el número de destinatarios, marca *Ocultar cuántos destinatarios hay*.

# Límites de tamaño y cantidad
claves: máximo, límite, tamaño, cuánto ocupa, grande, gigas, vídeo, pesa, cuántos destinatarios
frases: cabe una película | archivo muy grande | cuántas personas como mucho
- **Archivos:** la guía no fija un tamaño máximo. Necesitas sitio libre, porque el `.crp` es un archivo nuevo que ocupa casi lo mismo que el original.
- **Destinatarios:** hasta 64 por archivo.
- **Mensajes:** hasta 16 adjuntos y 32 MB en total.
- **Grupos de mensajes:** hasta 16 personas, contándote.

# Firmar lo que envío
claves: firmar, firmo, firma, identidad emisora, demostrar que soy yo
frases: que sepan que lo mando yo | poner mi firma | cómo activo la firma
Al cifrar, elige tu nombre en *Identidad emisora*. Quien pueda abrir el archivo verá que lo firmaste tú; los demás no ven quién firma. Para que se fíe de tu firma, tiene que haber comprobado antes tu huella. No sirve como firma legal ni ante terceros.
ver: Saber quién envió un archivo | La huella: las 16 palabras

# Comprobar un archivo sin abrirlo
claves: comprobar crp, verificar integridad, sin abrir, está bien, contenedores
frases: ver si el archivo ha llegado bien | verificar sin descifrar | saber si está entero
En **Contenedores**, pulsa *Abrir contenedor…* y después *Verificar integridad*. No escribe nada en el disco. Solo se puede comprobar entero si el archivo va dirigido a ti; si no, verás únicamente sus datos públicos.

# El archivo descifrado
claves: descifrado, dónde se guarda, queda abierto, sin cifrar, después de descifrar, dónde está
frases: dónde ha ido a parar | no encuentro lo que he descifrado | queda protegido después de abrirlo | borrar lo descifrado
Se guarda en la carpeta que elijas en *Guardar en*; si no la cambias, junto al `.crp`, con el mismo nombre sin `.crp`. **Queda sin cifrar**, como cualquier archivo normal. Bórralo cuando no te haga falta y conserva el `.crp`. Hasta que cierres CRYPTON, **Inicio** y **Descifrar** muestran *Archivos que has dejado sin cifrar*, con un botón para borrar cada uno, y al cerrar te avisa si queda alguno. Ten en cuenta que a veces un archivo borrado se puede recuperar del disco.

# Quitar el acceso a alguien
claves: quitar acceso, dejar de enviar, ya no quiero, retirar, echar, extrabajador, sacar
frases: que no pueda abrir más mis archivos | me he peleado con alguien | ya no trabaja conmigo | anular un archivo enviado | puede reenviarlo | mandé el archivo equivocado | me he equivocado de persona | deshacer un envío
**Lo que ya enviaste no se puede retirar:** quien era destinatario podrá seguir abriéndolo y también pasarle el contenido a otros. A partir de ahora, no lo marques como destinatario y sácalo de tus grupos. Un administrador puede eliminarlo de los contactos.
ver: Eliminar un contacto | Grupos

# Eliminar un contacto
claves: eliminar contacto, borrar contacto, quitar contacto
frases: borrar a una persona de la lista | tengo un contacto repetido
En **Identidades**, busca el contacto y pulsa *Eliminar*. Lo hace una cuenta de administrador. Eliminarlo no le impide abrir lo que ya le enviaste. Si crees que le han robado las claves, no basta con eliminarlo: usa *Revocar…*. Un contacto revocado no se puede volver a importar.

# Usar CRYPTON en varios equipos
claves: varios equipos, dos ordenadores, sobremesa y portátil, los dos, casa y trabajo, sincronizar
frases: tenerlo en dos sitios | usarlo en casa y en la oficina | compartir mi cuenta entre ordenadores
CRYPTON no sincroniza equipos. Lo más sencillo es llevarlo en un **USB**, con todos tus datos dentro. También puedes restaurar una copia de seguridad en el otro equipo, pero lo que cambies en uno no llega al otro. **No uses Mensajes con la misma identidad en dos equipos:** la conversación deja de funcionar.
ver: Usar CRYPTON desde un USB | Restaurar una copia de seguridad

# Adjuntar un archivo a un mensaje
claves: adjuntar, adjunto, foto en un mensaje, dentro de un mensaje, archivo en mensaje
frases: mandar una foto con el mensaje | guardar un adjunto
En **Mensajes**, al escribir, pulsa *Adjuntar…*. Caben hasta 16 archivos y 32 MB en total. Quien lo recibe puede guardarlo con *Guardar sin cifrar…*; esa copia queda sin protección. Para algo más grande, usa **Cifrar**.

# Un mensaje no se abre
claves: mensaje ya abierto, ya se había recibido, caducado, conversación cerrada, va dirigido a otra identidad, clave de este mensaje no existe
frases: ese mensaje ya se había abierto | no puedo abrir el mensaje | el mensaje ha caducado | me sale error al abrir un mensaje
- **Ya se había abierto:** cada mensaje se abre una sola vez. Si lo conservaste, está en la conversación.
- **Va dirigido a otra identidad:** en un grupo, te han dado el archivo de otra persona.
- **Lleva una fecha futura:** el reloj de uno de los dos ordenadores va mal. Corregidlo y, si era el de la otra persona, pídele una tarjeta nueva.
- **Conversaciones dañadas:** en **Mensajes**, pulsa *Borrar las dañadas…* y pide una tarjeta nueva a esos contactos.
- **La clave no existe o ha caducado:** pasaron más de 90 días, se cerró la conversación o es de otra instalación. Entrega una tarjeta nueva y pide que te lo vuelvan a escribir.

# He perdido el archivo de un mensaje enviado
claves: volver a guardar, perdido el mensaje, reenviar, no le ha llegado
frases: no le llegó mi mensaje | borré el archivo antes de mandarlo | crear otra vez el mensaje
En **Mensajes**, abre la conversación y pulsa *Volver a guardar…*: crea otra vez el mismo archivo. No sirve para volver a leer lo que escribiste.

# Mensajes muy delicados: dos equipos
claves: dos equipos, muy delicado, equipo aislado, máxima protección, sin red
frases: la forma más protegida de escribir | escribir en un ordenador sin internet
La forma con menos riesgo es escribir y leer en un ordenador **que nunca se conecta** a internet, y usar otro solo para enviar los `.crp`, pasándolos con un USB. Tienen que hacerlo las dos personas. Los pasos están en `docs/dos-equipos.md`, dentro de la carpeta de CRYPTON.

# Mi ordenador puede estar infectado
claves: infectado, virus en el pc, malware, troyano en mi equipo, keylogger, hackeado
frases: tengo un virus | me espían el ordenador | es peligroso usarlo en un equipo raro | nos espían | me controlan el ordenador
**No uses CRYPTON en ese equipo.** Un programa malicioso puede ver tu contraseña y todo lo que abras, y ningún cifrado lo evita. Limpia o reinstala el equipo. Si ya lo usaste ahí, cambia la contraseña desde un equipo de confianza y **revoca** tus identidades.
ver: Renovar o revocar una identidad | Alguien ha visto mi contraseña

# Guardian
claves: guardian, guardián, diagnóstico, recomendaciones, alertas, estado
frases: qué es guardian | para qué sirve guardian | me sale una recomendación | es un antivirus
Es la sección que vigila el estado de CRYPTON: si el programa está íntegro, si falta una copia de seguridad, si queda poco disco… Avisa y propone soluciones, pero no hace nada sin que lo confirmes. **No es un antivirus** ni usa inteligencia artificial. *Comprobar ahora* repite las comprobaciones.

# Limpiar los rastros en un equipo
claves: rastros, borrar rastro, huellas de uso, ciber, ordenador ajeno, historial, limpiar
frases: que no se sepa que lo he usado | borrar huellas de haber usado el programa | qué deja en el ordenador
En **Guardian**, pulsa *Limpiar rastros de CRYPTON*: borra las entradas de CRYPTON en la caché de la tarjeta gráfica y en MuiCache. **No lo borra todo:** Windows guarda otros registros de los programas ejecutados y de los USB conectados. Úsalo solo en equipos en los que tengas permiso.

# Actualizar CRYPTON
claves: actualizar, actualización, última versión, versión nueva, update
frases: cómo pongo la versión nueva | se actualiza solo | hay una versión más reciente
CRYPTON no se actualiza solo ni avisa de versiones nuevas, porque no se conecta a internet.
1. Haz una copia de seguridad.
2. Descarga el paquete nuevo solo de la página oficial.
3. Si lo usas desde un USB: `crypton medium install --from <paquete>\CRYPTON --to <usb>\CRYPTON`. Solo acepta paquetes firmados y más recientes, y no toca tus datos.
ver: Descargar CRYPTON sin riesgos | Comprobar si un CRYPTON es auténtico

# Descargar CRYPTON sin riesgos
claves: descargar, bajar, bajo, original, falso, página oficial, github
frases: de dónde lo bajo | cómo sé que es el bueno | dónde está la web oficial
Descárgalo solo de su página oficial: `github.com/javierespejoCodex/CRYPTON`, apartado *Releases*. No uses copias de otras webs ni de grupos. Compara la huella del archivo con la publicada en `SHA256SUMS`. Si ya tienes un CRYPTON de confianza, comprueba el nuevo con él. La primera vez no hay con qué compararlo: un programa falso podría decir que es auténtico.
ver: Comprobar si un CRYPTON es auténtico

# Comprobar si un CRYPTON es auténtico
claves: auténtico, comprobar una copia, comprobar el usb, comprobar el paquete, manipulado, otra copia
frases: este usb es el original | me han dado crypton en un usb | comprobar el paquete antes de usarlo | alguien ha cambiado el programa
1. Abre un CRYPTON **en el que ya confíes** y ve a **Guardian** › *Comprobar otra copia de CRYPTON*.
2. Pulsa *Elegir la carpeta…* y escoge la carpeta CRYPTON del USB o del paquete descomprimido. No se ejecuta nada de ella.
3. Si dice que es auténtica, está firmada con la clave de CRYPTON y ningún programa ha cambiado. Si dice que no la uses, no la abras.
El resultado vale tanto como el CRYPTON con el que compruebas. No sirve para el instalador ni para la página de ayuda.
ver: Descargar CRYPTON sin riesgos

# Precio y licencia
claves: precio, cuesta, gratis, pagar, licencia, comercial, compartir el programa, pasar a un amigo, código
frases: cuánto vale | hay que pagar | puedo pasárselo a un amigo | puedo usarlo en mi negocio | puedo copiar el código | instalarlo en la oficina | ponérselo al vecino | se lo puedo instalar a otro | es legal
Es **gratis** para uso personal, educativo o de prueba, no comercial. No se puede modificar, vender ni redistribuir: para compartirlo, pasa el enlace a la página oficial. Se ofrece sin garantía. Las condiciones completas están en `docs/LICENSE`, dentro de la carpeta de CRYPTON.

# Avisar de un fallo o pedir ayuda
claves: fallo, error, soporte, ayuda, contacto del autor, reportar, avisar, teléfono, bug
frases: error | ayuda | he encontrado un error | a quién aviso | hay soporte técnico | cómo contacto con vosotros
No hay teléfono ni servicio de soporte: lo mantiene una sola persona en su tiempo libre. Los fallos se avisan en la página oficial de GitHub. Si es un fallo de **seguridad**, usa *Security › Report a vulnerability* y no des detalles en público. No envíes nunca contraseñas, claves ni archivos personales.

# Idioma, tamaño de letra y modo oscuro
claves: idioma, inglés, español, letra, tamaño del texto, oscuro, claro, aspecto, tema
frases: ponerlo en inglés | la letra es muy pequeña | cambiar los colores | no veo bien
En **Configuración** › *Preferencias* puedes cambiar el idioma (español o inglés), el tamaño del texto y el aspecto claro u oscuro. Esta ayuda usa el mismo idioma.

# Atajos de teclado
claves: teclado, atajos, teclas, ctrl
frases: usarlo sin ratón | qué teclas hay
- **Ctrl+1** a **Ctrl+8**: cambiar de sección.
- **Ctrl+L**: bloquear la sesión.
- **F1**: abrir o cerrar la ayuda.
- **Tab**: pasar de un control a otro; **Espacio** o **Intro** los activa.
- **Esc**: cerrar un diálogo.

# Contraseña incorrecta o acceso bloqueado
claves: credencial incorrecta, autenticación fallida, acceso bloqueado temporalmente, intentos fallidos, esperar, bloqueado
frases: acceso bloqueado temporalmente por intentos fallidos | me ha bloqueado la cuenta | dice que la contraseña está mal | cuánto tengo que esperar
Tras 3 fallos hay que esperar, y la espera crece con cada fallo nuevo hasta una hora como máximo. Mientras tanto, comprueba el bloqueo de mayúsculas, el idioma del teclado y que has elegido tu cuenta. Es la contraseña de la **cuenta**, no el nombre de tu identidad. Si usas archivo de clave, también tiene que ser el correcto. Un administrador puede desbloquear otra cuenta en **Configuración** › *Cuentas y roles*.
Al entrar, CRYPTON te dice cuántos intentos fallidos hubo desde la última vez, también los tuyos. Si no fuiste tú, cambia la contraseña. No detecta a quien haya copiado tus datos y pruebe en otro equipo.
ver: He olvidado la contraseña (credencial)

# El archivo está alterado, cortado o dañado
claves: corrupto, dañado, alterado, truncado, integridad, malformado, fallo de integridad, estropeado
frases: fallo de integridad o autenticidad | contenedor malformado | dice que está corrupto | el archivo no es válido | no pasa la verificación | no verifica | da error al descifrar
El `.crp` no ha llegado igual que salió: se cortó la descarga, se dañó el USB o alguien lo cambió. CRYPTON no escribe nada y **no se puede reparar**. Vuelve a descargarlo o pide que te lo envíen otra vez, mejor por otro medio. Si pasa siempre con la misma persona, comprobad por teléfono qué está ocurriendo.

# Versión no soportada
claves: versión no soportada, versión de formato, suite no soportada, versión antigua
frases: versión de formato CRP no soportada | me pide una versión más nueva | no reconoce el formato
Ese archivo se creó con una versión de CRYPTON distinta de la tuya, normalmente más nueva. Actualiza CRYPTON y vuelve a probar. Las versiones nuevas sí abren los `.crp` antiguos.
ver: Actualizar CRYPTON

# El archivo ya existe
claves: ya existe, destino, sobrescribir, reemplazar, sustituir
frases: el archivo de destino ya existe | no me deja guardar encima
CRYPTON no sustituye un archivo sin preguntar. Cambia el nombre o la carpeta de destino, o marca *Sobrescribir el destino si ya existe* si estás seguro de que no necesitas el anterior.

# Tu cuenta no puede hacer eso
claves: rol, permiso, no puede, no permite, no aparece, no me sale, falta el botón
frases: tu rol no permite esta operación | no me aparece una sección | no veo el botón | corresponde al administrador | no me sale lo de hacer copias | no puedo importar contactos
Algunas tareas son solo para el **administrador**: crear identidades, importar contactos, hacer copias y gestionar cuentas. Entra con una cuenta de administrador o pide a quien la tenga que lo haga. Las secciones que tu cuenta no puede usar no aparecen.
ver: Cuentas: administrador, usuario y operador

# Otro programa ha cambiado el almacén
claves: otro programa, almacén cambiado, dos ventanas, a la vez, repite la operación
frases: otro programa ha cambiado el almacén de claves mientras tanto
Había otra ventana o la terminal de CRYPTON guardando a la vez. No se ha perdido ni guardado nada: repite la operación. Si vuelve a pasar, cierra las demás ventanas de CRYPTON.

# Lista de revocación obsoleta
claves: lista de revocación, obsoleta, no deja cifrar a contactos, aplicar una lista reciente, autoridad
frases: no se puede cifrar a contactos hasta aplicar una lista reciente | lista de revocación obsoleta
Solo pasa si tu organización usa una **autoridad de revocación**. Tu última lista de identidades anuladas es demasiado antigua: avisa a los 7 días y a los 30 no deja cifrar a contactos. Pide la lista nueva y aplícala en **Guardian** › *Aplicar lista de revocación…*. Cifrar para ti y descifrar siguen funcionando.

# Poco espacio en el disco
claves: espacio, disco lleno, sin sitio, no cabe, error de entrada/salida
frases: queda poco espacio y guardar puede fallar | el disco está lleno
Libera sitio antes de cifrar, descifrar o hacer copias. Para cifrar hace falta, además del original, casi el mismo espacio para el `.crp`. Un «error de entrada/salida» también puede deberse a un USB desconectado, dañado o protegido contra escritura.

# Certificado de revocación anticipado
claves: certificado, anticipado, por si acaso, caja fuerte
frases: para qué sirve el botón certificado | prepararme por si me roban
Es un archivo que permite **anular tu identidad aunque ya no puedas entrar**, por ejemplo si te roban el equipo. Se crea en **Identidades** › *Certificado…*. Guárdalo fuera del ordenador y con cuidado: quien lo tenga puede anular tu identidad, aunque no leer nada ni hacerse pasar por ti.

# Que otra persona pueda entrar si me pasa algo
claves: herencia, morir, muero, fallecer, familia, emergencia, si me pasa algo, testamento
frases: cómo lo abre mi familia si me muero | dejarle el acceso a alguien | por si tengo un accidente
CRYPTON no puede abrir tu cuenta por nadie, así que hay que prepararlo antes. Dos formas:
- crear una **segunda cuenta de administrador** para esa persona, con su propia contraseña. Podrá abrir lo mismo que tú desde ese mismo momento;
- dejar en un sobre cerrado o una caja fuerte la contraseña y, **en otro lugar**, una copia de seguridad (y el archivo de clave, si lo usas).
ver: Cuentas: administrador, usuario y operador | Hacer una copia de seguridad

# Quién hace CRYPTON
claves: autor, quién lo hace, quién hay detrás, empresa, creador, inteligencia artificial, estudiante
frases: quién hay detrás de esto | quién lo ha programado | es de alguna empresa | está hecho con ia
Es un proyecto personal de un estudiante de Ingeniería Informática, hecho con ayuda de inteligencia artificial y sin vínculo con ninguna empresa ni organismo. El código está a la vista en `github.com/javierespejoCodex/CRYPTON`. Todavía no lo ha auditado nadie de fuera.
