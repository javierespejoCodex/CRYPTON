# Guía para la revisión externa

Fecha: 2026-12-23. Para quien revise CRYPTON sin conocerlo. Reúne en una sola revisión el software de las etapas 1 a 4.

CRYPTON es un proyecto personal de aprendizaje, hecho en gran parte con IA bajo la dirección del autor. **Nadie ajeno lo ha revisado.** Se busca
una opinión crítica, no una certificación. Decir «esto no está listo» es un resultado útil.

**Qué revisar:** el *commit* que indique el autor al encargarla. Anótalo en el § 7. Si nadie indica
otro, el de la última etiqueta publicada (`git checkout v<versión>`), con los cambios de su apartado del [CHANGELOG](../../CHANGELOG.md).

## 1. Qué es

Un programa sin conexión para cifrar archivos y mensajes para otras personas. Funciona instalado o desde un USB, en Windows y Linux.

* **Contenedor CRP:** un archivo cifrado para uno o varios destinatarios, con firma opcional.
* **Almacén:** las claves privadas, selladas con una clave que protege la credencial de cada cuenta.
* **Mensajes:** contenedores con claves de un solo uso, que se llevan como archivos.
* **Medio portable:** el programa en un USB, con una lista firmada de sus archivos.
* **Guardian:** explica fallos y repara el programa. No puede tocar claves.

**Qué no intenta proteger:** un equipo ya comprometido, el análisis físico ni la coerción. La lista completa está en el
[modelo de amenazas](../threat-model/README.md). Interesa saber si falta algún límite o alguno está mal explicado.

## 2. Por dónde empezar

Por orden de importancia: lo primero protege todo lo demás.

| | Tema | Leer | Código | Pruebas |
|---|---|---|---|---|
| 1 | Almacén y credencial | [ADR-0005](../adr/0005-argon2id.md), [0011](../adr/0011-ciclo-de-vida-y-recuperacion.md), [0013](../adr/0013-roles-y-listas-de-revocacion.md), [0015](../adr/0015-autorizacion-alternativa-a.md) | `crypton-keystore/src/lib.rs` | `crypton-core/tests/end_to_end.rs` |
| 2 | Formato CRP 1.0 | [Especificación](../specs/crp-v1.0.md), [ADR-0016](../adr/0016-formato-crp-1.0.md), [0003](../adr/0003-suite-aead-y-nonces.md) | `crypton-format/src/` (`header.rs`, `stream.rs`) | `crypton-format/tests/` |
| 3 | Uso de las bibliotecas | [Inventario](inventario-bibliotecas.md), [ADR-0017](../adr/0017-suite-hibrida-post-cuantica.md) | `crypton-crypto/src/` (unas 500 líneas) | `crypton-crypto/tests/known_answers.rs` |
| 4 | Identidades y revocación | [ADR-0007](../adr/0007-identidad-y-revocacion.md), [0018](../adr/0018-huella-en-palabras-y-cambio-de-identidad.md) | `crypton-identity/src/lib.rs` | `crypton-core/tests/end_to_end.rs` |
| 5 | Mensajes y grupos | [Especificación](../specs/mensajes-v0.1.md), [modelo formal](../formal/README.md), [ADR-0020](../adr/0020-mensajes-con-claves-de-un-solo-uso.md) a [0022](../adr/0022-grupos-sin-estado-comun.md) | `crypton-protocol/src/`, `crypton-core/src/messages.rs`, `messages/groups.rs`, `crypton-keystore/src/messages.rs` | `crypton-protocol/tests/`, `crypton-core/tests/messages.rs`, `groups.rs`, `forged_messages.rs` |
| 6 | Medio y actualización firmada | [Especificación](../specs/portable-v1.md), [ADR-0014](../adr/0014-medio-portable.md) | `crypton-update/src/lib.rs` | `crypton-update/src/tests.rs`, `apps/crypton-cli/tests/portable.rs` |
| 7 | Guardian | [ADR-0024](../adr/0024-guardian-propone-y-un-motor-decide.md) | `crypton-guardian/src/policy.rs`, `crypton-api/src/lib.rs` | `crypton-guardian/src/policy/tests.rs`, `crypton-api/tests/guardian.rs` |
| 8 | Protección del proceso y la memoria (único `unsafe`) | [ADR-0026](../adr/0026-modulo-con-unsafe-para-proteger-el-proceso.md) | `crypton-hardening/src/` | En los mismos archivos |
| 9 | Recinto (no se distribuye) | [ADR-0025](../adr/0025-recinto-para-programas-ajenos.md) | `crypton-sandbox/src/` | `crypton-sandbox/tests/cage.rs` |

Las rutas del código parten de `crates/`. **Con poco tiempo, basta con los puntos 1 a 3.** Las pantallas (`apps/`) no contienen criptografía; de ellas
interesa que no den una falsa seguridad.

## 3. Compilar y comprobar

La [licencia](../../LICENSE) permite descargar, compilar y modificar el código en privado para revisarlo. No permite publicar ni compartir esas copias.

Hace falta [Rust](https://rustup.rs) estable, 1.89 o posterior. En Windows, también las herramientas de compilación de MSVC; en Linux, las bibliotecas que
instala [`ci.yml`](../../.github/workflows/ci.yml).

```powershell
git clone https://github.com/javierespejoCodex/crypton.git
cd crypton
cargo test --workspace --locked
```

Se esperan 0 fallos y 7 pruebas ignoradas: cinco generaron vectores fijos una sola vez y dos hacen capturas de pantalla.

| Para | Orden |
|---|---|
| Probar solo un tema | `cargo test -p crypton-format` (o el módulo que sea) |
| Usarlo sin tocar tus datos | `cargo run -p crypton-cli -- --home ../prueba-crypton init` |
| Comprobar avisos y licencias de las dependencias | `cargo deny check` (necesita `cargo install cargo-deny`) |
| *Fuzzing* | [fuzz/README.md](../../fuzz/README.md) |
| Repetir el modelo formal | [formal/README.md](../formal/README.md) (necesita ProVerif 2.05) |

Afirmaciones fáciles de comprobar:

| Afirmación | Cómo |
|---|---|
| Solo un módulo propio usa `unsafe` | `crypton-hardening`; los demás heredan `unsafe_code = "forbid"`, y lo vigila `crypton-testkit/tests/architecture.rs` |
| El programa no abre conexiones | Buscar `std::net` en `crates` y `apps`: solo aparece en `crypton-sandbox`, que el programa no incluye. La biblioteca gráfica trae un módulo para abrir enlaces en el navegador; no se usa |
| Guardian no puede llegar a las claves | `cargo tree -p crypton-guardian -e normal` y `crypton-testkit/tests/architecture.rs`. Sí enlaza con `crypton-crypto`, para comprobar firmas |
| Solo un módulo usa las bibliotecas criptográficas | La misma prueba de arquitectura |

## 4. Preguntas

**Almacén y credencial**
1. ¿Es correcta la jerarquía: claves privadas selladas con la clave del almacén, y esta envuelta por la clave Argon2id de cada cuenta?
2. ¿Son razonables los parámetros provisionales de Argon2id (64 MiB/3 y 19 MiB/2) sabiendo que quien copie el almacén puede probar sin límite?
3. ¿Está bien combinado el archivo de clave con la credencial?

**Formato**
4. ¿Se cumplen las propiedades del § 9 de la especificación, en especial el anonimato de los destinatarios y la autoría?
5. ¿Hay alguna forma de que se repita un nonce con la misma clave?
6. ¿Puede escribirse contenido en claro en su destino antes de verificar todo el contenedor?

**Identidades**
7. ¿Es correcta la huella: SHA-256 de las tres claves públicas, con separación de dominio?
8. ¿Basta el documento autofirmado, o le falta algo (caducidad, uso de la clave)?
9. ¿Cubren las listas de revocación el caso «no me llegó la revocación»?
10. ¿Es coherente la política según el motivo: `compromised` y `retired` no descifran, y `superseded` sí?

**Suite post-cuántica (experimental)**
11. ¿Es correcto el uso de X-Wing? ¿Queda claro al usuario que es experimental?

**Mensajes**
12. ¿Representa el modelo formal lo que hace el código? No cubre grupos, contadores ni caducidades.
13. ¿Se borran las claves de un solo uso en el momento adecuado, también si el programa se interrumpe a mitad?
14. En un grupo, ¿se explica bien que el remitente puede mentir y que solo se descubre comparando el código?

**Medio y Guardian**
15. ¿Puede instalarse algo sin firma, o una versión anterior a la permitida?
16. ¿Hay alguna vía por la que Guardian ejecute algo sin plan ni confirmación, o llegue a las claves?

**Recinto**
17. ¿Qué podría hacer un programa hostil dentro de él? ¿Es aceptable depender de `win-custody`, que es muy reciente?

**Proceso y memoria**
18. ¿Es correcto cada bloque `unsafe` de `crypton-hardening`? ¿Falta alguna protección de Windows o Linux que compense?

**General**
19. ¿Hay algún supuesto de seguridad que no esté escrito?

## 5. Lo que ya sabemos que está mal o falta

No hace falta redescubrirlo, aunque sí opinar sobre su gravedad.

* CRP 1.0, la suite post-cuántica y las identidades son **candidatos** hasta esta revisión.
* `argon2`, `hkdf`, `hmac`, `sha2`, `x-wing` y `ml-kem` no tienen auditoría publicada. Las de las demás son de 2019 y 2020.
* El contador de intentos fallidos es solo una molestia: quien pueda escribir en la carpeta de datos lo borra, y quien la copie no lo tiene.
* `keystore.json` y `contacts.json` dejan ver nombres de cuentas, identidades y contactos a quien pueda leer la carpeta. El contenedor deja ver su tamaño.
* Un corte de golpe al descifrar deja un temporal sin cifrar en la carpeta de destino: se avisa después, no se evita.
* Los parámetros de Argon2id no se han medido en un equipo modesto.
* En Linux, el recinto solo se ha probado en el CI (ST-36 y ST-37), no con un programa real.
* Ni los mensajes ni el medio se han usado entre personas y equipos reales. Tampoco se ha probado con una memoria USB real.
* El *fuzzing* más largo ha sido de una hora por objetivo, y los programas (`crypton-cli`, `crypton-desktop`) tienen menos cobertura que
  los módulos ([informe](../measurements/2026-12-23-cobertura-y-fuzzing.md)).
* Los ejecutables de Windows no llevan firma de código.
* Los riesgos aceptados están en el [cierre de la etapa 4](../etapas/etapa-4.md).

**Fuera del alcance:** el código interno de las bibliotecas de terceros, el [mensajero por internet](propuesta-mensajero.md) (sin programar) y el
hardware (etapas 5 a 8).

## 6. Cómo entregar los hallazgos

**En privado al autor** si el fallo se puede aprovechar: el repositorio es público y una incidencia la vería cualquiera. Por cada uno:

* Tema, archivo o apartado.
* Gravedad, según la [escala](../threat-model/README.md#gravedad-de-un-fallo), y la garantía que rompe (G1 a G9).
* Qué ocurre, cómo reproducirlo y por qué importa.
* Propuesta, si la hay.

Al final, una conclusión por tema del § 2: **se puede dar por revisado**, **se puede tras corregir…** o **no se ha mirado**.

## 7. Registro

| Fecha | Revisor | *Commit* | Temas | Resultado |
|---|---|---|---|---|
| — | (pendiente) | — | — | — |

Con esta revisión se cerrarían: D-04 (formato), D-02 (suite post-cuántica), la puerta G2 → 3 (identidad y autenticación), los
ADR 0003, 0016, 0017, 0020, 0021 y 0022, y el modelo de grupos.
