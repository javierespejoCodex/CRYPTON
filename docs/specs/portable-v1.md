# Medio portable de CRYPTON, versión 1 (`crypton-portable/v1`)

Estado: experimental (etapa 2, ADR-0014). Implementación de referencia: `crates/crypton-update`.

## 1. Estructura

```
<raíz>/
  CRYPTON.portable
  manifest/manifest.json
  manifest/manifest.sig
  bin/<plataforma>/…        p. ej. windows-x86_64/crypton.exe, linux-aarch64/crypton
  docs/…
  keystore/                 datos de CRYPTON (keystore.json, contacts.json, auth-state.json, events.log)
  identities/               documentos públicos de identidad
  containers/               contenedores CRP
  recovery/<versión>/       copia firmada del software instalado (misma estructura, sin datos)
```

* **Software:** `bin/` y `docs/`. Todo archivo que contengan debe figurar en el manifiesto.
* **Datos:** `keystore/`, `identities/`, `containers/` y `recovery/`. Ninguna instalación los
  modifica, salvo `recovery/`, que la instalación gestiona.
* `<plataforma>` es `<so>-<arquitectura>` con los nombres de Rust: `std::env::consts::OS` y
  `ARCH`.

## 2. Detección

Un ejecutable está en un medio si una de estas carpetas contiene el archivo regular
`CRYPTON.portable`: la suya o una de sus tres antecesoras. La primera que se encuentre es la raíz.

## 3. Marcador (`CRYPTON.portable`)

JSON UTF-8:

| Campo | Tipo | Significado |
|---|---|---|
| `format` | texto | `crypton-portable/v1` |
| `installed_version` | texto, opcional | Versión instalada (informativa; manda el manifiesto) |
| `min_version` | texto, opcional | La mayor `min_version` de todo lo instalado: suelo anti-*rollback* |

El marcador no va firmado. El suelo impide reinstalar por error o a mano una versión bloqueada.
Quien pueda escribir en el medio también puede editarlo, así que **no protege frente a un
atacante con escritura**. Frente a él sirve la verificación desde una copia de confianza:
`medium verify` avisa si la versión del medio es anterior a la de la copia que verifica
(ADR-0014).

## 4. Manifiesto (`manifest/manifest.json`)

| Campo | Tipo | Regla |
|---|---|---|
| `format` | texto | `crypton-manifest/v1` |
| `product` | texto | `crypton` |
| `version` | texto | `mayor.menor.parche`, solo cifras decimales |
| `min_version` | texto | Igual formato; `min_version ≤ version` |
| `created_unix` | entero | Segundos Unix (informativo) |
| `files` | lista | 1 a 10 000 entradas, ordenadas por `path` (orden de bytes), sin repetir |
| `files[].path` | texto | Relativa a la raíz, separada por `/`. Ver las reglas de abajo |
| `files[].sha256` | texto | 64 hex en minúsculas |
| `files[].size` | entero | Bytes |

Reglas de `files[].path`:
* empieza por `bin/` o `docs/` y tiene al menos dos componentes;
* ningún componente está vacío ni es `.` o `..`;
* no contiene `\` ni `:`;
* no termina en `.crypton-new` ni en `.crypton-old`.

Los bytes que se firman son exactamente los del archivo tal como está escrito.

## 5. Firma (`manifest/manifest.sig`)

```json
{ "format": "crypton-manifest-signature/v1", "key_id": "<16 hex>", "signature": "<128 hex>" }
```

* `signature = Ed25519(clave de publicación, "CRYPTON/v1/release-manifest" ‖ SHA-256(manifest.json))`.
  La verificación es estricta (`verify_strict`).
* `key_id = hex(SHA-256("CRYPTON/v1/release-key-id" ‖ clave pública)[0..8])`. Es solo
  informativo.
* La confianza la da la clave pública con la que se verifica. Puede ser la incluida al compilar
  (`CRYPTON_RELEASE_PUBKEY`) o una indicada con `--pubkey`, obtenida por un canal de confianza.

Clave privada de publicación: archivo de texto `crypton-release-key/v1\n<64 hex>\n`.

## 6. Verificación de un medio

Se lee el marcador. Si falta o su formato es otro, se produce un error. Después:
1. Se lee y valida el manifiesto (§4). Si falla, es un **problema**.
2. Se verifica la firma (§5), si hay clave de confianza.
   * Firma ausente o no válida: **problema**.
   * Sin clave: **aviso**, porque los resúmenes no prueban autenticidad.
3. Si `version < marcador.min_version`: **problema** (versión bloqueada).
4. Se comprueban el SHA-256 y el tamaño de cada archivo listado. Si falta o difiere:
   **problema**.
5. Se buscan elementos no previstos y cada uno genera un **aviso**:
   * archivos bajo `bin/` o `docs/` que no figuran en el manifiesto;
   * restos `*.crypton-new` o `*.crypton-old`;
   * archivos en `manifest/` distintos de los dos previstos;
   * elementos en la raíz que no son los de §1.

**Al arrancar**, se añade un **problema** en estos casos:
* el ejecutable en curso no figura en el manifiesto;
* la versión del programa no es la del manifiesto.

Si hay algún problema, el programa no opera con claves (código de salida 8).

## 7. Instalación (`medium install`, `medium repair`)

1. El paquete debe verificarse (§6) **sin problemas y con firma verificada**. Si no, se rechaza
   (código 9) sin tocar el destino.
2. El destino debe estar vacío, no existir o ser un medio (con marcador).
3. Comprobaciones de versión. Si alguna falla, se rechaza:
   * `version ≥ marcador.min_version`;
   * para `install`: `version > instalada` (o no hay nada instalado);
   * para `repair`: `version = instalada`. El paquete es `recovery/<versión>/` o el que indique la persona (`--from`);
     solo se repara un medio que no esté íntegro.
4. Se borran los restos de instalaciones anteriores.
5. Cada archivo se copia como `<destino>.crypton-new` y se comprueban su resumen y su tamaño. Lo
   mismo se hace con `manifest.json` y `manifest.sig`. Si algo falla, se borran las copias y el
   destino queda como estaba.
6. Para cada archivo, si existe, se renombra el actual a `.crypton-old` y la copia nueva ocupa su
   lugar. El manifiesto va el último. Se borran los archivos de la versión anterior que ya no
   figuran en el manifiesto nuevo, y los restos.
7. Se actualiza el marcador: `installed_version` y `min_version = max(anterior, paquete)`. Se
   crean las carpetas de datos.
8. Se guarda el paquete en `recovery/<versión>/` y se borran las copias de otras versiones.
9. El destino se verifica (§6) y debe quedar sin problemas y firmado.

## 8. Archivo de clave (segundo factor de cuenta)

Texto `crypton-keyfile/v1\n<64 hex>\n`, con 32 bytes aleatorios. Se guarda fuera del medio.

En `keystore.json`, una cuenta con `"factor": "keyfile"` deriva su clave así:

```
clave = HKDF-SHA-256(ikm = Argon2id(credencial, sal, parámetros), sal = archivo, info = "CRYPTON/v1/account-key/key-file")
```

Si falta el archivo, se produce un error de política. Si el archivo es otro, el error es
`AuthenticationFailed`, el mismo que con una credencial incorrecta.

Un valor de `factor` desconocido hace que el almacén se rechace como dañado. Así un lector antiguo
no abre de forma incorrecta una cuenta que exige un factor que no entiende.
