# Especificación del contenedor CRP 1.0

Estado: **candidata** ([ADR-0016](../adr/0016-formato-crp-1.0.md)). Es el formato que escribe
CRYPTON, pero no se declara estable hasta que lo revise una persona distinta de su autor. Si esa
revisión obliga a cambiar bytes de forma incompatible, el resultado se llamará 2.0: «CRP 1.0»
significa siempre lo que dice este documento.

Implementación de referencia: `crates/crypton-format`. Enteros en *big-endian*. `‖` es
concatenación y `0¹²`, doce bytes a cero.

## 1. Suites

El contenedor usa una de estas dos. Solo cambia la encapsulación por destinatario.

| Función | Primitiva |
|---|---|
| Encapsulación, suite `0x0001` (clásica) | X25519 efímero-estático (RFC 7748) |
| Encapsulación, suite `0x0002` (híbrida, **experimental**) | X-Wing: X25519 + ML-KEM-768 ([borrador 11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)) |
| Derivación | HKDF-SHA-256 (RFC 5869) |
| Cifrado autenticado | ChaCha20-Poly1305 (RFC 8439), nonce de 12 B, etiqueta de 16 B |
| Autenticación de cabecera | HMAC-SHA-256 |
| Firma (opcional) | Ed25519 (RFC 8032) |

## 2. Disposición

| Tamaño | Campo |
|---|---|
| 4 | Identificador `CRPT` |
| 2 | Versión: `01 00` |
| 2 | Suite: `0x0001` o `0x0002` |
| 2 | Flags: reservados, todos los bits a 0 |
| 4 | Longitud total de la cabecera `L`, HMAC incluido |
| 2 | Número de entradas de destinatario `n` (1…64) |
| variable | `n` entradas de destinatario (§ 3) |
| 16 | Sal del contenedor, aleatoria |
| 4 | Tamaño de bloque `B`: 4096…1 048 576 |
| 2 | Número de extensiones `m` (0…16) |
| variable | `m` extensiones (§ 4); como mucho 4096 B en total |
| 32 | HMAC-SHA-256 de todo lo anterior |
| … | Bloques cifrados (§ 6) |
| 80 | Firma cifrada, solo si está la extensión `0x8001` (§ 7) |

Con entradas X25519 y sin extensiones desconocidas, `L = 70 + 84·n`; con entradas X-Wing,
`L = 70 + 1172·n`. Si va firmado, 84 más con una identidad v0 y 116 más con una v1.

## 3. Entradas de destinatario

`tipo (2) ‖ longitud (2) ‖ datos`, con un máximo de 2048 B de datos.

| Tipo | Longitud | Datos |
|---|---|---|
| `0x0001` X25519 | 80 | clave pública efímera (32) ‖ CEK envuelta (32 + etiqueta 16) |
| `0x0002` X-Wing | 1168 | cifrado X-Wing (1120) ‖ CEK envuelta (32 + etiqueta 16) |

* **Son anónimas:** no llevan ninguna referencia al destinatario.
* **No se mezclan suites:** el tipo `0x0001` solo vale en la suite `0x0001`, y el `0x0002`, en la
  `0x0002`. Encontrar el de la otra es un error ([ADR-0017](../adr/0017-suite-hibrida-post-cuantica.md)).
* Cualquier otro tipo desconocido **se salta** al buscar la CEK, pero el HMAC lo cubre.
* Un tipo `0x0001` o `0x0002` con otra longitud es un error.
* El escritor **baraja** las entradas con el generador aleatorio del sistema, para que la
  posición no diga nada.

**Relleno opcional.** Para no revelar cuántos destinatarios hay, el escritor puede añadir entradas
falsas hasta la siguiente potencia de dos, con un mínimo de 4 (4, 8, 16, 32 o 64). Una entrada
falsa se construye igual que una real, envolviendo 32 bytes aleatorios para una clave X25519
(o X-Wing, en la suite `0x0002`) recién generada que se descarta. No se rellena con bytes al azar: no toda cadena de 32 bytes es
una clave pública X25519 posible, y eso permitiría distinguirlas.

## 4. Extensiones

`tipo (2) ‖ longitud (2) ‖ valor`, en orden **estrictamente creciente** de tipo: hay una sola forma
de escribirlas y no puede haber repetidas.

* Bit alto a 1 (`0x8000`…): **crítica**. Un lector que no la conozca rechaza el contenedor.
* Bit alto a 0: **opcional**. Un lector que no la conozca la ignora; el HMAC la cubre.

| Tipo | Longitud | Contenido |
|---|---|---|
| `0x8001` | 80 o 112 | Remitente cifrado (§ 7). Implica la firma al final del contenedor |

## 5. Claves

Las etiquetas llevan la suite, no la versión del formato. `P = "CRYPTON/CRP/suite-0001/"`
o `P = "CRYPTON/CRP/suite-0002/"`.

```
CEK         = 32 bytes aleatorios, únicos por contenedor
K_cabecera  = HKDF(ikm = CEK, sal = sal, info = P ‖ "header")
K_bloques   = HKDF(ikm = CEK, sal = sal, info = P ‖ "blocks")
K_rem       = HKDF(ikm = CEK, sal = sal, info = P ‖ "signer")
K_firma     = HKDF(ikm = CEK, sal = sal, info = P ‖ "trailer")

Suite 0x0001, por destinatario R con clave pública X25519 pk_R:
  (e, pk_e) = par X25519 efímero, único por entrada
  ss        = X25519(e, pk_R)                 (se rechaza un resultado todo ceros)
  K_env     = HKDF(ikm = ss, sal = pk_e ‖ pk_R, info = P ‖ "wrap")
  CEK_env   = ChaCha20-Poly1305(K_env, nonce = 0¹², aad = 0x0001 ‖ pk_e, CEK)

Suite 0x0002, por destinatario R con clave pública X-Wing pk_R (1216 B):
  (ct, ss)  = X-Wing.Encapsular(pk_R)
  K_env     = HKDF(ikm = ss, sal = SHA-256(ct ‖ pk_R), info = P ‖ "wrap")
  CEK_env   = ChaCha20-Poly1305(K_env, nonce = 0¹², aad = 0x0002 ‖ ct, CEK)
```

En la suite `0x0002` se rechazan las claves públicas ML-KEM no válidas (FIPS 203, § 7.2) y un
resultado X25519 todo ceros. ML-KEM no avisa si `ct` no era para esa clave: devuelve otro secreto, y
es la etiqueta de `CEK_env` la que falla.

`K_env`, `K_rem` y `K_firma` cifran un único mensaje cada una, así que el nonce cero es seguro.

## 6. Bloques

El contenido se parte en bloques de `B` bytes; el último tiene de 1 a `B`. Un archivo vacío es
un único bloque final vacío. Para el bloque `i`, desde 0:

```
nonce_i = i (u64) ‖ 00 00 00 ‖ marca          (marca = 1 solo en el último bloque)
c_i     = ChaCha20-Poly1305(K_bloques, nonce_i, aad = HMAC de cabecera, bloque_i)
```

## 7. Firma del remitente

```
extensión 0x8001 = ChaCha20-Poly1305(K_rem, nonce = 0¹², aad = vacío,
                                     pk_X25519_rem (32) ‖ pk_Ed25519_rem (32)
                                     [‖ SHA-256(pk_X-Wing_rem) (32)])
D                = SHA-256(cabecera completa ‖ c_0 ‖ … ‖ c_último)
firma cifrada    = ChaCha20-Poly1305(K_firma, nonce = 0¹², aad = HMAC de cabecera,
                                     Ed25519(sk_rem, P ‖ "signature" ‖ D))
```

El tercer valor está solo si firma una identidad v1 (extensión de 112 B); con una v0 son 80 B. La
huella del firmante se calcula con esos valores, igual que la de cualquier identidad (ADR-0017). La
aplicación decide la confianza: conocido y activo, revocado o desconocido.

## 8. Reglas del lector

1. Rechaza, antes de reservar memoria, una versión, suite o flags desconocidos y una longitud de
   cabecera o un número de entradas fuera de límites.
2. Rechaza una cabecera cuyas entradas y extensiones no ocupen **exactamente** la longitud
   declarada, y toda extensión crítica desconocida.
3. Prueba cada entrada de tipo conocido con cada identidad propia activa. Si ninguna abre,
   responde «no destinatario».
4. Comprueba el HMAC de cabecera **antes** de tocar ningún bloque.
5. Si hay extensión `0x8001`, descifra el remitente y reserva los últimos 80 B como firma.
6. Lee bloques de `B + 16` bytes; el último es el que llega al final, y solo puede estar vacío si
   es el único. Truncar, añadir, reordenar,
   duplicar o traer bloques de otro contenedor hace fallar la autenticación.
7. Si está firmado, verifica la firma al terminar. Cualquier fallo invalida todo el contenedor.
8. Nunca entrega un contenido parcial como válido.

## 9. Propiedades de seguridad

Lo que el formato pretende garantizar, para que una revisión pueda contrastarlo:

* **Confidencialidad e integridad** del contenido frente a quien no tenga la clave privada de un
  destinatario.
* **Anonimato de los destinatarios** frente a quien no tenga su clave privada: dos contenedores
  para la misma persona no se pueden relacionar por la cabecera, y conocer una clave pública no
  permite saber si un contenedor es para ella.
* **Compromiso de clave.** ChaCha20-Poly1305 no lo da por sí solo: quien elige las claves puede
  fabricar un cifrado que se abra con dos. Aquí, dar una CEK distinta a cada destinatario
  exigiría que ambas validaran el mismo HMAC-SHA-256 de cabecera, es decir, una colisión. Todos
  los que abren un contenedor ven el mismo contenido.
* **Autoría**, si va firmado: cubre la cabecera entera (también los destinatarios) y todos los
  bloques. No se puede trasladar a otro contenedor ni reutilizar para otros destinatarios.
  Un destinatario sí puede volver a crear el contenedor **sin firma**: conoce la CEK. Se verá como «sin firma», nunca
  como firmado por el autor; si la autoría importa, exige la firma.

Límites:

* Sin firma, **cualquier destinatario** conoce la CEK y puede crear una variante con otro
  contenido. Solo la firma identifica al autor.
* Son visibles: que es un contenedor CRP, si va firmado, el tamaño aproximado del contenido, el
  tamaño de bloque y el número máximo de destinatarios.
* Un destinatario puede revelar la CEK o el contenido, y saber cuántas entradas no puede abrir,
  pero no de quién son.
* Si se altera la entrada de un destinatario, este recibe «no destinatario» y no «alterado»: sin
  abrirla no hay forma de distinguirlo.
* El tiempo que tarda el lector depende de la posición de su entrada. No se considera un problema
  en un programa local; un servicio que descifrara a petición de terceros debería probarlas todas.
* No hay secreto hacia adelante (*forward secrecy*) respecto a la clave del destinatario, ni sello
  de tiempo, ni no repudio ante terceros.
* La suite `0x0001` no resiste a un ordenador cuántico: quien copie hoy un contenedor podría
  descifrarlo en el futuro. La `0x0002` protege frente a eso mientras resista una de sus dos partes,
  X25519 o ML-KEM-768, pero es experimental: borrador del IETF y biblioteca sin auditar.
* Las firmas son clásicas (Ed25519) en las dos suites.
* La longitud de la extensión `0x8001` revela si firma una identidad v0 o v1.

## 10. Compatibilidad

* Un lector 1.0 abre también CRP [0.1](crp-v0.1.md) y [0.2](crp-v0.2.md), con sus reglas y
  límites propios (bloques desde 1 KiB). Ya no se escriben.
* Un lector 0.x rechaza un contenedor 1.0 con un error de versión.
* Una extensión opcional o un tipo de entrada nuevos no cambian la versión. Una suite nueva se
  añade al registro. La versión mayor solo cambia si cambia la estructura de § 2.

Vectores fijos:

* **Suite `0x0002`:** `crates/crypton-format/tests/vectors/crp-v1.0-hybrid-signed.crp` (15 002 B,
  SHA-256 `49a6e90edea8d6db903ed6a579132373670562b3ffd69ed2c9793f81560ceaf3`): firmado por una
  identidad v1, un destinatario real y tres entradas falsas, tres bloques de 4 KiB.
* **Suite `0x0001`:** `crates/crypton-format/tests/vectors/crp-v1.0-signed.crp` (10 618 B, SHA-256
  `298c64ef2bbefbe3d79fb6226c3ec72ec8305800e0095b3b0f0877fdf6b77eef`): firmado, un destinatario
  real y tres entradas falsas, tres bloques de 4 KiB.

Las claves de prueba y el contenido esperado están en `crates/crypton-format/tests/interop.rs`. No se
regeneran nunca.
