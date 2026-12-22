# ADR-0017: Suite híbrida post-cuántica con X-Wing (D-02)
Estado: aceptada e implementada como **experimental** (suite `0x0002`); pendiente de revisión externa
Fecha: 2026-12-22

## Contexto
Quien copie hoy un contenedor puede guardarlo y descifrarlo cuando exista un ordenador cuántico
capaz de romper X25519. Ese daño no se corrige después, así que la protección tiene que estar
antes de congelar CRP 1.0. Las firmas no tienen ese problema: falsificarlas exige el ordenador
cuántico en el momento de verificar.

## Decisión del autor (2026-12-22)
1. CRP 1.0 incluirá, **antes de congelarse**, una suite híbrida experimental basada en **X-Wing**
   (X25519 + ML-KEM-768): sigue siendo segura mientras lo sea una de las dos partes.
2. Será la predeterminada cuando el estándar y sus bibliotecas estén maduros.
3. **No se mezclan** destinatarios clásicos e híbridos en un contenedor: bastaría romper la
   entrada clásica para obtener la CEK de todos.
4. Las firmas post-cuánticas (ML-DSA) quedan para más adelante.

## Estado del estándar y de la biblioteca (comprobado el 2026-12-22)
* X-Wing es un borrador del IETF ([versión 11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/),
  23 de septiembre de 2026), no un RFC. ML-KEM sí es un estándar (FIPS 203).
* La biblioteca `x-wing` 0.1.1 (RustCrypto) avisa de que **no ha sido auditada**. Dice seguir el
  borrador 06, pero sus tres vectores de prueba son idénticos a los del borrador 11.
* El borrador y la biblioteca difieren en un caso límite: qué hacer si la parte X25519 da todo
  ceros. La biblioteca ofrece las dos conductas; CRYPTON usará la que rechaza, como en la suite 1.
* Sin avisos de seguridad conocidos (OSV) en `x-wing` ni en `ml-kem`.
* Usa `x25519-dalek` 3; CRYPTON usa la 2. Convivirían dos versiones hasta actualizar.
* Coste medido en el equipo del autor (Windows x86-64): encapsular 0,13 ms y desencapsular
  0,16 ms. Con 64 entradas, unos 10 ms por identidad propia: aceptable con entradas anónimas.

## Diseño
**Contenedor.** Suite `0x0002`: igual que `0x0001`, salvo la encapsulación por destinatario.

| Tipo de entrada | Longitud | Datos |
|---|---|---|
| `0x0002` X-Wing | 1168 | cifrado X-Wing (1120) ‖ CEK envuelta (48) |

```
(ct, ss) = X-Wing.Encapsular(pk_R)          pk_R: 1216 B
K_env    = HKDF(ikm = ss, sal = SHA-256(ct ‖ pk_R), info = "CRYPTON/CRP/suite-0002/wrap")
CEK_env  = ChaCha20-Poly1305(K_env, nonce = 0¹², aad = 0x0002 ‖ ct, CEK)
```

* Cada suite admite un único tipo de entrada conocido. El lector rechaza un contenedor con el tipo
  de la otra suite.
* ML-KEM no avisa si el cifrado no era para esa clave (devuelve un secreto distinto): lo detecta la
  etiqueta de la CEK envuelta, igual que ahora con las entradas anónimas.
* Las entradas falsas se hacen con claves X-Wing reales y descartadas.
* 1172 B por destinatario en lugar de 84.

**Identidades: huella nueva (opción B, decisión del autor, 2026-12-22).** Una identidad v1
(`crypton-identity/v1`) tiene una clave X-Wing **independiente** (no reutiliza la X25519), guardada
como semilla de 32 B, y su huella cubre las tres claves públicas:

```
huella = SHA-256("CRYPTON/v1/identity-fingerprint" ‖ pk_X25519 ‖ pk_Ed25519 ‖ SHA-256(pk_X-Wing))
```

* La alternativa A (añadir la clave al documento sin cambiar la huella) evitaba rehacer contactos,
  pero dejaba la clave post-cuántica fuera de lo que las personas comparan.
* Se usa el SHA-256 de la clave X-Wing, y no la clave, para que un contenedor firmado identifique
  al remitente con 32 B más en lugar de 1216.
* **Remitente cifrado:** 96 B (`pk_X25519 ‖ pk_Ed25519 ‖ SHA-256(pk_X-Wing)`) si firma una identidad
  v1, 64 B si es v0. Vale en las dos suites.
* **Identidades v0:** siguen funcionando con contenedores clásicos y no se crean más. Al rotarlas,
  la sucesora es v1. La rotación va firmada por la clave antigua, así que un contacto que ya la
  hubiera comprobado puede enlazar una con otra. Esa firma es clásica.

**Contra la degradación.** Con la opción B, un documento sin la clave X-Wing tiene otra huella: no
puede pasar por el de la misma identidad. Al cifrar con la suite híbrida, si a algún destinatario
le falta la clave, la operación se rechaza y se dice a quién; nunca se pasa a la suite clásica en
silencio.

**Uso.** Mientras sea experimental, se elige al cifrar: `--post-quantum` o la casilla «Protección
post-cuántica (experimental)».

## Consecuencias
* **Positivas:** protege a largo plazo el contenido cifrado hoy.
* **Negativas:** dependencia nueva sin auditar (se añade al inventario de D-01), cambian el
  documento de identidad, la huella y el almacén, hay que rehacer los contactos, y aumenta el alcance de las dos revisiones externas
  pendientes.
* Una versión anterior de CRYPTON no lee identidades v1 ni un almacén que las contenga.
* La versión mínima de Rust sube de 1.80 a 1.89 (`ml-kem`).
* CRP 1.0 no se declara estable hasta que se revise esta suite (D-04).

## Verificación
* Vectores del borrador 11 en `crates/crypton-crypto/src/xwing.rs`.
* Vector fijo `crp-v1.0-hybrid-signed.crp`, abierto también por un lector independiente (Python con
  ML-KEM de OpenSSL) escrito desde la [especificación](../specs/crp-v1.0.md).
* Todas las pruebas de manipulación, firma, privacidad y propiedades se ejecutan con las dos suites.
* *Fuzzing* de la cabecera, del descifrado y del documento de identidad.

## Pendiente
* Revisión externa, junto con la del formato (D-04).
* Hacerla predeterminada cuando X-Wing sea un estándar y la biblioteca esté auditada. Si el
  borrador cambia los bytes, será una suite nueva.
* Firmas post-cuánticas (ML-DSA).
