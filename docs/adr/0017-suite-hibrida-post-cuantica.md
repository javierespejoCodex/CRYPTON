# ADR-0017: Suite híbrida post-cuántica con X-Wing (D-02)
Estado: decisión aceptada; **diseño pendiente de implementar** (suite `0x0002`, experimental)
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
  de la otra suite: **esta regla ya está implementada** para `0x0002` dentro de la suite `0x0001`.
* ML-KEM no avisa si el cifrado no era para esa clave (devuelve un secreto distinto): lo detecta la
  etiqueta de la CEK envuelta, igual que ahora con las entradas anónimas.
* Las entradas falsas se hacen con claves X-Wing reales y descartadas.
* 1172 B por destinatario en lugar de 84.

**Identidades.** Hoy una identidad solo tiene claves X25519 y Ed25519. Hace falta una clave X-Wing
**independiente** (no se reutiliza la X25519), guardada como semilla de 32 B:

| Opción | Ventajas | Inconvenientes |
|---|---|---|
| **A. Añadirla al documento, firmada con Ed25519; la huella no cambia** (recomendada) | Las identidades actuales la incorporan sin rotar y los contactos no vuelven a comparar huellas | La clave nueva se autentica con una firma clásica |
| **B. Huella nueva que cubra todas las claves** | La huella compromete también la clave post-cuántica | Cambian todas las huellas; hay que rehacer contactos y la extensión del remitente |

La limitación de A es coherente con dejar ML-DSA para más adelante: el riesgo que se adelanta es
que alguien descifre en el futuro lo copiado hoy, y ese atacante no altera documentos.

**Contra la degradación.** Si un contacto ya tiene clave X-Wing, no se acepta un documento suyo
sin ella. Al cifrar en modo híbrido, si algún destinatario no la tiene, la operación se rechaza y
se dice quién falta; nunca se pasa a la suite clásica en silencio.

**Uso.** Mientras sea experimental, se elige expresamente al cifrar. Una versión sin la suite
rechaza el contenedor con «suite no soportada».

## Consecuencias
* **Positivas:** protege a largo plazo el contenido cifrado hoy.
* **Negativas:** dependencia nueva sin auditar (se añade al inventario de D-01), cambian el
  documento de identidad y el almacén, y aumenta el alcance de las dos revisiones externas
  pendientes.
* CRP 1.0 no se declara estable hasta tener esta suite implementada y revisada (D-04).

## Pendiente
Elegir entre A y B para las identidades, e implementar: `crypton-crypto`, `crypton-format`,
`crypton-identity`, `crypton-keystore`, CLI e interfaz, con vectores del borrador, vector fijo
propio, pruebas de manipulación y *fuzzing*.
