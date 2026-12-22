# Propuesta de diseño: CRP 1.0 (D-04) y tamaño mínimo de bloque (D-10)

Fecha: 2026-12-22. Estado: **aceptada por el autor** (las cuatro recomendaciones) e
implementada: [ADR-0016](../adr/0016-formato-crp-1.0.md) y [especificación](../specs/crp-v1.0.md).
El texto siguiente se conserva como se propuso. Falta la revisión externa (§ 5, punto 4).

La decisión del autor del 2026-12-22 (ADR-0006) mantiene CRP 0.2 como experimental hasta
resolver tres cuestiones. Este documento plantea, para cada una, las alternativas, sus ventajas
e inconvenientes y una recomendación. Al final se propone el mínimo de bloque (ADR-0003, D-10).

## 1. Extensibilidad

**Problema.** En CRP 0.x todo es fijo: cada novedad (como la firma) ha exigido una versión
menor nueva y cambiar la longitud de la cabecera. Las entradas de destinatario miden siempre
96 B, pero una suite híbrida con ML-KEM-768 (D-02) necesita entradas de unos 1 150 B
(texto cifrado ML-KEM de 1 088 B más la parte X25519).

| Opción | Ventajas | Inconvenientes |
|---|---|---|
| **A. Seguir con versiones menores** (0.3, 0.4…) | Nada que diseñar ahora | Cada novedad rompe a los lectores anteriores; combinaciones (firma + híbrida) se multiplican |
| **B. Registro de suites + entradas de destinatario con tipo y longitud** | Añadir ML-KEM es añadir un tipo de entrada; un lector salta las entradas que no entiende | No resuelve otras extensiones (p. ej. metadatos) |
| **C. B + área de extensiones TLV autenticada** (tipo, longitud, valor; con bit «crítica») | Extensiones nuevas sin versión nueva; una extensión crítica desconocida se rechaza, una opcional se ignora | Más superficie de análisis; hay que limitar tamaños y número para no abrir ataques de denegación de servicio |

**Recomendación: C.** Concretamente:

* `suite` identifica KEM + KDF + AEAD (registro en la especificación; `0x0001` = la actual).
* Cada entrada de destinatario: `tipo (2 B) ‖ longitud (2 B) ‖ datos`. Tipo `0x0001` = X25519
  (la actual sin referencia, ver § 2); `0x0002` reservado para X25519 + ML-KEM-768.
* Área de extensiones dentro de la cabecera, antes del HMAC (luego autenticada): lista de
  `tipo (2 B) ‖ longitud (2 B) ‖ valor`, como mucho 16 extensiones y 4 KiB en total. El bit alto
  del tipo marca «crítica». La firma del remitente pasa a ser la extensión `0x8001` (crítica).
* La versión mayor solo cambia si cambia la estructura base.

## 2. Privacidad de los destinatarios

**Problema.** Cada entrada lleva una referencia de 16 B (los primeros bytes de la huella).
Cualquiera que vea dos contenedores puede saber que van a la misma identidad, y quien conozca
una huella puede saber si un contenedor es para esa persona.

| Opción | Ventajas | Inconvenientes |
|---|---|---|
| **A. Mantener la referencia** | El lector encuentra su entrada al instante | Correlación y reconocimiento de destinatarios |
| **B. Entradas anónimas, prueba por intento** (como hace *age*): sin referencia; el lector prueba cada entrada con cada identidad propia | Nadie sin la clave privada puede saber para quién es | Coste: como mucho 64 entradas × identidades propias operaciones X25519 (milisegundos); no se puede decir «es para la identidad X» antes de intentar |
| **C. Referencia de un solo uso** derivada del secreto compartido | Igual de privada que B | Requiere el X25519 igualmente, así que no ahorra nada frente a B y complica el formato |

**Recomendación: B.** Además, de forma opcional: **relleno del número de destinatarios**
(entradas falsas aleatorias hasta 4, 8, 16…) para no revelar cuántos hay. El mensaje de error
sigue siendo «no eres destinatario», sin más detalle.

## 3. Firma del remitente

**Revisión del diseño de CRP 0.2** (ADR-0012, `crp-v0.2.md`):

| Aspecto | Valoración |
|---|---|
| La firma cubre la cabecera completa (incluidos los destinatarios) y todos los bloques cifrados | **Correcto.** No se puede trasladar ni quitar |
| Remitente y firma cifrados | **Correcto.** Un observador no ve quién firma |
| Compromiso de clave (*key commitment*): ChaCha20-Poly1305 no lo da por sí solo, así que un remitente malicioso podría intentar que cada destinatario vea un contenido distinto | **Cubierto en la práctica** por el HMAC de cabecera (requeriría una colisión de HMAC con dos claves). **Debe documentarse** como propiedad explícita, y conviene que lo verifique la revisión externa |
| Etiquetas de dominio con la versión (`CRYPTON/CRP/v0.2/...`) | Funciona, pero obliga a cambiar etiquetas en cada versión. En 1.0, etiquetas con el nombre de la suite y no de la versión |
| Firma en un final fijo de 80 B | Pasa a ser una extensión (§ 1): el final se describe en la cabecera |
| Sin sello de tiempo | Limitación aceptada; una firma de una identidad revocada no dice si fue anterior. Documentarlo en la interfaz (ya se avisa) |
| Sin no repudio frente a terceros | Deliberado (privacidad). Mantener |

**Recomendación:** mantener el diseño criptográfico de la firma; en 1.0 cambian solo su
codificación (extensión crítica) y las etiquetas de dominio. Añadir a la especificación una
sección «Propiedades de seguridad» con el compromiso de clave.

## 4. Tamaño mínimo de bloque (D-10)

**Situación.** El lector acepta bloques de 1 KiB a 1 MiB. El escritor usa 64 KiB (desktop y
portable), 16 KiB (minimal) y 4 KiB (perfil `embedded`, previsto para el MCU). El vector fijo
CRP 0.1 usa bloques de **1 KiB**. En Windows x86-64, 4 KiB rinde claramente peor que 16 KiB o
más ([medición](../measurements/2026-12-21-windows-x86_64.md)).

| Opción | Ventajas | Inconvenientes |
|---|---|---|
| **A. Mínimo del formato 4 KiB en CRP 1.0** | Menos casos que probar; cierra la puerta a contenedores de rendimiento patológico | Ninguno real: el perfil `embedded` ya usa 4 KiB |
| **B. Mantener 1 KiB en el formato; 4 KiB solo como recomendación** | Máxima flexibilidad | Un lector debe soportar archivos con muchísimos bloques pequeños |

**Recomendación: A** para CRP 1.0. Los lectores de 0.1/0.2 siguen aceptando 1 KiB, para abrir
los contenedores y vectores existentes.

## 5. Plan si se acepta

1. Especificación `crp-v1.0.md` y ADR que sustituya a ADR-0006.
2. Implementación con nuevo vector fijo; los vectores 0.1 y 0.2 se siguen abriendo.
3. Pruebas de manipulación (ST-06…ST-09) y *fuzzing* de la cabecera nueva.
4. Revisión externa del formato antes de declarar 1.0 estable.

## 6. Decisión

| Cuestión | Recomendación | Decisión del autor |
|---|---|---|
| Extensibilidad | C: suites + entradas con tipo + extensiones TLV | **Aceptada** (2026-12-22) |
| Privacidad | B: entradas anónimas, relleno opcional | **Aceptada** (2026-12-22) |
| Firma | Mantener el diseño; cambiar codificación y etiquetas | **Aceptada** (2026-12-22) |
| Mínimo de bloque | A: 4 KiB en CRP 1.0 | **Aceptada** (2026-12-22) |
