# Especificación del contenedor CRP 0.1 (provisional)

Estado: **provisional** (D-04, ADR-0006). No usar con datos reales hasta su revisión.
Implementación de referencia: `crates/crypton-format`.

## 1. Suite 0x0001

| Función | Primitiva |
|---|---|
| Encapsulación por destinatario | X25519 efímero-estático |
| Derivación | HKDF-SHA-256 |
| Cifrado autenticado | ChaCha20-Poly1305 (RFC 8439), nonce 96 bits, etiqueta 16 B |
| Autenticación de cabecera | HMAC-SHA-256 |

## 2. Disposición (enteros en *big-endian*)

| Desplazamiento | Tamaño | Campo |
|---|---|---|
| 0 | 4 | Identificador mágico `CRPT` |
| 4 | 1 | Versión mayor = 0 |
| 5 | 1 | Versión menor = 1 |
| 6 | 2 | Suite = `0x0001` |
| 8 | 2 | Flags: todos los bits a 0 en 0.1 |
| 10 | 4 | Longitud total de la cabecera `L` (incluye el HMAC) |
| 14 | 2 | Número de destinatarios `n` (1…64) |
| 16 | 96·n | Entradas de destinatario |
| 16+96n | 16 | Sal del contenedor |
| 32+96n | 4 | Tamaño de bloque `B` (1 KiB…1 MiB) |
| 36+96n | 32 | HMAC-SHA-256 de los bytes `[0, 36+96n)` |
| `L` | … | Bloques cifrados |

`L = 68 + 96·n`. Entrada de destinatario (96 B): referencia (16 B, primeros 16 B de la huella),
clave pública efímera X25519 (32 B), CEK envuelta (32 B + etiqueta 16 B).

## 3. Claves

```
CEK               = 32 bytes aleatorios (CSPRNG del sistema), única por contenedor
clave_cabecera    = HKDF(ikm=CEK, sal=sal_contenedor, info="CRYPTON/CRP/v0.1/header")
clave_bloques     = HKDF(ikm=CEK, sal=sal_contenedor, info="CRYPTON/CRP/v0.1/blocks")

Por destinatario R (clave pública pk_R):
  (e, pk_e)       = par X25519 efímero, único por entrada
  ss              = X25519(e, pk_R)          (se rechaza un resultado no contributivo)
  clave_envoltura = HKDF(ikm=ss, sal=pk_e ‖ pk_R, info="CRYPTON/CRP/v0.1/wrap")
  CEK_envuelta    = ChaCha20-Poly1305(clave_envoltura, nonce=0¹², aad=ref ‖ pk_e, CEK)
```

El nonce cero en la envoltura es seguro porque `clave_envoltura` es única por entrada.

## 4. Bloques

El claro se divide en bloques de `B` bytes; el último tiene de 0 a `B` bytes (un archivo vacío
produce un único bloque final vacío). El bloque `i` (desde 0):

```
nonce_i = i como u64 big-endian ‖ 0x00 0x00 0x00 ‖ marca   (marca = 1 solo en el último bloque)
c_i     = ChaCha20-Poly1305(clave_bloques, nonce_i, aad = HMAC_cabecera, bloque_i)
```

## 5. Reglas del lector

1. Rechaza magia, versión, suite o flags desconocidos y longitudes fuera de política antes de
   reservar memoria.
2. Localiza una entrada cuya referencia coincida con una identidad propia activa y desenvuelve la
   CEK; si ninguna sirve: «no destinatario», sin revelar para quién es el contenedor.
3. Verifica el HMAC de la cabecera **antes** de procesar ningún bloque.
4. Lee bloques de `B + 16` bytes; el último es el que llega al fin de archivo. Lo descifra con
   la marca correspondiente: un truncado en un límite de bloque, datos añadidos, o bloques
   reordenados, duplicados, eliminados o traídos de otro contenedor fallan la autenticación.
5. Nunca entrega contenido parcial como válido: la aplicación escribe en un temporal y solo lo
   publica tras verificar el bloque final.

## 6. Versionado y migración

Esta versión lee y escribe exactamente CRP 0.1. Una versión mayor distinta se rechaza. Toda
versión futura que declare leer 0.1 debe abrir el vector `crates/crypton-format/tests/vectors/
crp-v0.1-basic.crp` (claves de prueba en `tests/interop.rs`).

## 7. Cuestiones abiertas

* Firma/manifiesto opcional (CU-02): reservado un flag en una versión futura.
* Suite híbrida con ML-KEM-768 (D-02).
* Tamaño de bloque por perfil y límites definitivos (D-10), tras mediciones.
* La referencia de destinatario (16 B de huella) permite a un observador correlacionar
  contenedores dirigidos a la misma identidad; valorar referencias anónimas.
