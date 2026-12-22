# Especificación del contenedor CRP 0.2: firma del remitente (provisional)

Estado: **solo lectura.** Sustituido por [CRP 1.0](crp-v1.0.md) (ADR-0016).

CRP 0.2 es CRP 0.1 ([crp-v0.1.md](crp-v0.1.md)) más una extensión opcional: la **firma del
remitente** (CU-02). Todo lo que no se dice aquí es igual que en 0.1. Decisión de diseño:
[ADR-0012](../adr/0012-firma-del-remitente.md).

## 1. Objetivo

Que un destinatario sepa **quién** creó el contenedor, no solo que no se alteró tras cifrarlo.
Requisitos:

* La firma cubre la cabecera completa y todos los bloques: no se puede trasladar a otro
  contenedor ni quitar sin que se detecte.
* El remitente **no** es visible para quien no sea destinatario: sus claves públicas y la firma
  van cifradas.
* Los contenedores sin firma no cambian: se siguen escribiendo como 0.1, byte a byte iguales.

## 2. Cabecera

| Campo | 0.1 | 0.2 |
|---|---|---|
| Versión | `00 01` | `00 02` |
| Flags | `0000` | `0001` (`FLAG_SIGNED`) |
| Longitud | `68 + 96·n` | `148 + 96·n` |

Forma canónica: la versión 0.2 exige `FLAG_SIGNED` y la 0.1 lo prohíbe. Cualquier otra
combinación, o cualquier otro bit de flags, se rechaza como malformada.

Tras `tamaño de bloque` y antes del HMAC se inserta:

```
remitente_cifrado  80 B   ChaCha20-Poly1305(K_rem, nonce = 0¹², aad = vacío,
                                            pk_X25519_rem(32) ‖ pk_Ed25519_rem(32))
```

El HMAC de cabecera cubre también este campo.

## 3. Final del contenedor

Tras el último bloque:

```
firma_cifrada  80 B   ChaCha20-Poly1305(K_firma, nonce = 0¹², aad = HMAC de cabecera,
                                        Ed25519(sk_rem, "CRYPTON/CRP/v0.2/signature" ‖ D))
D = SHA-256(cabecera completa ‖ bloque_0 cifrado ‖ … ‖ bloque_k cifrado)
```

## 4. Claves

Se derivan de la CEK y la sal, como en 0.1:

```
K_rem   = HKDF-SHA-256(ikm = CEK, salt = sal, info = "CRYPTON/CRP/v0.2/signer")
K_firma = HKDF-SHA-256(ikm = CEK, salt = sal, info = "CRYPTON/CRP/v0.2/trailer")
```

Cada clave se usa una sola vez y para un único mensaje, por lo que el nonce cero es seguro.

## 5. Reglas del lector

1. Tras abrir la CEK y comprobar el HMAC de cabecera, descifra `remitente_cifrado`.
2. Lee los bloques reservando los **últimos 80 B** del archivo como firma. La detección del
   último bloque es la misma que en 0.1, aplicada al flujo sin esos 80 B.
3. Tras el último bloque, descifra la firma y la verifica con `pk_Ed25519_rem` sobre `D`.
   Cualquier fallo (firma ausente, truncada, alterada, de otro contenedor o con datos de más)
   es `IntegrityFailure`.
4. Igual que en 0.1, nada descifrado se da por válido hasta completar todos los pasos.
5. La huella del firmante es `fingerprint_of(pk_X25519_rem, pk_Ed25519_rem)`, la misma
   fórmula que las identidades. La aplicación decide la confianza: firmante conocido y activo,
   conocido pero revocado, o desconocido.

## 6. Propiedades y límites

* **Autoría:** solo quien tiene `sk_Ed25519_rem` pudo producir la firma de ese contenedor.
* **Sin no repudio frente a terceros:** para probar la firma ante otro hay que revelarle la CEK.
* **Un destinatario puede re-cifrar:** con la CEK, un destinatario puede crear otro contenedor
  con las mismas claves y firma solo si mantiene idénticos cabecera y bloques, es decir, el mismo
  contenedor. No puede cambiar destinatarios ni contenido sin invalidar la firma.
* **Sin sello de tiempo:** una firma de una identidad revocada más tarde no indica si se hizo
  antes o después de la revocación.

## 7. Compatibilidad

* Un lector 0.2 abre todo contenedor 0.1. Un lector solo 0.1 rechaza un 0.2 con
  `UnsupportedVersion`, el comportamiento previsto en RNF-10.
* Vector fijo: `crates/crypton-format/tests/vectors/crp-v0.2-signed.crp`
  (SHA-256 `c4f534709360c21ca41772e221c219adc96179a646aae9b5e9aa9eb3481e20ca`, 2872 B).
  Claves de prueba y generador en `crates/crypton-format/tests/interop.rs`.
