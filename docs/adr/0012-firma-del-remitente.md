# ADR-0012: Firma del remitente en contenedores (CRP 0.2)
Estado: aceptada
Fecha: 2026-12-21
Aceptada por: Javier Espejo Sánchez, 2026-12-21

> Desde CRP 1.0 ([ADR-0016](0016-formato-crp-1.0.md)) la firma es la extensión crítica `0x8001`,
> con el mismo diseño criptográfico. Lo que sigue describe CRP 0.2.

## Contexto
CU-02 pide firmar contenedores para que el destinatario conozca al autor. En CRP 0.1, cualquiera
con el documento público de un destinatario puede cifrarle archivos, y el destinatario no puede
saber quién lo hizo. El formato ya reservaba los flags para esta extensión.

## Alternativas
1. **Firma en claro en la cabecera:** sencilla, pero revela el remitente a cualquiera que vea
   el archivo (contradice la minimización de metadatos, RF-05).
2. **Firmar el texto en claro:** obligaría a leer dos veces el archivo o a guardar el resumen del
   texto en claro, y la firma podría separarse y reutilizarse sobre otro cifrado.
3. **Firma de cabecera + bloques cifrados, con remitente y firma cifrados bajo claves derivadas
   de la CEK:** liga la firma a ese contenedor concreto, oculta el remitente a terceros y se
   calcula en una sola pasada. **Elegida.**

## Decisión
* Extensión opcional con `FLAG_SIGNED` y versión 0.2 (especificación `docs/specs/crp-v0.2.md`).
  Los contenedores sin firma se siguen escribiendo como 0.1.
* Firma Ed25519 con la clave de firma de la identidad (la misma que firma documentos y
  revocaciones, con un dominio distinto).
* Solo firman identidades propias **activas**.
* El lector informa del estado de la firma: sin firma, firmante conocido (con su estado de
  confianza) o firmante desconocido. Una firma inválida invalida todo el contenedor.
* `decrypt --require-signature` (y `decrypt_file_signed_only` en la API) no publica nada si el
  firmante no es conocido y activo. Código de salida 5.
* En la app de escritorio la firma se propone por defecto con la primera identidad propia activa.

## Consecuencias
* **Positivas:** autoría comprobable sin exponer el remitente; compatible hacia atrás.
* **Negativas:**
  * 160 B más por contenedor firmado.
  * Sin no repudio frente a terceros ni sello de tiempo.
  * Un lector solo 0.1 no abre contenedores firmados.

## Verificación
* `crates/crypton-format/tests/signature.rs`: ida y vuelta, cada bit protegido, firma eliminada,
  truncada o trasladada, remitente no visible.
* `crates/crypton-format/tests/interop.rs`: vector fijo 0.2.
* `crates/crypton-core/tests/end_to_end.rs`: `cu02_*`.
* `apps/crypton-cli/tests/cli.rs`: `signed_containers`.
