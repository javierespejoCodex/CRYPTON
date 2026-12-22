# Firma de código de Windows (Authenticode)

Fecha: 2026-12-22. Estado: **preparada, sin certificado.**

## Para qué sirve

Firmar `crypton.exe`, `crypton-desktop.exe` y el instalador con un certificado de firma de
código permite a Windows mostrar quién publica el programa. Sin firma, Windows SmartScreen
avisa de «editor desconocido» al descargarlo o ejecutarlo.

No sustituye a la firma propia del medio portable (manifiesto Ed25519, ADR-0014), que es la que
comprueba CRYPTON al arrancar. Son complementarias: Authenticode la comprueba Windows; el
manifiesto, CRYPTON.

## Qué está hecho

* `scripts/sign-windows.ps1`: firma con `signtool` (SHA-256, sello de tiempo) y verifica la
  firma. El certificado se toma de variables de entorno; nunca está en el repositorio.
* CI, trabajo `installer-windows`: si existen los secretos `CRYPTON_SIGN_PFX` (el `.pfx` en
  Base64) y `CRYPTON_SIGN_PASSWORD`, firma los ejecutables y el instalador. Si no existen,
  genera el instalador sin firmar.

## Qué falta: el certificado (cuesta dinero)

| Opción | Cómo funciona | A tener en cuenta |
|---|---|---|
| [Azure Artifact Signing](https://azure.microsoft.com/pricing/details/artifact-signing/) (antes *Trusted Signing*) | Servicio de Microsoft por suscripción mensual; la clave nunca sale de Azure | Comprobar en la página los requisitos de verificación de identidad y si admite personas físicas en España; precio en la calculadora de Azure |
| Certificado OV de una autoridad (Sectigo, DigiCert, SSL.com…) | Se compra por años; desde 2023 la clave debe estar en un token físico o en un HSM en la nube | Con token físico, la firma en el CI no es directa: hay que usar el servicio en la nube de la autoridad o firmar en local |
| Certificado autofirmado | Gratis | **No** evita el aviso de SmartScreen; solo sirve para probar el proceso |

La reputación de SmartScreen se gana con descargas firmadas por el mismo editor a lo largo del
tiempo: un certificado nuevo puede seguir mostrando avisos al principio.

## Decisión del autor (2026-12-22)

**No se compra un certificado por ahora:** es un proyecto personal. Se puede retomar cuando se quiera. Mientras tanto, el medio portable sigue
protegido por su propio manifiesto firmado.
