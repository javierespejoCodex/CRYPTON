# ADR-0015: Autorización del medio: alternativa A ahora, token físico (B) pospuesto
Estado: aceptada (cierra D-03 como decisión de alcance provisional)
Fecha: 2026-12-22

## Contexto
La memoria técnica (cap. 11, «Alternativas de autorización») plantea dos formas de autorizar el
uso de las claves del medio portable (D-03):

* **A: credencial robusta y segundo factor.** Las claves se sellan con una clave derivada de la
  credencial (Argon2id) y, opcionalmente, de un archivo de clave guardado fuera del medio.
* **B: token criptográfico separado.** Un dispositivo independiente autentica o protege las
  operaciones con claves; la clave no sale del token.

La memoria recomienda prototipar A y evaluar B como arquitectura objetivo. A está implementada y
probada (ADR-0014, ST-01…ST-03). Evaluar B exige un token real y unos requisitos que todavía no
están definidos.

## Alternativas consideradas
1. **Evaluar B ya:** obliga a elegir un token (FIDO2, PIV, tarjeta inteligente) sin requisitos;
   coste e integración antes de cerrar las etapas 1 y 2.
2. **Mantener A y posponer B** hasta definir qué debe cumplir el token.

## Decisión
**Se mantiene la alternativa A** para la versión entregable actual y **se pospone B** hasta
definir los requisitos del token. Es una **decisión de alcance provisional**: no descarta B, que
sigue siendo la arquitectura objetivo de la memoria.

**Límite del aplazamiento (decisión del autor, 2026-12-22).** Antes de congelar el formato del
almacén, y **dentro de la etapa 2**, se decidirá qué hará el token:

| Papel del token | Qué implica |
|---|---|
| **Solo desbloquear la KEK** | El almacén apenas cambia (`factor`). Las claves privadas pasan por la memoria del equipo al usarse |
| **Descifrar en su interior** | La clave privada no sale del token. El almacén debe admitir identidades sin clave privada local, y el token, X25519 y X-Wing (ADR-0017) |

**Papel del token: descifrar en su interior** (decisión del autor, 2026-12-22). Se prioriza la seguridad
aunque suponga más trabajo: con el token, la clave privada no pasa por la memoria del equipo. Con ella
decidida, D-03 queda **cerrada**. El token físico se incorpora en las etapas de hardware (5–7); hasta entonces
sigue la alternativa A.

Lo que obliga a preparar **antes de congelar el almacén**:
* identidades sin clave privada local, con una referencia al token que la guarda;
* que el núcleo pida la operación (acordar la clave o firmar) en lugar de recibir la clave privada;
* pruebas con un token simulado por software, que **no** aporta la protección del real.

Queda por definir: qué token admite X25519 y X-Wing (si ninguno admite X-Wing, las identidades del token
no podrían recibir contenedores post-cuánticos), si también firma, y cómo se recupera el acceso si
se pierde, porque una clave que no sale del token no entra en la copia de seguridad.

Límite: el token protege la clave, no el contenido. Un equipo comprometido sigue viendo el archivo
descifrado y puede pedir operaciones mientras el token esté conectado y desbloqueado.

**Hecho** (2026-12-22): el almacén está preparado y probado con un token simulado
([ADR-0019](0019-identidades-en-token.md)).

## Consecuencias
* El medio portable se usa con credencial y, opcionalmente, archivo de clave fuera del medio.
* El formato de cuenta ya es extensible (campo `factor`, ADR-0014): añadir un factor no exigirá
  cambiarlo. Las identidades sin clave privada local sí lo cambian (ver «Papel del token»).
* D-03 deja de bloquear la puerta G2 → 3.
* Trabajo derivado: definir los requisitos del token (protocolo, interoperabilidad Windows/Linux,
  coste, recuperación si se pierde) antes de reabrir la evaluación de B, a más tardar en la
  etapa 5 (diseño electrónico).

## Verificación
ST-01 (robo simulado con y sin segundo factor), ST-02 y ST-03 siguen pasando en el CI.
