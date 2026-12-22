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

## Consecuencias
* El medio portable se usa con credencial y, opcionalmente, archivo de clave fuera del medio.
* El formato de cuenta ya es extensible (campo `factor`, ADR-0014): añadir B no exigirá cambiar
  el formato del almacén.
* D-03 deja de bloquear la puerta G2 → 3.
* Trabajo derivado: definir los requisitos del token (protocolo, interoperabilidad Windows/Linux,
  coste, recuperación si se pierde) antes de reabrir la evaluación de B, a más tardar en la
  etapa 5 (diseño electrónico).

## Verificación
ST-01 (robo simulado con y sin segundo factor), ST-02 y ST-03 siguen pasando en el CI.
