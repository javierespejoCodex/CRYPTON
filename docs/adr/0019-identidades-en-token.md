# ADR-0019: Identidades con la clave privada en un token
Estado: aceptada (almacén y núcleo). El token real y la recuperación, pendientes
Fecha: 2026-12-22

## Contexto
El autor decidió que el token **descifre en su interior** (D-03, ADR-0015): la clave privada no pasa por la
memoria del equipo. Hasta ahora todas las identidades propias tenían su clave sellada en el almacén y el
código la recibía en claro para usarla. Había que cambiarlo antes de congelar el almacén.

## Decisión

### Se piden operaciones, no claves
* Hay tres operaciones con clave privada: acordar una clave X25519, abrir un cifrado X-Wing y firmar con
  Ed25519. Cada una tiene su interfaz en `crypton-crypto` (`X25519Key`, `XWingKey`, `Ed25519Key`).
* `PrivateIdentity` (`crypton-identity`) reúne las tres. No dice dónde están las claves ni permite sacarlas.
  El formato CRP, los documentos, las revocaciones y las listas solo usan esa interfaz.
* `KeyToken` representa un token: número de serie, generar una identidad dentro y abrir una existente. El PIN
  o la pulsación son asunto del propio token.

### En el almacén
* Una identidad propia lleva **o** `sealed_keys` (como hasta ahora) **o** `token` con el número de serie, y
  ningún secreto. Los almacenes existentes no cambian de forma.
* Una versión anterior de CRYPTON rechaza un almacén con identidades en un token; no lo modifica.

### Reglas
* **El número de serie no autentica.** Al abrir una identidad se exige que las claves públicas del token den la
  huella guardada.
* **Toda firma se comprueba antes de usarla**, también las hechas en memoria: así una firma errónea de un token
  averiado no llega a un contenedor.
* **Un fallo del token no es «no eres destinatario».** Tiene su propio error y la operación no deja nada a
  medias. Si otra clave propia abre el contenedor, se usa.
* **Primero las claves del almacén:** el token no se usa si no hace falta.
* **Rotar conserva el sitio:** la sucesora de una identidad del token se genera en el mismo token.
* El token tiene que admitir X-Wing: no se crean identidades v0 nuevas (ADR-0017).

## Alternativas consideradas
1. **Que el token solo desbloquee la KEK:** descartada por el autor; la clave pasaría por la memoria.
2. **Guardar en el almacén una copia cifrada de la clave del token:** facilita la recuperación, pero la clave ya
   no estaría solo en el token.
3. **Subir la versión del almacén:** innecesario; las versiones anteriores ya rechazan estas identidades.

## Consecuencias
* **La copia de seguridad no contiene esas claves.** `BackupSummary::on_token` dice cuántas son. Si se pierde el
  token, lo cifrado solo para esa identidad no se recupera; con un certificado anticipado (ADR-0011) sí se
  puede revocar.
* El token simulado está en `crypton-testkit` y **no protege nada**. La prueba de arquitectura impide que el
  producto dependa de él.
* Los contenedores CRP 1.0 no dicen para quién son: el token puede recibir hasta 64 intentos por archivo. Si
  cada uno pide una pulsación, habrá que replantearlo.

## Pendiente (etapas 5–7)
* Elegir el token: ¿alguno admite X25519 **y** X-Wing? Si no, elegir entre renunciar a uno o hacer uno propio.
* **Recuperación:** se propone cifrar siempre también para una identidad de reserva en un segundo token.
* Firma de datos largos: una lista de revocación puede ocupar varios MiB y Ed25519 recorre el mensaje dos
  veces.
* Pasar una identidad del almacén a un token, al rotarla.
* Mostrarlo en la CLI y en el escritorio: crear, listar, y avisar en la copia de seguridad.

## Verificación
`crates/crypton-core/tests/token.rs`: operar dentro del token, claves ausentes del disco, token ausente, que
falla a mitad, averiado o cambiado, rotación, y pérdida con copia de seguridad.
`crates/crypton-testkit/tests/architecture.rs`: el producto no depende del token simulado.
