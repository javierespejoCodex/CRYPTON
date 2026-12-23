# Solicitud de revisión independiente: identidad y autenticación

> **Sustituida (2026-12-23)** por la [guía para la revisión externa](guia-revisor.md), que incluye estas preguntas y las del resto del
> software. Se conserva como la solicitud original.

Fecha de la solicitud: 2026-12-22. Versión revisada: rama `main`, con las identidades v1 (posterior a CRYPTON 1.0.0).

La puerta G2 → 3 del plan maestro (memoria técnica, cap. 14) exige que la identidad y la
autenticación estén **revisadas** antes de empezar la etapa 3 (comunicaciones). Esa revisión no
la puede hacer quien las diseñó y programó. Este documento es para la persona que la haga.

**Contexto.** CRYPTON es un proyecto personal de aprendizaje de criptografía aplicada, no un
producto certificado. Se busca una opinión crítica y honesta, no una certificación.

## 1. Qué revisar

| Tema | Documentos | Código |
|---|---|---|
| Identidades, huellas y revocación | [ADR-0007](../adr/0007-identidad-y-revocacion.md), [ADR-0017](../adr/0017-suite-hibrida-post-cuantica.md) (identidades v1) | `crates/crypton-identity` |
| Ciclo de vida y recuperación | [ADR-0011](../adr/0011-ciclo-de-vida-y-recuperacion.md) | `crates/crypton-keystore`, `crates/crypton-core` |
| Roles y listas de revocación | [ADR-0013](../adr/0013-roles-y-listas-de-revocacion.md) | `crates/crypton-auth`, `crates/crypton-keystore` |
| Medio portable y segundo factor | [ADR-0014](../adr/0014-medio-portable.md), [ADR-0015](../adr/0015-autorizacion-alternativa-a.md) | `crates/crypton-keystore`, `crates/crypton-update` |
| Derivación desde la credencial | [ADR-0005](../adr/0005-argon2id.md) | `crates/crypton-crypto`, `crates/crypton-keystore` |
| Amenazas y límites | [Modelo de amenazas](../threat-model/README.md) | — |

Pruebas relacionadas: ST-01 a ST-03 (robo simulado, intentos, credencial), ST-13 y ST-14
(revocación), y las pruebas de `crates/crypton-core/tests/end_to_end.rs`.

## 2. Preguntas concretas

**Identidad**
1. ¿Es correcto separar las claves de recepción (X25519 y X-Wing) y la de firma (Ed25519), y derivar
   la huella de las tres con separación de dominio, usando el SHA-256 de la clave X-Wing?
2. ¿El documento público autofirmado basta para importar contactos, o falta algo (caducidad,
   uso de la clave, versión)?
3. ¿La comparación de huellas «por un canal de confianza» está bien explicada al usuario?

**Revocación**
4. ¿Es adecuada la política según el motivo (`compromised` y `retired` no descifran;
   `superseded` sí)?
5. ¿Las listas firmadas por una autoridad, con secuencia contra la reversión y antigüedad
   máxima, cubren el caso «no me llegó la revocación»? ¿Falta algo?

**Autenticación y almacén**
6. ¿Es correcta la jerarquía de claves: clave del almacén (KEK) envuelta por la clave Argon2id
   de cada cuenta, con claves privadas selladas bajo la KEK?
7. ¿Los parámetros provisionales de Argon2id (64 MiB/3 y 19 MiB/2) son razonables?
8. ¿El bloqueo por intentos se presenta con honestidad? Es una política del software: quien
   copie el almacén puede probar credenciales sin él.
9. ¿El archivo de clave como segundo factor (fuera del medio) está bien combinado con la
   credencial?

**Roles**
10. ¿La matriz de permisos (usuario, administrador, operador sin acceso a claves) es coherente?
    ¿Hay alguna operación con un permiso que no debería tener?

**Recuperación**
11. ¿Las copias selladas, el certificado de revocación anticipado y la rotación con sucesora
    firmada cubren los incidentes del [manual de recuperación](../user-guide/recuperacion.md)?

**General**
12. ¿Hay algún supuesto de seguridad no declarado en los documentos?

## 3. Fuera del alcance

El formato CRP 1.0 (D-04, ADR-0016; necesita su propia revisión), las bibliotecas criptográficas (D-01, aceptadas en ADR-0004), el
token físico (D-03, pospuesto) y las comunicaciones (etapa 3).

## 4. Cómo entregar la revisión

Por cada hallazgo, indicar: tema, gravedad (crítica, alta, media, baja u observación), qué se ha
visto, por qué es un problema y una propuesta si la hay. Al final, una conclusión: si la
identidad y la autenticación pueden darse por **revisadas** para cruzar la puerta G2 → 3, o qué
habría que corregir antes.

## 5. Registro

| Fecha | Revisor | Resultado |
|---|---|---|
| — | (pendiente) | — |
