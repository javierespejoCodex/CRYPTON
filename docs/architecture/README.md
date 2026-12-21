# Arquitectura de CRYPTON 0.1

## Capas

```
apps/crypton-cli ─────┐
apps/crypton-desktop ─┴──▶ crypton-api ──▶ crypton-core
                                         │
          ┌──────────┬───────────┬───────┼──────────┬─────────────┐
          ▼          ▼           ▼       ▼          ▼             ▼
   crypton-format crypton-auth crypton-identity crypton-storage crypton-platform
          │          │           │          │          │
          │          ▼           │          │          │
          │   crypton-keystore ──┴──────────┘          │
          ▼          │                                 │
   crypton-crypto ◀──┘                                 │
          │                                            │
          └─────────────▶ crypton-types ◀──────────────┘
```

Regla principal: **la interfaz nunca contiene lógica criptográfica.** La CLI solo conoce
`crypton-api`; `crypton-crypto` es la única puerta a las bibliotecas criptográficas.

## Dependencias permitidas

Comprobadas en cada ejecución de pruebas por `crates/crypton-testkit/tests/architecture.rs`.

| Módulo | Puede depender de |
|---|---|
| crypton-types | — |
| crypton-crypto | types |
| crypton-format | types, crypto |
| crypton-platform | types |
| crypton-storage | types, platform |
| crypton-identity | types, crypto |
| crypton-keystore | types, crypto, storage, identity |
| crypton-auth | types, crypto, keystore |
| crypton-core | types, format, keystore, auth, identity, storage, **platform** (ver ADR-0002) |
| crypton-api | core |
| crypton-cli / crypton-desktop | api |
| crypton-guardian (futuro) | types, update, platform — **nunca** keystore ni core |

## Aplicación de escritorio

`apps/crypton-desktop` (egui/eframe) se divide en:

* `logic.rs`: reglas de presentación comprobables sin ventana (revisión de destinatarios,
  nombres de salida, cuenta atrás del bloqueo).
* `worker.rs`: ejecuta cada operación de la API en un hilo aparte, para que Argon2id no congele
  la ventana; una operación a la vez.
* `app.rs`: la vista.

La sesión usa la máquina de estados de `crypton-auth` (reexportada por la API): *Bloqueada* →
*Activa* tras autenticar; vuelve a *Bloqueada* con el botón «Bloquear», tras 5 min sin actividad
o ante un fallo crítico; pasa a *Bloqueada temporalmente* tras demasiados intentos. Mientras está
activa conserva la credencial en un `Secret` (borrado al bloquear) y cada operación vuelve a
autenticarse contra el almacén, con la misma política de intentos que la CLI.

## Flujo de cifrado (CU-01)

1. `core` autentica (CU-07) con la política de intentos de `auth`.
2. Resuelve destinatarios entre identidades propias y contactos; rechaza revocados.
3. `storage` crea un temporal en el directorio de destino.
4. `format` genera CEK y sal, envuelve la CEK por destinatario, autentica la cabecera y cifra por
   bloques en streaming.
5. `storage` sincroniza y renombra de forma atómica. Ante cualquier error, el temporal se borra.

## Flujo de descifrado (CU-03)

1. Autenticación (CU-07); se desbloquean solo las claves de identidades propias **activas**.
2. `format` valida la cabecera, localiza la entrada, desenvuelve la CEK y verifica el HMAC.
3. Cada bloque se autentica antes de escribirse en un temporal; tras el bloque final, `storage`
   publica el resultado. Un fallo en cualquier punto descarta el temporal.

## Datos en disco (directorio de datos)

| Archivo | Contenido | Secretos |
|---|---|---|
| `keystore.json` (`crypton-keystore/v1`) | cuentas (nombre, rol, parámetros Argon2id y sal, KEK del almacén **envuelta**; el operador solo tiene un bloque de comprobación), identidades propias con claves privadas **selladas**, autoridades y política de revocación | solo sellados |
| `contacts.json` | documentos públicos de terceros, su estado y quién los revocó | no |
| `auth-state.json` | contador de intentos y fin de bloqueo de cada cuenta | no |
| `events.log` | eventos JSONL: hora, operación, resultado, huella corta | no |

Un `keystore.json` v0 (una sola credencial) se lee tal cual: su credencial pasa a ser la cuenta
`admin` y su clave derivada actúa como KEK. Se escribe en v1 en el siguiente cambio.

```text
credencial de la cuenta ──Argon2id──▶ clave de cuenta ──AEAD(aad = rol ‖ cuenta)──▶ KEK del almacén
KEK del almacén ──AEAD(aad = huella)──▶ claves privadas de cada identidad
```

Ubicación: `--home`, `CRYPTON_HOME`, o por perfil (`%APPDATA%\CRYPTON`, `~/.local/share/crypton`,
o `crypton-data/` junto al ejecutable en el perfil portable).

## Decisiones

Ver `docs/adr/`.
