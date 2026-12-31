# Arquitectura de CRYPTON (etapas 1 a 4)

## Capas

```
apps/crypton-cli ─────┐                ┌──▶ crypton-update (medio portable: manifiesto,
apps/crypton-desktop ─┴──▶ crypton-api ─┤      instalación, anti-rollback) ──▶ crypto, platform
                                         └──▶ crypton-core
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

Faltan en el dibujo `crypton-guardian` (lo usa `crypton-api`), `crypton-protocol` (lo usa `crypton-core`) y `crypton-sandbox` (no lo usa ningún
programa distribuido). La tabla es la referencia.

Regla principal: **la interfaz nunca contiene lógica criptográfica.** La CLI solo conoce
`crypton-api`; `crypton-crypto` es la única puerta a las bibliotecas criptográficas.

## Dependencias permitidas

Comprobadas en cada ejecución de pruebas por `crates/crypton-testkit/tests/architecture.rs`.

| Módulo | Puede depender de |
|---|---|
| crypton-types | — |
| crypton-crypto | types |
| crypton-format | types, crypto |
| crypton-hardening | — llamadas al sistema con `unsafe`; el único módulo que lo usa (ADR-0026) |
| crypton-platform | types, hardening |
| crypton-storage | types, platform |
| crypton-identity | types, crypto |
| crypton-protocol | types, crypto, identity — no conoce CRP, el disco ni la red (ADR-0020) |
| crypton-keystore | types, hardening, crypto, storage, identity |
| crypton-auth | types, hardening, crypto, keystore |
| crypton-core | types, format, keystore, auth, identity, storage, protocol, **platform** (ver ADR-0002) |
| crypton-api | core, guardian, platform, update (expone `portable::*` y `guardian::*`, ADR-0014 y ADR-0024) |
| crypton-update | types, crypto, platform |
| crypton-cli / crypton-desktop | api |
| crypton-guardian | types, update (se le permite platform) — **nunca** keystore, auth ni core. Repara solo con un `Plan` que crea su motor de políticas; `crypton-api` no expone otra vía (ADR-0024) |
| crypton-sandbox | — ejecuta programas ajenos en un recinto y no conoce nada del producto. No lo usa ningún programa distribuido (ADR-0025) |
| crypton-assistant-bench (herramienta) | guardian, sandbox — mide el asistente; no se distribuye |
| crypton-release (herramienta) | types, update, platform — firma manifiestos; no se distribuye |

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
| `mensajes/` | por conversación, un estado (`.conv`) y sus mensajes (`.pieza`), todo **sellado**; fuera de las copias de seguridad (ADR-0021). También las claves gastadas de conversaciones borradas, hasta que caducan. `mensajes.nuevo/` solo existe mientras se renueva la KEK | sí, selladas |
| `contacts.json` | documentos públicos de terceros, su estado, quién los revocó y cuándo se comprobó su huella; huellas revocadas que no son contactos | no |
| `backup-state.json` | fecha de la última copia y huellas propias que incluía, para recordarla | no |
| `auth-state.json` | contador de intentos y fin de bloqueo de cada cuenta | no |
| `almacen.lock` | vacío: turno exclusivo para escribir. Antes de guardar se comprueba que `keystore.json` y `contacts.json` son los que se leyeron; si no, `ChangedElsewhere` | no |
| `intentos.lock` | vacío: turno para probar una credencial | no |
| `events.log` | eventos JSONL: hora, operación, resultado, huella corta | no |

Una cuenta puede exigir además un **archivo de clave** (`"factor": "keyfile"`, ADR-0014): su
clave pasa a ser HKDF-SHA-256(Argon2id(credencial), archivo). El archivo se guarda fuera del
medio y el almacén no contiene nada de él.

Un `keystore.json` v0 (una sola credencial) se lee tal cual: su credencial pasa a ser la cuenta
`admin` y su clave derivada actúa como KEK. Se escribe en v1 en el siguiente cambio.

```text
credencial de la cuenta ──Argon2id──▶ clave de cuenta ──AEAD(aad = rol ‖ cuenta)──▶ KEK del almacén
KEK del almacén ──AEAD(aad = huella)──▶ claves privadas de cada identidad
```

Ubicación: `--home`, `CRYPTON_HOME`, o por perfil (`%APPDATA%\CRYPTON`, `~/.local/share/crypton`;
en el perfil portable, `keystore/` del medio o, fuera de un medio, `crypton-data/` junto al
ejecutable).

## Medio portable (etapa 2)

Un medio es una carpeta con `CRYPTON.portable` en la raíz (ADR-0014,
`docs/specs/portable-v1.md`). El software (`bin/`, `docs/`) figura en `manifest/manifest.json`,
firmado con la clave de publicación; los datos (`keystore/`, `identities/`, `containers/`) no
los toca ninguna instalación; `recovery/` guarda la copia firmada de la versión instalada.

```text
arranque ─▶ ¿CRYPTON.portable a ≤ 3 niveles? ──no──▶ instalación local (perfil desktop)
                 │ sí
                 ▼
   verify: firma (clave incluida al compilar) · SHA-256 de cada archivo · versión ≥ mínima
           · programa en curso listado · archivos inesperados (aviso; en bin/, bloqueo)
                 │ problema                         │ correcto
                 ▼                                  ▼
   solo `medium verify|repair` e `info` (8)    perfil portable, datos en keystore/ del medio
```

## Decisiones

Ver `docs/adr/`.
