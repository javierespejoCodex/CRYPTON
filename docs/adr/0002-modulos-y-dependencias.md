# ADR-0002: Módulos, reglas de dependencia y crate crypton-types
Estado: aceptada
Fecha: 2026-12-21

## Contexto
La memoria técnica (cap. 6) define la tabla de módulos y dependencias permitidas, con
`crypton-types` como base para evitar ciclos.

## Decisión
Se implementa la tabla tal cual, con un ajuste: **`crypton-core` puede depender de
`crypton-platform`**. El núcleo necesita el reloj (marcas de tiempo de revocación, política de
intentos) y la resolución de rutas por perfil; pasarlos desde la API añadiría parámetros a
todas las operaciones sin aportar aislamiento real, porque `platform` no tiene estado ni secretos.

Las reglas se codifican en `crates/crypton-testkit/tests/architecture.rs`, que también incluye
las de los módulos futuros (`protocol`, `update`, `guardian`, `desktop`): Guardian nunca podrá
enlazar con `keystore` ni `core` (SC-07, ST-16). Un módulo sin regla hace fallar la prueba.

## Consecuencias
Cualquier cambio de dependencias entre módulos exige actualizar la prueba y este ADR.

## Verificación
`cargo test -p crypton-testkit` (pruebas `dependency_rules_are_respected`, `no_dependency_cycles`,
`interfaces_do_not_touch_crypto_directly`).
