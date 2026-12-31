# CRYPTON

**Cifra archivos y mensajes para que solo los abran las personas que elijas.** Funciona en tu ordenador o desde un USB, sin conexión y sin
cuentas en internet. Es un proyecto para aprender, **sin auditar**: no lo uses con datos reales.

![Pantalla de identidades de CRYPTON, con nombres inventados](docs/ui/captura.png)

**Versión 1.5.1 — sexta versión entregable: archivos cifrados, medio USB portable, mensajes en archivos y Guardian (etapas 1 a 4).**
Qué cambia y cómo actualizar: [CHANGELOG.md](CHANGELOG.md).

> **No es un producto certificado.** No está autorizado para tratar información clasificada, no
> protege frente a un equipo anfitrión comprometido, análisis físico, canales laterales ni coerción,
> y su formato y parámetros son *provisionales* (CRP 1.0 espera revisión externa y D-09 sigue abierta). No lo uses todavía
> con datos reales. Ver [límites](docs/threat-model/README.md).

Autor y titular: Javier Espejo Sánchez — BITCRAFT Research Division (nombre del proyecto).

**Proyecto personal de aprendizaje.** Lo desarrolla un estudiante de Ingeniería Informática para
aprender criptografía aplicada e ingeniería de software, y para explorar hasta dónde llega un
proyecto hecho con ayuda de inteligencia artificial: la mayor parte del código y de la
documentación se ha generado con IA bajo la dirección y la revisión del autor. No es un producto
homologado ni certificado, ni tiene uso militar u oficial.
Referencia: *CRYPTON — Memoria técnica y plan maestro de desarrollo* (BITCRAFT-CRYPTON-MT-001 v2.0).

**¿Vienes a buscarle fallos?** Gracias: empieza por la [guía para quien lo revise](docs/revision/guia-revisor.md), que dice qué mirar primero y lo que ya
se sabe que falla. Si encuentras algo aprovechable, avisa [en privado](SECURITY.md#avisar-de-un-fallo).

## Descargar

Los programas para **Windows** (Intel/AMD de 64 bits) están en
[Releases](https://github.com/javierespejoCodex/CRYPTON/releases), en un paquete que se puede llevar en un USB. Los de **Linux** aún no están
publicados en esta versión. Cómo abrirlo en
cada sistema: [guía de uso](docs/user-guide/README.md#abrirlo-en-cada-sistema). Clave pública con la que se firman:

```
28fac1e87999c25ba4e4c8d161648594b58256d1224db729a0438b4174ce1d41
```

¿Dudas al usarlo? La [página de ayuda](ayuda/README.md) funciona sin conexión.

Antes de usarlos, [comprueba la descarga](SECURITY.md#comprobar-una-descarga). Ahí se explica también cómo avisar de un fallo de seguridad.

## Qué hace esta versión

| Función | Caso de uso | Requisitos |
|---|---|---|
| Crear el almacén de claves protegido por credencial (Argon2id) | CU-07 | RF-03 |
| Cuentas con credencial propia y rol (usuario, administrador, operador); cada operación se autoriza según el rol | CU-07 | RF-03, RF-09 |
| Aprovisionar identidades (X25519, X-Wing y Ed25519; documento autofirmado) | CU-09 | RF-01 |
| Importar identidades de terceros y comprobar su autofirma | — | RF-02 |
| Cifrar un archivo para uno o varios destinatarios (contenedor CRP) | CU-01 | RF-02 |
| Descifrar solo tras autenticar y verificar todo el contenedor | CU-03, CU-04 | RF-03, RF-04 |
| Verificar un contenedor sin escribir su contenido | CU-04 | RF-04 |
| Ver metadatos públicos sin credencial | CU-06 | RF-05 |
| Revocar una identidad y distribuir la revocación offline | CU-10 | RF-08 |
| Listas de revocación firmadas por una autoridad, con aviso a partir de 7 días y bloqueo a partir de 30 (configurable) | CU-10, SC-06 | RF-08, ST-14 |
| Diagnóstico del almacén sin acceso a claves | CU-11 | RF-11 |
| Bloqueo por intentos con espera creciente | CU-07 | RF-07, ST-02 |
| Copia de seguridad, comprobación sin restaurar y restauración | CU-15 | RF-16, HU-11 |
| Cambio de credencial, rotación de identidades con sucesora firmada y certificados de revocación anticipados | CU-15 | RF-16, D-08 |
| Firma opcional del remitente, oculta a terceros y ligada al contenedor | CU-02 | RF-02 |
| Contenedores que no dicen para quién son, y número de destinatarios ocultable (CRP 1.0) | CU-01 | RF-05 |
| Protección post-cuántica opcional y experimental (X25519 + ML-KEM-768, `--post-quantum`) | CU-01 | D-02 |
| Mensajes en archivos, entre dos personas o en grupos de hasta 16, con claves de un solo uso (`crypton message` y sección *Mensajes*) | — | RF-13, RF-18 |
| Registro de eventos sin secretos | — | RF-09 |
| Perfiles `desktop`, `portable`, `minimal` | — | RF-14, RNF-07 |
| Aplicación de escritorio sobre la misma API, con bloqueo manual y por inactividad | CU-08 | RF-07, RF-19 |
| Medio portable: se ejecuta desde un USB en Windows y Linux, sin instalación ni datos en el anfitrión, sin conexión | — | RNF-15, RNF-06 |
| Comprobación de la integridad del software del medio al arrancar (manifiesto firmado); no abre claves si está alterado | SC-02 | RF-11, ST-04, ST-05 |
| Instalación, actualización y reparación del medio solo con paquetes firmados y sin *rollback* | CU-12, CU-13, CU-14 | RF-10, RF-12, RNF-09, ST-11, ST-12 |
| Segundo factor por archivo de clave guardado fuera del medio (alternativa A de D-03) | CU-07, SC-01 | RF-03, ST-01 |
| Publicación firmada: clave de publicación, empaquetado y firma del manifiesto | — | RNF-16 |

Pendiente para siguientes iteraciones: interfaz C ABI, token de autorización separado (alternativa B de D-03) y revisión externa ([guía para quien la haga](docs/revision/guia-revisor.md)).
Etapas 5–8 según el plan maestro. Estado de objetivos y etapas frente a la memoria: [docs/etapas/estado-general.md](docs/etapas/estado-general.md); detalle de la etapa 2 y su puerta: [docs/etapas/etapa-2.md](docs/etapas/etapa-2.md).

## Compilar y probar

Requisitos: Rust estable (≥ 1.89). En Windows, las herramientas de compilación de MSVC.

```powershell
cargo test --workspace
cargo build --release
```

Los binarios quedan en `target/release/`: `crypton(.exe)` (terminal) y `crypton-desktop(.exe)`
(escritorio). En Linux, la compilación de la interfaz necesita `libxkbcommon-dev`, `libwayland-dev`
y las bibliotecas `libxcb-*` (ver `.github/workflows/ci.yml`).

## Uso rápido

```powershell
crypton init                                   # crea el almacén y pide una credencial
crypton identity create --name "Ana"
crypton identity export Ana -o ana.cid.json    # entrégalo a quien vaya a cifrarte archivos
crypton contact import luis.cid.json           # identidad pública de otra persona
crypton encrypt informe.pdf --to Luis --to Ana # → informe.pdf.crp
crypton inspect informe.pdf.crp                # metadatos públicos, sin credencial
crypton decrypt informe.pdf.crp                # → informe.pdf (solo si todo verifica)
```

Medio portable (USB):

```powershell
./scripts/package-portable.ps1 -Key D:\offline\release.key -Out E:\CRYPTON   # publicar
E:\CRYPTON\bin\windows-x86_64\crypton.exe init                              # usar desde el USB
crypton medium verify                                                       # comprobar el software
```

Guía completa: [docs/user-guide](docs/user-guide/README.md). Ciclo de vida de claves e incidentes:
[manual de recuperación](docs/user-guide/recuperacion.md).

## Estructura

```
crates/
  crypton-types      tipos, errores, secretos, perfiles (sin E/S)
  crypton-crypto     adaptadores de primitivas (única puerta a las bibliotecas criptográficas)
  crypton-format     contenedor CRP 1.0 (lee 0.1 y 0.2): cabecera, cifrado por bloques en streaming
  crypton-hardening  protección del proceso y la memoria (único `unsafe`)
  crypton-platform   rutas por perfil, reloj, detección de plataforma
  crypton-storage    escritura atómica, temporales, JSON, registro de eventos
  crypton-identity   identidades, documentos firmados, huellas, revocación y listas de revocación
  crypton-protocol   mensajes: tarjetas, claves de un solo uso y reglas de la conversación
  crypton-keystore   cuentas, custodia y sellado de claves, contactos, autoridades, copia de seguridad
  crypton-auth       autorización por rol, política de intentos y máquina de estados de sesión
  crypton-core       orquestación de los casos de uso
  crypton-api        API estable para las interfaces
  crypton-update     medio portable: manifiesto firmado, verificación, instalación, anti-rollback
  crypton-guardian   diagnóstico por reglas y motor de políticas, sin acceso a claves
  crypton-sandbox    recinto para programas ajenos (no se distribuye)
  crypton-testkit    utilidades de prueba y prueba de arquitectura
apps/
  crypton-cli        interfaz de terminal (`crypton`)
  crypton-desktop    interfaz de escritorio (egui), sin lógica criptográfica
tools/
  crypton-assistant-bench  comparación de las reglas de Guardian con modelos de IA (no forma parte del producto)
  crypton-bench      mediciones de rendimiento y recursos (no forma parte del producto)
  crypton-release    clave de publicación, empaquetado y firma de medios portables
scripts/             empaquetado del medio portable (Windows y Linux)
fuzz/                objetivos de cargo-fuzz y corpus semilla (fuera del workspace)
docs/                arquitectura, ADR, especificaciones, amenazas, guía de usuario, mediciones
```

Las reglas de dependencia entre módulos se comprueban automáticamente
(`crates/crypton-testkit/tests/architecture.rs`). Ver [arquitectura](docs/architecture/README.md).

## Pruebas incluidas

* **KAT**: ChaCha20-Poly1305 (RFC 8439), HKDF (RFC 5869), HMAC/SHA-256 (RFC 4231), X25519 (RFC 7748),
  Ed25519 (RFC 8032), Argon2id (RFC 9106).
* **Negativas / seguridad**: mutación de cada bit de la cabecera (ST-06), truncado (ST-07),
  reordenación/duplicado/eliminación de bloques (ST-08), sustitución entre contenedores (ST-09),
  carpeta robada sin credencial (ST-01), intentos repetidos (ST-02), secretos en disco y registros
  (ST-03, ST-10), identidad revocada (ST-13), lista de revocación obsoleta (ST-14), revocación y
  lista falsificadas, operaciones fuera del rol (CU-07 3a), binario o manifiesto alterados
  (ST-04), archivos inesperados (ST-05), paquete con firma no válida (ST-11), *rollback* (ST-12),
  segundo factor ausente o falso.
* **Integración**: ciclo completo entre usuarios, copia/restauración, sin salidas parciales.
* **Interoperabilidad**: vectores CRP 0.1, 0.2 y 1.0 fijos en `crates/crypton-format/tests/vectors/`.
* **Arquitectura**: reglas de dependencia, ausencia de ciclos, Guardian aislado (ST-16) y sin nombres (ST-34).
* **Guardian**: propuestas hostiles (ST-15) y planes caducados, repetidos o de otro estado (ST-35).
* **Aislamiento**: un programa hostil real no lee, escribe, crea procesos ni usa la red (ST-36), y sus fallos no afectan a
  CRYPTON (ST-37).
* **CLI**: prueba de caja negra con códigos de salida, y dos instalaciones que conversan solo con archivos.
* **Medio portable**: el ejecutable real se instala en una carpeta-USB y se usa desde allí, con el
  anfitrión simulado; robo simulado con y sin segundo factor, software alterado, reparación,
  paquetes rechazados y ausencia de rastros en el anfitrión (`apps/crypton-cli/tests/portable.rs`).
* **Propiedades y fuzzing**: `proptest` sobre el formato y siete objetivos de `cargo-fuzz`
  ([fuzz/README.md](fuzz/README.md)).
* **Calidad de las pruebas**: cobertura, errores introducidos a propósito y una hora de *fuzzing* por objetivo
  ([informe](docs/measurements/2026-12-23-cobertura-y-fuzzing.md)).
* **Mediciones**: `cargo run --release -p crypton-bench`
  ([informe](docs/measurements/2026-12-21-windows-x86_64.md)).
* **Escritorio**: reglas de prevención de errores (destinatarios, bloqueo automático) y flujo
  completo a través del trabajador en segundo plano.

## Licencia

**Puedes ver el código y usar gratis los programas publicados**, sin modificarlos y con fines no comerciales. También puedes
compilar y modificar el código **en privado y solo para revisarlo**. Fuera de eso, no se permite copiar, modificar ni redistribuir el código o los
programas, ni atribuirse su autoría, sin autorización escrita del autor: para compartir CRYPTON, enlaza este repositorio.
Se ofrece «tal cual», sin garantías, y cada persona lo usa bajo su responsabilidad. Ver [LICENSE](LICENSE). Las bibliotecas de
terceros conservan sus propias licencias ([avisos](AVISOS-DE-TERCEROS.txt)).
