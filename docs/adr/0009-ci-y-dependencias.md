# ADR-0009: Integración continua y política de dependencias
Estado: aceptada
Fecha: 2026-12-21
Aceptada por: Javier Espejo Sánchez, 2026-12-21

## Contexto
RF-17 y RNF-06 exigen el mismo comportamiento en Windows y Linux, x86-64 y ARM64. RNF-04
pide pruebas automatizadas, y el riesgo R05 (dependencias vulnerables o abandonadas) necesita
control continuo. Hasta ahora `ci.yml` y `deny.toml` citaban este ADR, que no existía.

## Alternativas consideradas
1. **Pruebas solo locales:** no cubre ARM64 ni Linux y depende de la disciplina de cada persona.
2. **CI en GitHub Actions con matriz de plataformas y `cargo-deny`:** sin coste para el repositorio
   y con ejecutores nativos de Linux ARM64. **Elegida.**

## Decisión
* Cada cambio en `main` o en una solicitud de fusión ejecuta:
  * `fmt` y `clippy` con avisos como errores;
  * las pruebas en Linux x86-64, Windows x86-64 y Linux ARM64 nativo;
  * la compilación cruzada a Windows ARM64;
  * `cargo-deny` (avisos de seguridad, licencias, versiones retiradas, orígenes);
  * fuzzing breve y mediciones informativas (ADR-0010).
* Cualquier etapa fallida bloquea la fusión, salvo las mediciones.
* Cada lunes, `avisos.yml` busca avisos de seguridad nuevos en las dependencias aunque no haya cambios.
* **Dependencias:**
  * licencias permisivas en la lista de `deny.toml`; las excepciones se hacen por paquete y
    llevan una justificación;
  * prohibidas las implementaciones criptográficas alternativas (p. ej. OpenSSL) mientras ADR-0004
    no lo cambie;
  * sin versiones comodín;
  * `Cargo.lock` versionado (`--locked` en CI).
* Las reglas de dependencias entre módulos internos se comprueban con una prueba
  (`crates/crypton-testkit/tests/architecture.rs`).

## Consecuencias
* **Positivas:** las regresiones de plataforma y las dependencias problemáticas se detectan antes
  de fusionar.
* **Negativas:** Windows ARM64 solo se compila, no se ejecuta, hasta disponer de hardware. El CI
  depende de GitHub: el repositorio todavía no tiene remoto.

## Verificación
El propio flujo `.github/workflows/ci.yml`, cuando se publique el repositorio.
